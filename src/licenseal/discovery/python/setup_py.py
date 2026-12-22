"""Discover Python dependencies from setup.py files via AST inspection.

setup.py is Python *code*, but we only need a small slice of it: the
``install_requires``, ``extras_require``, ``tests_require``, ``license``, and
``classifiers`` arguments of the ``setup(...)`` call. We parse via
``ast.parse`` (no ``exec``, no ``eval``) and follow the values the module
writes out:

* strings, lists, tuples, sets, and dicts, and names assigned one of them;
* ``+``, ``+=``, ``list(...)`` and its like, ``dict(...)``, ``[*names]``, and
  the ``append`` / ``extend`` / ``insert`` / ``update`` methods;
* ``deps["x"]``, looked up in the dict of that name, or in one of a support
  file (``dependency_versions_table.py`` and its like), a common convention
  for keeping pinned versions out of setup.py.

Statements are read in order. Both branches of an ``if`` or a ``try`` count,
like an environment marker, which is not evaluated either.

Everything else (a function call, a comprehension, what a loop adds) needs the
code to run. A dependency list that holds any of it is an analysis gap, and
the entries that could be read are kept. So is a list that such code may
change: one it is given, or one that a function names. The body of a function
is followed only when it calls ``setup``. A setup.py that can't be parsed at
all (Python-2-only syntax, a truncated file) is a gap as well.
"""

from __future__ import annotations

import ast
import functools
import warnings
from collections import ChainMap
from collections.abc import Callable, Iterable, Iterator, MutableMapping, Sized
from itertools import chain
from pathlib import Path
from typing import NamedTuple

from licenseal.discovery._read import (
    decode_text,
    record_parse_failure,
    record_unread_declaration,
)
from licenseal.discovery._walk import walk_project_files, walk_project_files_matching
from licenseal.discovery.python import (
    group_for,
    project_license,
    requirement_dependency,
    requirement_lines,
    with_own_extras,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Names of the files checked, in this order, when a ``deps["x"]`` subscript
# cannot be resolved within setup.py itself.
_SUPPORT_FILES = (
    "dependency_versions_table.py",
    "dependency_versions.py",
    "deps_table.py",
    "deps.py",
)

# The packages whose ``setup`` function declares a project.
_SETUP_PACKAGES = ("setuptools", "distutils")

# The arguments that a call has only when it declares a project, whatever
# function it calls.
_OPTIONS = frozenset({"install_requires", "extras_require"})

# How much may be copied to work out the values of one file: characters of a
# string, items of a list, and entries of a dict. ``x = x + x`` doubles a value
# at every line, and any number of lines can add to a long one.
_MAX_COPIED = 1_000_000


class _Unread(NamedTuple):
    """A value that takes running the code to know.

    ``table`` and ``key`` are set for a ``deps["x"]`` that setup.py does not
    resolve itself, which a support file can still settle. ``text`` is the
    string that an entry of a dict holds, when code that is not followed may
    have replaced it.
    """

    table: str = ""
    key: str = ""
    text: str = ""


# As a list item or a dict key it marks a value of which only a part is known.
_UNREAD = _Unread()

_Table = dict[object, object]

_FUNCTIONS = ast.FunctionDef | ast.AsyncFunctionDef
_COMPREHENSIONS = ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp

# What code that is not followed may do to a value: read it, change the lists
# and dicts it holds, change the value too, or give its name another value.
_READ, _HELD, _WHOLE, _REPLACED = range(4)

# What a known function or method may do to its arguments: read them, or put what
# they hold somewhere else. Any other one may change them.
_FUNCTION_ARGUMENTS = {
    **dict.fromkeys(("all", "any", "bool", "chain", "isinstance", "len"), _READ),
    **dict.fromkeys(("print", "repr", "str", "sum", "type"), _READ),
    **dict.fromkeys(("dict", "enumerate", "frozenset", "list", "map", "max", "min"), _HELD),
    **dict.fromkeys(("reversed", "set", "sorted", "tuple", "zip"), _HELD),
}
_METHOD_ARGUMENTS = {
    **dict.fromkeys(("chain", "format", "from_iterable"), _READ),
    **dict.fromkeys(("extend", "join", "update"), _HELD),
}
# The methods of a list or a dict that add nothing to it.
_KEEPING_METHODS = frozenset(
    {"clear", "copy", "count", "get", "index", "items", "keys", "pop", "popitem", "remove"}
    | {"reverse", "sort", "values"}
)


class _SetupCall(NamedTuple):
    """What a call that declares the project passes."""

    arguments: _Table
    # Whether the dependencies can be among the arguments that are not known.
    hidden: bool


class _File:
    """What is known of a whole file, and what its scopes share."""

    def __init__(self, tree: ast.Module) -> None:
        """Find the calls that declare a project, and what the other functions may change."""
        self.left = _MAX_COPIED
        # Set when a value was too large to mark all that it holds.
        self.lost = False
        self.found: list[_SetupCall] = []
        self.setup_calls, possible, self.has_setup = _setup_calls(tree)
        # What functions may do to the value of a name. One that calls setup() is
        # followed, and is among them only when there are calls outside of it.
        self.changed: dict[str, int] = {}
        calls = self.setup_calls | possible
        single = len(_calling_scopes(tree, calls)) < 2
        pending: list[ast.AST] = [tree]
        while pending:
            node = pending.pop()
            if isinstance(node, _FUNCTIONS | ast.Lambda):
                followed = not calls.isdisjoint(ast.walk(node))
                if not followed or not single:
                    reached, _ = _reached(node, declares=calls.__contains__ if followed else None)
                    for name, reach in reached.items():
                        self.changed[name] = max(reach, self.changed.get(name, _READ))
                if not followed:
                    continue
            pending.extend(ast.iter_child_nodes(node))

    @property
    def hides_calls(self) -> bool:
        """Whether the file has a ``setup`` to call, and no call that was recognised."""
        return self.has_setup and not self.found

    @property
    def hides_arguments(self) -> bool:
        """Whether the dependencies can be among what is not known of a call."""
        return self.lost or any(call.hidden for call in self.found)


class _Names(ChainMap[str, object]):
    """The values of the names of a scope: its own first, then those of the scopes around it."""

    def __init__(self, file: _File, *scopes: MutableMapping[str, object]) -> None:
        """Start a scope of ``file`` with the names in ``scopes``."""
        super().__init__(*scopes)
        self.file = file

    def may_copy(self, value: Sized) -> bool:
        """Whether ``value`` can be copied into another within ``_MAX_COPIED``; counts it."""
        self.file.left -= len(value)
        return self.file.left >= 0

    def bind(self, name: str, value: object) -> None:
        """Give a name of this scope its value."""
        self[name] = value
        if name in self.file.changed:
            self.mark(name, self.file.changed[name])

    def mark(self, name: str, reach: int) -> None:
        """Mark what code that is not followed may do to the value of a name."""
        value = (self.maps[0] if reach == _REPLACED else self).get(name)
        if isinstance(value, list | dict):
            self.spoil(value, reach)
        elif reach == _REPLACED:
            self[name] = _UNREAD

    def spoil(self, value: object, reach: int = _WHOLE) -> None:
        """Mark a list or a dict, and those it holds, as only known in part."""
        seen: set[int] = set()
        pending = [value]
        while pending:
            item = pending.pop()
            if not isinstance(item, list | dict) or id(item) in seen:
                continue
            seen.add(id(item))
            held = item if isinstance(item, list) else item.values()
            if reach != _REPLACED:
                self.file.lost |= not self.may_copy(item)
                pending.extend([] if self.file.lost else held)
            if reach == _HELD and item is value:
                continue
            if isinstance(item, dict):
                item[_UNREAD] = _UNREAD
            elif not item or item[-1] is not _UNREAD:
                item.append(_UNREAD)


def _parse_ast(path: Path, *, record_failure: bool = False) -> ast.Module | None:
    """Parse a Python file to an AST. Returns None on any failure.

    With ``record_failure`` a file that was read but can't be parsed is
    recorded as an analysis gap. Set for a ``setup.py``; left off for the
    support files, which are only a best-effort lookup.
    """
    source = decode_text(path)
    if source is None:
        return None
    try:
        with warnings.catch_warnings():
            # A warning about the source (an invalid escape sequence) quotes
            # the line, control characters included, on stderr.
            warnings.simplefilter("ignore")
            return ast.parse(source, filename=str(path))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # ValueError: source the parser refuses outright. RecursionError /
        # MemoryError: an expression nested past the parser's depth limit;
        # the parser reports the overflow of its own stack as MemoryError.
        if record_failure:
            record_parse_failure(path, "Python 3")
        return None


def _extend(items: list[object], more: object, names: _Names) -> None:
    """Add the items of ``more`` to ``items``, or the mark of a part that is not known."""
    if isinstance(more, list) and names.may_copy(more):
        items.extend(more)
    else:
        items.append(_UNREAD)


def _added(left: object, right: object, names: _Names) -> object:
    """``left + right``."""
    if isinstance(left, str) and isinstance(right, str):
        return left + right if names.may_copy(left) and names.may_copy(right) else _UNREAD
    if isinstance(left, list) or isinstance(right, list):
        items: list[object] = []
        _extend(items, left, names)
        _extend(items, right, names)
        return items
    return _UNREAD


def _either(old: object, new: object, names: _Names) -> object:
    """The value of a name that is ``old`` or ``new``, depending on a condition.

    Lists add up, so that what either holds is reported. Two values that do
    not add up are not known.
    """
    if old is None or new is None:
        return new if old is None else old
    if isinstance(old, list) or isinstance(new, list):
        return _added(old, new, names)
    return old if isinstance(old, str) and old == new else _UNREAD


def _put(table: _Table, key: object, value: object, names: _Names, *, branch: bool) -> None:
    """``table[key] = value``; in a ``branch`` the entry may also keep the value it has."""
    if not isinstance(key, str):
        table[_UNREAD] = _UNREAD
    else:
        table[key] = _either(table[key], value, names) if branch and key in table else value


def _update(table: _Table, other: object, names: _Names, *, branch: bool) -> None:
    """``table.update(other)``."""
    known = isinstance(other, dict) and names.may_copy(other)
    for key, value in other.items() if known else [(_UNREAD, _UNREAD)]:
        _put(table, key, value, names, branch=branch)


def _table(entries: Iterable[tuple[ast.expr | str | None, ast.expr]], names: _Names) -> _Table:
    """The dict that ``entries``, pairs of a key and a value, build; no key is ``**value``."""
    table: _Table = {}
    for key, node in entries:
        if key is None:
            _update(table, _value(node, names), names, branch=False)
        else:
            _put(
                table,
                key if isinstance(key, str) else _value(key, names),
                _value(node, names),
                names,
                branch=False,
            )
    return table


def _value(node: ast.expr, names: _Names) -> object:
    """What an expression evaluates to, as far as the source says it.

    A list, a tuple, and a set are a list here, and a constant is itself.
    """
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return names.get(node.id, _UNREAD)
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        items: list[object] = []
        for element in node.elts:
            if isinstance(element, ast.Starred):
                _extend(items, _value(element.value, names), names)
            else:
                items.append(_value(element, names))
        return items
    if isinstance(node, ast.Dict):
        return _table(zip(node.keys, node.values, strict=True), names)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _added(_value(node.left, names), _value(node.right, names), names)
    if isinstance(node, ast.Subscript):
        table, key = _value(node.value, names), _value(node.slice, names)
        if isinstance(key, str):
            if isinstance(table, dict) and key in table:
                value = table[key]
                if _UNREAD not in table:
                    return value
                names.spoil(value, _REPLACED)
                if isinstance(value, str):
                    return _Unread(text=value)
                return value if isinstance(value, list | dict) else _UNREAD
            if isinstance(node.value, ast.Name):
                return _Unread(node.value.id, key)
        return _UNREAD
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id == "dict":
            keywords = [(keyword.arg, keyword.value) for keyword in node.keywords]
            return _table([*((None, arg) for arg in node.args), *keywords], names)
        if node.func.id in ("list", "tuple", "set", "sorted"):
            copied: list[object] = []
            for arg in node.args:
                _extend(copied, _value(arg, names), names)
            return copied
    _leave(node, names)
    return _UNREAD


def _assign(target: ast.expr, value: object, names: _Names, *, branch: bool) -> None:
    """Carry out ``target = value`` for a name or an entry of a dict."""
    if isinstance(target, ast.Name):
        old = names.maps[0].get(target.id)
        if branch and isinstance(old, dict):
            # A new dict: the old one may be known by another name.
            merged: _Table = {}
            _update(merged, old, names, branch=False)
            _update(merged, value, names, branch=True)
            names.bind(target.id, merged)
        else:
            names.bind(target.id, _either(old, value, names) if branch else value)
        return
    if isinstance(target, ast.Subscript):
        table = _value(target.value, names)
        if isinstance(table, dict):
            _put(table, _value(target.slice, names), value, names, branch=branch)
            return
    # Something else holds the value now, a list of several names among it.
    _leave(target, names)
    names.spoil(value)


def _call_method(call: ast.Call, names: _Names, *, branch: bool) -> bool:
    """Carry out a method call that adds to a list or a dict; False when it is another call."""
    if not isinstance(call.func, ast.Attribute):
        return False
    target = _value(call.func.value, names)
    method = call.func.attr
    if isinstance(target, list) and method in ("append", "insert"):
        target.append(_value(call.args[-1], names) if call.args else _UNREAD)
    elif isinstance(target, list) and method == "extend":
        _extend(target, _value(call.args[0], names) if call.args else _UNREAD, names)
    elif isinstance(target, dict) and method == "update":
        keywords = [(keyword.arg, keyword.value) for keyword in call.keywords]
        for other in (*(_value(arg, names) for arg in call.args), _table(keywords, names)):
            _update(target, other, names, branch=branch)
    else:
        return False
    return True


def _run(statements: Iterable[ast.stmt], names: _Names, *, branch: bool = False) -> None:
    """Carry out what ``statements`` assign, in order, on ``names``.

    In a ``branch``, which may not run, a name can also keep the value it has.
    """
    for node in statements:
        if isinstance(node, ast.Assign):
            value = _value(node.value, names)
            for target in node.targets:
                _assign(target, value, names, branch=branch)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            _assign(node.target, _value(node.value, names), names, branch=branch)
        elif isinstance(node, ast.AugAssign):
            old, more = _value(node.target, names), _value(node.value, names)
            if not isinstance(node.op, ast.Add):
                _leave(node.target, names)
            elif isinstance(old, list):
                _extend(old, more, names)
            else:
                _assign(node.target, _added(old, more, names), names, branch=branch)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            if not _call_method(node.value, names, branch=branch):
                _leave(node, names)
        elif isinstance(node, ast.Import | ast.ImportFrom):
            for alias in node.names:
                bound = (alias.asname or alias.name).partition(".")[0]
                old = names.maps[0].get(bound) if branch else None
                names.bind(bound, _either(old, _UNREAD, names))
        elif isinstance(node, ast.Global | ast.Nonlocal):
            names.update({name: names[name] for name in node.names if name in names})
        elif isinstance(node, ast.With):
            for item in node.items:
                _leave(item, names)
            _run(node.body, names, branch=branch)
        elif isinstance(node, ast.If):
            _leave(node.test, names, _READ)
            _run(node.body, names, branch=True)
            _run(node.orelse, names, branch=True)
        elif isinstance(node, ast.Try):
            handled = [statement for handler in node.handlers for statement in handler.body]
            _run([*node.body, *handled, *node.orelse, *node.finalbody], names, branch=True)
        elif not isinstance(node, _FUNCTIONS):
            # A loop, above all: what it adds depends on what it goes over.
            _leave(node, names)


def _run_scope(body: list[ast.stmt], names: _Names) -> None:
    """Carry out a module or the body of a function, then the functions in it that call setup()."""
    _run(body, names)
    for node in _own_nodes(body):
        if isinstance(node, _FUNCTIONS) and any(
            inner in names.file.setup_calls or _spread_names(inner) for inner in ast.walk(node)
        ):
            inside = _Names(names.file, {}, *names.maps)
            for arg in ast.walk(node.args):
                if isinstance(arg, ast.arg):
                    inside[arg.arg] = _UNREAD
            _run_scope(node.body, inside)
    # A value can have been given more to hold after its name was bound.
    for name in names.file.changed.keys() & names.maps[0].keys():
        names.mark(name, names.file.changed[name])


def _own_nodes(nodes: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """``nodes`` and what is below them, in order, but for what is inside a function."""
    pending = [*reversed([*nodes])]
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, _FUNCTIONS):
            pending.extend(reversed([*ast.iter_child_nodes(node)]))


def _bound_names(node: ast.AST) -> dict[str, object]:
    """The names that belong to a function, a class, or a comprehension, with no known value."""
    if isinstance(node, _COMPREHENSIONS):
        inside = [*_own_nodes(node.generators)]
    elif isinstance(node, _FUNCTIONS | ast.ClassDef):
        inside = [*_own_nodes(node.body)]
    else:
        inside = []
    arguments = ast.walk(node.args) if isinstance(node, _FUNCTIONS | ast.Lambda) else ()
    bound: set[str] = {arg.arg for arg in arguments if isinstance(arg, ast.arg)}
    declared: set[str] = set()
    for inner in inside:
        if isinstance(inner, ast.Name) and isinstance(inner.ctx, ast.Store):
            bound.add(inner.id)
        elif isinstance(inner, ast.alias):
            bound.add((inner.asname or inner.name).partition(".")[0])
        elif isinstance(inner, ast.Global | ast.Nonlocal):
            declared.update(inner.names)
    return dict.fromkeys(bound - declared, _UNREAD)


def _parts(node: ast.AST, reach: int) -> Iterator[tuple[ast.AST, int]]:
    """The parts of code that is not followed, each with what the code may do to its value.

    ``reach`` is what it may do to the value of ``node``.
    """
    if isinstance(node, ast.Call):
        passed = _WHOLE
        if isinstance(node.func, ast.Attribute):
            keeps = node.func.attr in _KEEPING_METHODS
            yield node.func.value, min(reach, _HELD) if keeps else _WHOLE
            passed = _METHOD_ARGUMENTS.get(node.func.attr, _WHOLE)
        elif isinstance(node.func, ast.Name):
            passed = _FUNCTION_ARGUMENTS.get(node.func.id, _WHOLE)
        else:
            yield node.func, _WHOLE
        yield from ((arg, passed) for arg in node.args)
        for keyword in node.keywords:
            # ``dict(a=x)`` holds ``x`` itself, and ``dict(**x)`` what ``x`` holds.
            yield keyword.value, passed and (_WHOLE if keyword.arg else _HELD)
        return
    if isinstance(node, ast.Expr | ast.Delete | ast.Compare | ast.UnaryOp | ast.FormattedValue):
        reach = _READ
    elif isinstance(node, ast.For | ast.AsyncFor | ast.AugAssign | ast.comprehension):
        reach = _HELD
    elif isinstance(node, ast.stmt | ast.Lambda | ast.NamedExpr):
        reach = _WHOLE
    elif isinstance(node, ast.BinOp | ast.Starred) or (
        isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load)
    ):
        reach = min(reach, _HELD)
    elif reach:
        reach = _WHOLE
    for field, value in ast.iter_fields(node):
        for part in value if isinstance(value, list) else [value]:
            if isinstance(part, ast.AST):
                yield part, _READ if field in ("test", "ifs", "slice") else reach


_Scopes = tuple[dict[str, object], ...]


def _reached(
    code: ast.AST, reach: int = _WHOLE, declares: Callable[[ast.Call], bool] | None = None
) -> tuple[dict[str, int], list[tuple[ast.Call, _Scopes]]]:
    """What code that is not followed may do to the names around it, and the setup() calls in it.

    ``reach`` is what may become of the value of ``code``, and ``declares``
    tells the setup() calls: what they are given is theirs. Without it,
    ``code`` is a function that has none, and the functions inside it count;
    with it they do not, since they are gone through on their own.
    A call comes with the names of the scopes in ``code`` that it is in.
    """
    changed: dict[str, int] = {}
    calls: list[tuple[ast.Call, _Scopes]] = []
    pending: list[tuple[ast.AST, int, _Scopes]] = [(code, reach, ())]
    while pending:
        node, reach, scopes = pending.pop()
        if isinstance(node, ast.Name):
            how = _REPLACED if isinstance(node.ctx, ast.Store) else reach
            if how and not any(node.id in scope for scope in scopes):
                changed[node.id] = max(how, changed.get(node.id, _READ))
        elif isinstance(node, ast.Call) and declares is not None and declares(node):
            calls.append((node, scopes))
        elif not isinstance(node, _FUNCTIONS) or declares is None or node is code:
            bound = _bound_names(node)
            within = (bound, *scopes) if bound else scopes
            for part, how in reversed([*_parts(node, reach)]):
                # The names of a class are not those of its methods.
                method = isinstance(node, ast.ClassDef) and isinstance(part, _FUNCTIONS)
                pending.append((part, how, scopes if method else within))
    return changed, calls


def _leave(code: ast.AST, names: _Names, reach: int = _WHOLE) -> None:
    """Take account of code that is not followed.

    Whatever it may change is marked, and the setup() calls in it are read.
    """
    changed, calls = _reached(code, reach, functools.partial(_declares, names=names))
    for name, how in changed.items():
        names.mark(name, how)
    for call, scopes in calls:
        inside = _Names(names.file, *scopes, *names.maps)
        arguments = _table([(kw.arg, kw.value) for kw in call.keywords], inside)
        hidden = _UNREAD in arguments and not _OPTIONS.issubset(kw.arg for kw in call.keywords)
        names.file.found.append(_SetupCall(arguments, hidden))


def _dotted_name(node: ast.expr) -> str:
    """``a.b.c`` as written, ``""`` for an expression that is not a dotted name."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else ""


def _builds_table(call: ast.Call) -> bool:
    """Whether a call is ``dict(...)`` or ``<table>.update(...)``, whose arguments are entries."""
    if isinstance(call.func, ast.Attribute):
        return call.func.attr == "update"
    return isinstance(call.func, ast.Name) and call.func.id == "dict"


def _spread_names(node: ast.AST) -> list[str]:
    """The names of the dicts whose entries a call is given as arguments (``run(**options)``)."""
    if not isinstance(node, ast.Call) or _builds_table(node):
        return []
    return [
        keyword.value.id
        for keyword in node.keywords
        if keyword.arg is None and isinstance(keyword.value, ast.Name)
    ]


def _declares(call: ast.Call, names: _Names) -> bool:
    """Whether a call declares a project: by what is written, or by a dict it is given."""
    return call in names.file.setup_calls or any(
        isinstance(given, dict) and any(option in given for option in _OPTIONS)
        for given in map(names.get, _spread_names(call))
    )


def _written_arguments(call: ast.Call) -> Iterator[object]:
    """The names of the arguments a call writes out, those in a ``**{...}`` included."""
    for keyword in call.keywords:
        if isinstance(keyword.value, ast.Dict) and keyword.arg is None:
            yield from (key.value for key in keyword.value.keys if isinstance(key, ast.Constant))
        else:
            yield keyword.arg


def _calling_scopes(tree: ast.Module, calls: set[ast.AST]) -> set[ast.AST]:
    """The module and the functions that have one of ``calls``, or another that may declare."""
    scopes: set[ast.AST] = set()
    pending: list[tuple[ast.AST, ast.AST]] = [(tree, tree)]
    while pending:
        node, scope = pending.pop()
        # The arguments that a function only passes on are not a project's.
        passed_on = scope.args.kwarg if isinstance(scope, _FUNCTIONS) else None
        given = {*_spread_names(node)} - {passed_on.arg if passed_on else ""}
        if node in calls or given:
            scopes.add(scope)
        within = node if isinstance(node, _FUNCTIONS) else scope
        pending.extend((child, within) for child in ast.iter_child_nodes(node))
    return scopes


def _setup_calls(tree: ast.Module) -> tuple[set[ast.AST], set[ast.AST], bool]:
    """The calls that declare a project, and whether the file has a ``setup`` function to call.

    A call declares one when it calls ``setup`` by its bare name, by a name
    an import or an assignment gives it (``from setuptools import setup as
    s``), or as an attribute of a module of setuptools or distutils. So does
    a call of any function that is given dependencies as setup() is. Any
    other ``setup`` method is another function. The calls of one that is
    given a dict as its arguments, which can hold dependencies, are returned
    apart.
    """
    functions = {"setup"}
    modules: set[str] = set()
    has_setup = False
    nodes = [*ast.walk(tree)]
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                package = alias.name.partition(".")[0]
                if package in _SETUP_PACKAGES:
                    modules |= {alias.asname} if alias.asname else {package, alias.name}
        elif isinstance(node, ast.ImportFrom):
            package = (node.module or "").partition(".")[0]
            for alias in node.names:
                if alias.name == "setup":
                    functions.add(alias.asname or alias.name)
                    has_setup = True
                elif package in _SETUP_PACKAGES:
                    modules.add(alias.asname or alias.name)

    def is_module(node: ast.expr) -> bool:
        """Whether an expression is a module of setuptools or distutils."""
        if not isinstance(node, ast.Call):
            return _dotted_name(node) in modules
        name = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else ""
        return (
            _dotted_name(node.func).rpartition(".")[2] in ("__import__", "import_module")
            and isinstance(name, str)
            and name.partition(".")[0] in _SETUP_PACKAGES
        )

    def is_setup(node: ast.expr) -> bool:
        """Whether an expression is the ``setup`` function."""
        if isinstance(node, ast.Attribute):
            return node.attr == "setup" and is_module(node.value)
        return isinstance(node, ast.Name) and node.id in functions

    for node in nodes:
        if isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assigned = {target.id for target in targets if isinstance(target, ast.Name)}
            if is_setup(node.value):
                functions |= assigned
            elif is_module(node.value):
                modules |= assigned

    calls: set[ast.AST] = set()
    possible: set[ast.AST] = set()
    for node in nodes:
        if isinstance(node, ast.Call):
            passed = () if _builds_table(node) else _written_arguments(node)
            if is_setup(node.func) or not _OPTIONS.isdisjoint(passed):
                calls.add(node)
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "setup":
                possible |= {node} if any(kw.arg is None for kw in node.keywords) else set()
        elif isinstance(node, ast.Attribute):
            has_setup |= is_setup(node)
    return calls, possible, has_setup or bool(possible)


def _evaluated(path: Path, *, record_failure: bool = False) -> _Names | None:
    """The names of a Python file, as far as it could be followed, with the file they are of.

    ``None`` when it cannot be parsed. With ``record_failure`` that is a gap,
    and so is an expression that is nested too deeply to follow, which stops
    the reading of the file.
    """
    tree = _parse_ast(path, record_failure=record_failure)
    if tree is None:
        return None
    names = _Names(_File(tree), {})
    try:
        _run_scope(tree.body, names)
    except RecursionError:
        if record_failure:
            record_parse_failure(path, "Python 3")
            return None
    return names


def _support_tables(paths: list[Path]) -> dict[str, _Table]:
    """The dicts that the support files of one setup.py assign, by name."""
    tables: dict[str, _Table] = {}
    for path in sorted(paths, key=lambda path: _SUPPORT_FILES.index(path.name)):
        for name, value in (_evaluated(path) or {}).items():
            if isinstance(value, dict):
                tables.setdefault(name, value)
    return tables


def _setup_py_deps(
    path: Path, source: str, scan_root: Path, support_files: Callable[[], dict[Path, list[Path]]]
) -> list[Dependency]:
    """The dependencies the ``setup(...)`` calls of one setup.py declare.

    ``support_files`` gives the support files by the directory of their setup.py.
    """
    # Many options can hold one list, by its name: each line is read once.
    requirement = functools.cache(
        functools.partial(requirement_dependency, source=source, manifest=path, scan_root=scan_root)
    )

    @functools.cache
    def support_tables() -> dict[str, _Table]:
        """The support files are read only when a subscript needs them."""
        return _support_tables(support_files().get(path.parent, []))

    lists: dict[tuple[int, str, DependencyGroup], list[Dependency]] = {}

    def read(option: str, value: object, group: DependencyGroup) -> list[Dependency]:
        """The dependencies of one requirement list, and a gap for what it hides.

        A list that several options or calls name is read once.
        """
        key = (id(value), option, group)
        if key in lists:
            return lists[key]
        texts: dict[str, None] = {}
        for item in value if isinstance(value, list) else [value]:
            known = isinstance(item, str) or item is None
            if isinstance(item, _Unread):
                table = support_tables().get(item.table, {}) if item.table else {}
                known = isinstance(table.get(item.key), str) and _UNREAD not in table
                item = item.text or table.get(item.key)
            if isinstance(item, str):
                texts[item] = None
            if not known:
                record_unread_declaration(path, f"part of {option}")
        found = [requirement(line, group) for text in texts for line in requirement_lines(text)]
        lists[key] = [dep for dep in found if dep is not None]
        return lists[key]

    evaluated = _evaluated(path, record_failure=True)
    if evaluated is None:
        return []
    file = evaluated.file
    if file.hides_calls:
        record_unread_declaration(path, "a call of setup()")
    if file.hides_arguments:
        record_unread_declaration(path, "an argument of setup()")
    owners: set[str] = set()
    main: list[list[Dependency]] = []
    tests: list[list[Dependency]] = []
    extras: dict[str, list[list[Dependency]]] = {}
    for arguments, _ in file.found:
        name = arguments.get("name")
        if isinstance(name, str):
            owners.add(Ecosystem.PYTHON.identity(name))
        required = arguments.get("install_requires")
        main.append(read("install_requires", required, DependencyGroup.PROD))
        tests.append(read("tests_require", arguments.get("tests_require"), DependencyGroup.DEV))
        declared = arguments.get("extras_require") or {}
        for key, value in declared.items() if isinstance(declared, dict) else [(_UNREAD, _UNREAD)]:
            # An extra can carry a marker: ``test:python_version < "3.9"``.
            extra = key.partition(":")[0] if isinstance(key, str) else ""
            listed = read("extras_require", value, group_for(extra))
            extras.setdefault(Ecosystem.PYTHON.identity(extra), []).append(listed)
    return with_own_extras(main, chain(tests, *extras.values()), owners, extras, path)


def discover_setup_py_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Dependency]:
    """Discover Python dependencies from every setup.py in the project tree.

    Walks recursively (mirroring the pyproject.toml walker) so monorepo
    layouts with nested setup.py files are covered.
    """
    setup_pys = walk_project_files(project_path, "setup.py", exclude_paths=exclude_paths)

    @functools.cache
    def support_files() -> dict[Path, list[Path]]:
        """The support files of the tree, by the directory of the nearest setup.py.

        That is the directory of the support file or one above it.
        """
        directories = {path.parent for path in setup_pys}
        files: dict[Path, list[Path]] = {}
        for path in walk_project_files_matching(
            project_path, _SUPPORT_FILES.__contains__, exclude_paths=exclude_paths
        ):
            nearest = next((above for above in path.parents if above in directories), None)
            if nearest is not None:
                files.setdefault(nearest, []).append(path)
        return files

    deps: list[Dependency] = []
    for setup_py in setup_pys:
        source = setup_py.relative_to(project_path).as_posix()
        deps.extend(_setup_py_deps(setup_py, source, project_path, support_files))
    return deps


def declared_options(setup_py: Path) -> set[str]:
    """Which of ``install_requires`` and ``extras_require`` a setup.py passes to setup().

    Both when that is not known, which is a gap of its own.
    """
    evaluated = _evaluated(setup_py)
    if evaluated is None or evaluated.file.hides_arguments or evaluated.file.hides_calls:
        return {*_OPTIONS}
    return {
        option for option in _OPTIONS for call in evaluated.file.found if option in call.arguments
    }


def detect_project_license_setup_py(setup_py: Path) -> str:
    """Return the license one ``setup.py`` gives its ``setup(...)`` call, or ``""``.

    The license classifiers stand in for a ``license`` argument that is
    missing, not written out, or states no version (:func:`project_license`).
    """
    evaluated = _evaluated(setup_py, record_failure=True)
    for arguments, _ in evaluated.file.found if evaluated is not None else ():
        declared = arguments.get("license")
        classifiers = arguments.get("classifiers")
        listed = classifiers if isinstance(classifiers, list) else []
        named = project_license(
            declared if isinstance(declared, str) else "",
            (item for item in listed if isinstance(item, str)),
        )
        if named:
            return named
    return ""
