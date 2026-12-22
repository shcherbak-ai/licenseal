"""Discover Python dependencies from setup.py files via AST inspection.

setup.py is Python *code*, but we only need a small slice of it: the
``install_requires``, ``extras_require``, ``license``, and ``classifiers``
arguments of the ``setup(...)`` call. We parse via ``ast.parse`` (no ``exec``,
no ``eval``) and follow the values the module writes out:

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
the entries that could be read are kept. A setup.py that can't be parsed at
all (Python-2-only syntax, a truncated file) is a gap as well.
"""

from __future__ import annotations

import ast
import contextlib
import functools
import warnings
from collections.abc import Callable, Iterable, Sized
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
    classifier_license,
    group_for,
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

# How much may be copied to work out the values of one file: characters of a
# string, items of a list, and entries of a dict. ``x = x + x`` doubles a value
# at every line, and any number of lines can add to a long one.
_MAX_COPIED = 1_000_000


class _Unread(NamedTuple):
    """A value that takes running the code to know.

    ``table`` and ``key`` are set for a ``deps["x"]`` that setup.py does not
    resolve itself, which a support file can still settle.
    """

    table: str = ""
    key: str = ""


# As a list item or a dict key it marks a value of which only a part is known.
_UNREAD = _Unread()

_Table = dict[object, object]


class _Names(dict[str, object]):
    """The values of the names of one file."""

    left = _MAX_COPIED

    def may_copy(self, value: Sized) -> bool:
        """Whether ``value`` can be copied into another within ``_MAX_COPIED``; counts it."""
        self.left -= len(value)
        return self.left >= 0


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
            if isinstance(table, dict) and key in table and _UNREAD not in table:
                return table[key]
            if isinstance(node.value, ast.Name):
                return _Unread(node.value.id, key)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id == "dict":
            keywords = [(keyword.arg, keyword.value) for keyword in node.keywords]
            return _table([*((None, arg) for arg in node.args), *keywords], names)
        if node.func.id in ("list", "tuple", "set", "sorted"):
            copied: list[object] = []
            for arg in node.args:
                _extend(copied, _value(arg, names), names)
            return copied
    return _UNREAD


def _spoil(node: ast.AST, names: _Names) -> None:
    """Mark the value that the target of an assignment or a method call is part of as not known."""
    while isinstance(node, ast.Subscript | ast.Attribute):
        node = node.value
    if not isinstance(node, ast.Name):
        return
    value = names.get(node.id)
    if isinstance(value, list):
        value.append(_UNREAD)
    elif isinstance(value, dict):
        value[_UNREAD] = _UNREAD
    else:
        names[node.id] = _UNREAD


def _assign(target: ast.expr, value: object, names: _Names, *, branch: bool) -> None:
    """Carry out ``target = value`` for a name or an entry of a dict."""
    if isinstance(target, ast.Name):
        old = names.get(target.id)
        if branch and isinstance(old, dict):
            # A new dict: the old one may be known by another name.
            merged: _Table = {}
            _update(merged, old, names, branch=False)
            _update(merged, value, names, branch=True)
            names[target.id] = merged
        else:
            names[target.id] = _either(old, value, names) if branch else value
    elif isinstance(target, ast.Subscript):
        table = _value(target.value, names)
        if isinstance(table, dict):
            _put(table, _value(target.slice, names), value, names, branch=branch)
        else:
            _spoil(target, names)
    else:
        for node in ast.walk(target):
            if isinstance(node, ast.Name):
                _spoil(node, names)


def _call_method(call: ast.Call, names: _Names, *, branch: bool) -> None:
    """Carry out a method call that adds to a list or a dict.

    A method that only removes or reorders entries changes nothing here: what
    it removes stays reported.
    """
    if not isinstance(call.func, ast.Attribute):
        return
    target = _value(call.func.value, names)
    method = call.func.attr
    args = [_value(arg, names) for arg in call.args]
    if isinstance(target, list) and method in ("append", "insert"):
        target.append(args[-1] if args else _UNREAD)
    elif isinstance(target, list) and method == "extend":
        _extend(target, args[0] if args else _UNREAD, names)
    elif isinstance(target, dict) and method == "update":
        keywords = [(keyword.arg, keyword.value) for keyword in call.keywords]
        for other in (*args, _table(keywords, names)):
            _update(target, other, names, branch=branch)
    elif isinstance(target, dict) and method == "setdefault":
        _spoil(call.func.value, names)


# The methods that add to a list or a dict.
_ADDING_METHODS = frozenset({"append", "extend", "insert", "update", "setdefault"})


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
                _spoil(node.target, names)
            elif isinstance(old, list):
                _extend(old, more, names)
            else:
                _assign(node.target, _added(old, more, names), names, branch=branch)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            _call_method(node.value, names, branch=branch)
        elif isinstance(node, ast.Import | ast.ImportFrom):
            for alias in node.names:
                bound = (alias.asname or alias.name).partition(".")[0]
                names[bound] = _either(names.get(bound), _UNREAD, names) if branch else _UNREAD
        elif isinstance(node, ast.With):
            _run(node.body, names, branch=branch)
        elif isinstance(node, ast.If):
            _run(node.body, names, branch=True)
            _run(node.orelse, names, branch=True)
        elif isinstance(node, ast.Try):
            handled = [statement for handler in node.handlers for statement in handler.body]
            _run([*node.body, *handled, *node.orelse, *node.finalbody], names, branch=True)
        elif not isinstance(node, ast.FunctionDef | ast.ClassDef):
            # A loop, above all: what it adds depends on what it goes over.
            for inner in ast.walk(node):
                if isinstance(getattr(inner, "ctx", None), ast.Store):
                    _spoil(inner, names)
                elif (
                    isinstance(inner, ast.Call)
                    and isinstance(inner.func, ast.Attribute)
                    and inner.func.attr in _ADDING_METHODS
                ):
                    _spoil(inner.func, names)


def _dotted_name(node: ast.expr) -> str:
    """``a.b.c`` as written, ``""`` for an expression that is not a dotted name."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else ""


def _setup_calls(tree: ast.Module) -> list[ast.Call]:
    """The calls of the ``setup`` function of setuptools or distutils.

    The function goes by its bare name, by the name an import gives it
    (``from setuptools import setup as s``), or as an attribute of a module
    of either package (``setuptools.setup``, ``distutils.core.setup``). A
    ``setup`` method of anything else is another function.
    """
    functions = {"setup"}
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                package = alias.name.partition(".")[0]
                if package in _SETUP_PACKAGES:
                    modules |= {alias.asname} if alias.asname else {package, alias.name}
        elif (
            isinstance(node, ast.ImportFrom)
            and (node.module or "").partition(".")[0] in _SETUP_PACKAGES
        ):
            for alias in node.names:
                (functions if alias.name == "setup" else modules).add(alias.asname or alias.name)
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id in functions)
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "setup"
                and _dotted_name(node.func.value) in modules
            )
        )
    ]


def _setup_arguments(path: Path) -> list[_Table]:
    """The keyword arguments of each ``setup(...)`` call in a setup.py.

    A file that can't be parsed, or holds an expression nested too deeply to
    follow, is recorded as a gap and has none.
    """
    tree = _parse_ast(path, record_failure=True)
    if tree is None:
        return []
    names = _Names()
    arguments: list[_Table] = []
    try:
        _run(tree.body, names)
        calls = _setup_calls(tree)
        called = {id(call) for call in calls}
        for node in ast.walk(tree):
            # A call in a function sees the names the function assigns.
            if isinstance(node, ast.FunctionDef) and any(
                id(inner) in called for inner in ast.walk(node)
            ):
                _run(node.body, names)
        for call in calls:
            arguments.append(_table([(kw.arg, kw.value) for kw in call.keywords], names))
    except RecursionError:
        record_parse_failure(path, "Python 3")
        return []
    return arguments


def _support_tables(paths: list[Path]) -> dict[str, _Table]:
    """The dicts that the support files of one setup.py assign, by name."""
    tables: dict[str, _Table] = {}
    for path in sorted(paths, key=lambda path: _SUPPORT_FILES.index(path.name)):
        names = _Names()
        tree = _parse_ast(path)
        with contextlib.suppress(RecursionError):
            _run(tree.body if tree is not None else [], names)
        for name, value in names.items():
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
            if isinstance(item, _Unread) and item.table:
                item = support_tables().get(item.table, {}).get(item.key, item)
            if isinstance(item, str):
                texts[item] = None
            elif item is not None:
                record_unread_declaration(path, f"part of {option}")
        found = [requirement(line, group) for text in texts for line in requirement_lines(text)]
        lists[key] = [dep for dep in found if dep is not None]
        return lists[key]

    calls = _setup_arguments(path)
    owners: set[str] = set()
    main: list[list[Dependency]] = []
    extras: dict[str, list[list[Dependency]]] = {}
    for arguments in calls:
        name = arguments.get("name")
        if isinstance(name, str):
            owners.add(Ecosystem.PYTHON.identity(name))
        required = arguments.get("install_requires")
        main.append(read("install_requires", required, DependencyGroup.PROD))
        declared = arguments.get("extras_require") or {}
        for key, value in declared.items() if isinstance(declared, dict) else [(_UNREAD, _UNREAD)]:
            # An extra can carry a marker: ``test:python_version < "3.9"``.
            extra = key.partition(":")[0] if isinstance(key, str) else ""
            listed = read("extras_require", value, group_for(extra))
            extras.setdefault(Ecosystem.PYTHON.identity(extra), []).append(listed)
        if _UNREAD in arguments and not {"install_requires", "extras_require"} <= arguments.keys():
            record_unread_declaration(path, "an argument of setup()")
    return with_own_extras(main, chain(*extras.values()), owners, extras, path)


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


def detect_project_license_setup_py(setup_py: Path) -> str:
    """Return the license one ``setup.py`` gives its ``setup(...)`` call, or ``""``.

    The license classifiers stand in for a ``license`` argument that is
    missing or not written out (:func:`classifier_license`).
    """
    for arguments in _setup_arguments(setup_py):
        declared = arguments.get("license")
        if isinstance(declared, str) and declared:
            return declared
        classifiers = arguments.get("classifiers")
        listed = classifiers if isinstance(classifiers, list) else []
        named = classifier_license(item for item in listed if isinstance(item, str))
        if named:
            return named
    return ""
