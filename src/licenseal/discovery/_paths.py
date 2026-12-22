"""The paths that a manifest's code computes from the place of its own file.

``File.expand_path("../lib", __dir__)`` in a Gemfile and
``Path.join(__DIR__, "lib")`` in a ``mix.exs`` depend on nothing but where the
file is, so each is read as the path it gives, relative to the directory of
the file. Ruby and Elixir write them nearly alike, and one reader serves both.

Nothing is evaluated beyond the functions listed here, and what they do to a
path is done to its text. An expression that takes anything from elsewhere
(the environment, a variable, the working directory, another call) is not
read.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from typing import NamedTuple

from licenseal.discovery._origin import is_rooted
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE, Code, Kind, Token

# The longest expression that is read, in tokens. It bounds how deep the
# reader goes into nested calls; no path takes as many.
_LONGEST_EXPRESSION = 100

# A string that starts with the value of an expression: ``"#{__dir__}/lib"``.
_INTERPOLATED_RE = re.compile(r"#\{([^{}]*+)\}((?:/[^\\#]*+)?)")


class _Path(NamedTuple):
    """A string or a ``Pathname`` that is known without running the code."""

    text: str
    # Whether ``text`` goes on from the directory of the file, which is ".".
    located: bool = False
    is_pathname: bool = False


_HERE = {
    "__dir__": _Path(".", located=True),
    "__DIR__": _Path(".", located=True),
    "__FILE__": _Path("./Gemfile", located=True),
}


def _is_whole(path: _Path) -> bool:
    """Whether a path does not depend on the working directory."""
    return path.located or is_rooted(path.text.replace("\\", "/"))


def _expanded(paths: list[_Path]) -> _Path | None:
    """``File.expand_path(path, base)``: without a whole base, the working directory is one."""
    path, *bases = paths
    if not _is_whole(path):
        if not bases or not _is_whole(bases[0]):
            return None
        path = bases[0]._replace(text=f"{bases[0].text}/{path.text}")
    return path._replace(text=posixpath.normpath(path.text))


def _joined(paths: list[_Path]) -> _Path | None:
    """``File.join``: one slash between two parts, whatever they end and start with."""
    first, *others = paths
    text = first.text
    for other in others:
        if other.located:
            return None
        text = f"{text.rstrip('/')}/{other.text.lstrip('/')}"
    return first._replace(text=text)


def _parent(paths: list[_Path]) -> _Path | None:
    """``File.dirname``, which takes the last part away: from ``a/..``, that is not the parent."""
    path = paths[0]
    if not path.located or path.text.rstrip("/").endswith(("/.", "/..")):
        return None
    return path._replace(text=posixpath.normpath(f"{path.text}/.."))


def _added(paths: list[_Path]) -> _Path | None:
    """``+``: a string is written after a string, a path is taken from a ``Pathname``."""
    first, *others = paths
    text = first.text
    for other in others:
        # A whole path would take the place of a ``Pathname``, and a string
        # goes on with the name of a directory, which is not known here,
        # unless it starts with a slash.
        if first.is_pathname:
            readable = not _is_whole(other)
        else:
            readable = not other.located and (not first.located or other.text[:1] in ("", "/"))
        if not readable:
            return None
        text += f"/{other.text}" if first.is_pathname else other.text
    return first._replace(text=text)


def _itself(paths: list[_Path]) -> _Path:
    return paths[0]


_Function = Callable[[list[_Path]], _Path | None]
_FUNCTIONS: dict[str, _Function] = {
    "File.expand_path": _expanded,
    "File.join": _joined,
    "File.dirname": _parent,
    "Pathname": _itself,
    "Pathname.new": _itself,
    "Path.expand": _expanded,
    "Path.join": _joined,
    "Path.dirname": _parent,
}
# The methods of a ``Pathname``, and ``freeze``.
_METHODS: dict[str, _Function] = {
    "expand_path": _expanded,
    "join": _added,
    "dirname": _parent,
    "parent": _parent,
    "to_s": _itself,
    "freeze": _itself,
}


class _Reader:
    """Reads the expressions of one piece of code."""

    def __init__(self, code: Code, scan: Callable[[str], Code]) -> None:
        self.code = code
        self.scan = scan

    def value(self, start: int, end: int) -> _Path | None:
        """What ``tokens[start:end]`` gives, ``None`` when that is not read."""
        if end - start > _LONGEST_EXPRESSION:
            return None
        path, at = self._operand(start, end)
        while path and at < end:
            operator = self.code.text(at)
            if operator == "|>":
                path, at = self._operand(at + 1, end, piped=[path])
            else:
                operand, at = self._operand(at + 1, end)
                known = operand and operator in ("+", "/", "<>")
                path = _added([path, operand]) if operand and known else None
        return path

    def _operand(
        self, at: int, end: int, piped: list[_Path] | None = None
    ) -> tuple[_Path | None, int]:
        """The value at ``at`` with the methods called on it, and the position after them.

        ``piped`` is the first argument of a function that ``|>`` gives it.
        """
        code = self.code
        name = code.text(at) if at < end else ""
        path = None
        after = at + 1
        if name == "(":
            path, after = self.value(at + 1, code.closes[at]), code.closes[at] + 1
        elif name in _HERE:
            path = _HERE[name]
        elif name in ("File", "Path", "Pathname"):
            if code.text(after) == ".":
                name = f"{name}.{code.text(after + 1)}"
                after += 2
            path, after = self._call(_FUNCTIONS.get(name), piped or [], after)
            path = path and path._replace(is_pathname=name.startswith("Pathname"))
        elif at < end and code.kind(at) is Kind.STRING:
            path = self._string(code.tokens[at])
        while path and after < end and code.text(after) == ".":
            name = code.text(after + 1)
            is_pathname = path.is_pathname and name != "to_s"
            path, after = self._call(_METHODS.get(name), [path], after + 2)
            path = path and path._replace(is_pathname=is_pathname)
        return path, after

    def _call(
        self, function: _Function | None, paths: list[_Path], at: int
    ) -> tuple[_Path | None, int]:
        """Call ``function`` on ``paths`` and the arguments whose bracket is at ``at``."""
        code = self.code
        arguments: list[_Path | None] = [*paths]
        after = at
        if code.text(at) == "(":
            after = code.closes[at] + 1
            for start, end in code.split(at + 1, code.closes[at]):
                # ``File.join`` takes its parts as a list as well.
                in_list = code.enclosed(start, end, "[")
                parts = code.split(start + 1, end - 1) if in_list else [(start, end)]
                arguments += [self.value(*part) for part in parts]
        read = [path for path in arguments if path]
        if function is None or not read or len(read) < len(arguments):
            return None, after
        return function(read), after

    def _string(self, token: Token) -> _Path | None:
        if token.readable:
            return _Path(token.text)
        interpolated = _INTERPOLATED_RE.fullmatch(token.text)
        if interpolated is None:
            return None
        code = self.scan(interpolated[1])
        path = _Reader(code, self.scan).value(0, len(code.tokens))
        return path and _added([path._replace(is_pathname=False), _Path(interpolated[2])])


def static_path(code: Code, start: int, end: int, scan: Callable[[str], Code]) -> str:
    """The path that ``tokens[start:end]`` is, or an empty string when it is not read.

    A string literal is the path it holds. One computed from the place of the
    file is relative to the directory of the file. ``scan`` gives the tokens
    of a source text in the language of ``code``.
    """
    path = _Reader(code, scan).value(start, end)
    if path is None or len(path.text) > LONGEST_NAMED_VALUE:
        return ""
    return posixpath.normpath(path.text) if path.located else path.text.strip()
