"""Erlang terms → tokens, for ``rebar.config`` and ``rebar.lock``.

Both files are a sequence of terms, each ended by a dot. The scanner knows
Erlang's comments (``%``) and its literals: strings, quoted atoms, and
character literals (``$%``), any of which can hold a character that means
something else outside it.
"""

from __future__ import annotations

import re
from pathlib import Path

from licenseal.discovery._origin import UNRECORDED, git_origin, path_origin
from licenseal.discovery._tokens import Code, Kind, Range, Scanner, Token

_BLANK_RE = re.compile(r"(?:\s|%[^\n]*+)++")
_ATOM_RE = re.compile(r"[a-z][\w@]*+")
_VARIABLE_RE = re.compile(r"[^\W\d]\w*+")
_NUMBER_RE = re.compile(r"[0-9]\w*+(?:\.[0-9]\w*+)?")
_CHARACTER_RE = re.compile(r"\$(?:\\(?:\^.|.)|[^\\])", re.DOTALL)
# The dot that ends a term, as opposed to the one in ``a.b``.
_TERM_END_RE = re.compile(r"\.(?=[\s%]|\Z)")

_OPENERS = ("<<", "(", "[", "{")
_CLOSERS = (">>", ")", "]", "}")


class _Scanner(Scanner):
    """One pass over a file of Erlang terms."""

    def scan(self) -> list[Code]:
        """Tokenize the whole text: the code of each term.

        A bracket that a term leaves open is closed at the end of the term,
        so the terms after it are read whatever one of them is.
        """
        terms: list[list[Token]] = []
        while self.at < len(self.source):
            blank = _BLANK_RE.match(self.source, self.at)
            if blank:
                self.at = blank.end()
            elif _TERM_END_RE.match(self.source, self.at):
                self.at += 1
                terms.append(self.tokens)
                self.tokens = []
            else:
                self._token()
        terms.append(self.tokens)
        return [Code(tokens, ended=self.ended) for tokens in terms if tokens]

    def _token(self) -> None:
        source, at = self.source, self.at
        character = source[at]
        if character in "\"'":
            kind = Kind.STRING if character == '"' else Kind.SYMBOL
            self.literal(kind, at + 1, "", character, interpolates=False, escapes=True)
            return
        for pattern, kind in (
            (_ATOM_RE, Kind.SYMBOL),
            (_VARIABLE_RE, Kind.NAME),
            (_NUMBER_RE, Kind.OTHER),
            (_CHARACTER_RE, Kind.OTHER),
        ):
            match = pattern.match(source, at)
            if match:
                self.add(kind, match.group(), match.end())
                return
        for brackets, kind in ((_OPENERS, Kind.OPEN), (_CLOSERS, Kind.CLOSE)):
            text = next((text for text in brackets if source.startswith(text, at)), "")
            if text:
                self.add(kind, text, at + len(text))
                return
        self.add(Kind.OPERATOR, character, at + 1)


def read_terms(text: str) -> list[Code]:
    """The tokens of each term of a file of Erlang terms."""
    return _Scanner(text).scan()


def read_text(code: Code, start: int, end: int) -> str:
    """The string that ``tokens[start:end]`` is, ``"…"`` or ``<<"…">>``, or an empty one."""
    if code.enclosed(start, end, "<<"):
        start, end = start + 1, end - 1
    if end - start != 1 or code.kind(start) is not Kind.STRING:
        return ""
    token = code.tokens[start]
    return token.text.strip() if token.readable else ""


def read_atom(code: Code, start: int, end: int) -> str:
    """The atom that ``tokens[start:end]`` is, or an empty string."""
    if end - start != 1 or code.kind(start) is not Kind.SYMBOL:
        return ""
    token = code.tokens[start]
    return token.text if token.readable else ""


def tuple_parts(code: Code, start: int, end: int) -> list[Range]:
    """The elements of the tuple that ``tokens[start:end]`` is, none for anything else."""
    return code.split(start + 1, end - 1) if code.enclosed(start, end, "{") else []


def source_origin(code: Code, start: int, end: int, base_dir: Path, scan_root: Path) -> str | None:
    """Origin of a dependency source that is not a Hex package.

    ``tokens[start:end]`` is the source tuple of a ``rebar.config`` or
    ``rebar.lock`` entry in ``base_dir``. ``{path, "dir", …}`` is the path, or
    ``None`` when the scan reads it. Every other tuple is read as a
    source-control source, such as ``{git, "url", {ref, "sha"}}``:
    ``git_subdir`` is a git repository, and any other keeps its own name. When
    the tuple holds no location the origin says only that the source is not
    recorded.
    """
    parts = tuple_parts(code, start, end)
    location = read_text(code, *parts[1]) if len(parts) > 1 else ""
    if not location:
        return UNRECORDED
    method = read_atom(code, *parts[0])
    if method == "path":
        return path_origin(location, base_dir, scan_root)
    revision = ""
    for part in parts[2:]:
        # ``{ref, "sha"}``, ``{tag, "v1"}``, ``{branch, "main"}``
        pair = tuple_parts(code, *part)
        if len(pair) == 2 and read_atom(code, *pair[0]) in ("ref", "tag", "branch"):
            revision = revision or read_text(code, *pair[1])
    return git_origin(location, revision, vcs="git" if method.startswith("git") else method)
