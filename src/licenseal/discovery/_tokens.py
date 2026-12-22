"""Tokens of the manifests that are program code: Ruby, Elixir, Erlang, Make, and Gradle.

A Gemfile, a ``mix.exs``, a ``rebar.config``, a Makefile, or a ``build.gradle``
is source code, which licenseal reads and never runs. A pattern applied to the text takes a comment
for code, a bracket inside a string for a bracket, and a line break for the
end of a call. So each format has a scanner that turns the text into tokens
first, by its own rules for comments and literals, and the parsers look at
tokens only.

:class:`Code` is what the parsers work on: the tokens, and for each opening
one the position of the one that closes it. Everything here and in the
scanners takes time in proportion to the length of the text, whatever the
text is, and nothing recurses into it: a manifest is untrusted input.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection
from enum import Enum
from typing import NamedTuple


class Kind(Enum):
    """What a token is."""

    NAME = "name"
    STRING = "string"
    # A Ruby symbol, an Elixir or Erlang atom.
    SYMBOL = "symbol"
    # The key of a keyword argument: ``git:``.
    LABEL = "label"
    # A list of words written as one literal: ``%w[a b]``, ``~w(a b)``. The
    # text holds the words with one space between them.
    WORDS = "words"
    # A literal no parser has a use for: a number, a regular expression.
    OTHER = "other"
    OPERATOR = "operator"
    OPEN = "open"
    CLOSE = "close"
    # The end of a statement.
    BREAK = "break"


class Token(NamedTuple):
    """One token.

    ``text`` is the value of a literal and the source text of anything else.
    A literal whose value is known only when the code runs (it interpolates
    an expression) is not ``readable``; its ``text`` is the source text.
    ``spaced`` says whether white space comes before the token.
    """

    kind: Kind
    text: str
    readable: bool = True
    spaced: bool = False


# A part of the code: the position of its first token, and the one after its
# last.
Range = tuple[int, int]

# What a parser records on a manifest with code that does not end where it
# should.
UNENDED = "a string or another literal that is not closed"
UNPAIRED = "a bracket or a block that is not closed"

# The longest value that a parser takes from another place of the file for a
# name in a declaration. No version, URL, or path is as long, and a longer one
# would be repeated in memory for each declaration that names it.
LONGEST_NAMED_VALUE = 1_000

# What closes an opening token. Any other one opens a block, up to ``end``.
_CLOSERS = {"(": ")", "[": "]", "{": "}", "%{": "}", "<<": ">>", "$(": ")", "${": "}"}


def _closer(token: Token) -> str:
    """The text of the token that closes ``token``."""
    return _CLOSERS.get(token.text, "end")


class Code:
    """The tokens of one piece of code, with its brackets and blocks paired.

    ``closes`` holds, at the position of an opening token, the position of
    the one that closes it. ``paired`` is False when some opening token has
    none, or some closing token closes nothing: an opening token without its
    closing one is then taken to reach as far as the code around it does.
    ``ended`` is False when the scanner found no end of a literal, and
    skipped the line it starts on.
    """

    def __init__(self, tokens: list[Token], *, ended: bool = True) -> None:
        self.tokens = tokens
        self.closes = list(range(len(tokens)))
        self.ended = ended
        self.paired = True
        opened: list[int] = []
        # How many of the open ones each closing text would close, so that a
        # closing token nothing opened is known without a search.
        awaited: Counter[str] = Counter()
        for at, token in enumerate(tokens):
            if token.kind is Kind.OPEN:
                opened.append(at)
                awaited[_closer(token)] += 1
            elif token.kind is Kind.CLOSE:
                if not awaited[token.text]:
                    self.paired = False
                    continue
                while (closer := _closer(tokens[opened[-1]])) != token.text:
                    self.closes[opened.pop()] = at - 1
                    awaited[closer] -= 1
                    self.paired = False
                self.closes[opened.pop()] = at
                awaited[token.text] -= 1
        for at in opened:
            self.closes[at] = len(tokens) - 1
            self.paired = False

    def text(self, at: int) -> str:
        """The text of the token at ``at`` when it is not a literal, else an empty string.

        Empty for a position outside the code as well, so that a parser can
        look at the token before the first one and after the last one.
        """
        if not 0 <= at < len(self.tokens):
            return ""
        token = self.tokens[at]
        structural = (Kind.NAME, Kind.OPERATOR, Kind.OPEN, Kind.CLOSE)
        return token.text if token.kind in structural else ""

    def kind(self, at: int) -> Kind | None:
        """The kind of the token at ``at``, ``None`` for a position outside the code."""
        return self.tokens[at].kind if 0 <= at < len(self.tokens) else None

    def split(self, start: int, end: int, separator: str = ",") -> list[Range]:
        """The parts of ``tokens[start:end]`` between the separators of its own level.

        Statement ends around a part are not part of it, and an empty part (a
        trailing comma) is left out.
        """
        parts: list[Range] = []
        at = first = start
        while at <= end:
            if at == end or self.text(at) == separator:
                part = self.trimmed(first, at)
                if part[0] < part[1]:
                    parts.append(part)
                first = at + 1
            at = min(self.closes[at] + 1, end) if at < end else at + 1
        return parts

    def trimmed(self, start: int, end: int) -> Range:
        """``start`` and ``end`` without the statement ends at either side."""
        while start < end and self.tokens[start].kind is Kind.BREAK:
            start += 1
        while start < end and self.tokens[end - 1].kind is Kind.BREAK:
            end -= 1
        return start, end

    def enclosed(self, start: int, end: int, opener: str) -> bool:
        """Whether ``tokens[start:end]`` is one ``opener`` … bracket and what it holds."""
        return end - start > 1 and self.text(start) == opener and self.closes[start] == end - 1

    def is_text(self, start: int, end: int, names: Collection[str]) -> bool:
        """Whether an expression can only give a string, and not options for a dependency.

        True when it has no names but ``names``, those of what reads the
        environment or a file, and nothing that writes options out.
        """
        return all(
            token.text in names
            if token.kind is Kind.NAME
            else token.kind is not Kind.LABEL and token.text not in ("=>", "{")
            for token in self.tokens[start:end]
        )


# The body of a literal without code in it (Ruby and Elixir write ``#{…}``,
# Ruby ``#@name`` as well) and without an escape that stands for another
# character than the one after the backslash.
_PLAIN_BODY_RE = re.compile(r"(?:[^\\#]|\\[^\w\s]|#(?![{@$]))*+")
_CODED_ESCAPE_RE = re.compile(r"\\[\w\s]")
_ESCAPE_RE = re.compile(r"\\(.)", re.DOTALL)
_QUOTE_ESCAPE_RE = re.compile(r"\\(['\\])")


class Scanner:
    """The state of one pass over a source text, and what all scanners do alike."""

    # What opens code in a literal, and what a body without any matches.
    interpolation = "#{"
    plain_body = _PLAIN_BODY_RE

    def __init__(self, text: str) -> None:
        self.source = text
        self.at = 0
        self.tokens: list[Token] = []
        # False from the first literal on that has no end. The rest of that
        # line is skipped, and the end of a later literal is looked for on its
        # own line only: the file must not be searched to its end twice.
        self.ended = True
        # The end of the line last asked for (see ``line_end``).
        self._line_end = -1

    def add(self, kind: Kind, text: str, end: int, *, readable: bool = True) -> None:
        """Add the token between the current position and ``end``."""
        spaced = self.at > 0 and self.source[self.at - 1].isspace()
        self.tokens.append(Token(kind, text, readable, spaced))
        self.at = end

    def literal(
        self,
        kind: Kind,
        start: int,
        opener: str,
        closer: str,
        *,
        interpolates: bool,
        escapes: bool = False,
        one_line: bool = False,
    ) -> None:
        """Add the literal whose body starts at ``start`` and ends before ``closer``.

        ``opener`` is the delimiter that can stand in the body in a pair with
        ``closer``, empty when none can. ``interpolates`` says whether the
        body can hold code. Such a body has escapes (``\\n``) too; ``escapes``
        is for one that has escapes alone. In any other body a backslash is a
        character, except before a quote or another backslash. ``one_line``
        is for a literal that has to end on the line it starts on.
        """
        limit = self.line_end() if one_line or not self.ended else len(self.source)
        end = self._body_end(start, limit, opener, closer, interpolates)
        if end < 0:
            self.skip_unended()
            return
        body = self.source[start:end]
        readable = True
        if interpolates:
            readable = self.plain_body.fullmatch(body) is not None
        elif escapes:
            readable = _CODED_ESCAPE_RE.search(body) is None
        value = (_ESCAPE_RE if interpolates or escapes else _QUOTE_ESCAPE_RE).sub(r"\1", body)
        if kind is Kind.WORDS:
            readable = readable and "\\" not in body
            value = " ".join(body.split())
        self.add(kind, value if readable else body, end + 1, readable=readable)

    def skip_unended(self) -> None:
        """Skip the line of a literal that has no end."""
        self.ended = False
        self.add(Kind.OTHER, "", self.line_end())

    def line_end(self) -> int:
        """The end of the current line."""
        if self.at > self._line_end:
            end = self.source.find("\n", self.at)
            self._line_end = len(self.source) if end < 0 else end
        return self._line_end

    def _body_end(
        self, at: int, limit: int, opener: str, closer: str, interpolates: bool | None
    ) -> int:
        """The position of the delimiter that ends a literal, or -1.

        Delimiters that come in pairs can stand in the body in pairs, and
        interpolated code can hold literals of its own.
        """
        # The open levels around the current one: what nests in each, what
        # closes it, and whether it interpolates (``None`` for code).
        outer: list[tuple[str, str, bool | None]] = []
        while at < limit:
            character = self.source[at]
            if character == "\\":
                at += 1
            elif character == closer:
                if not outer:
                    return at
                opener, closer, interpolates = outer.pop()
            elif character == opener:
                outer.append((opener, closer, interpolates))
            elif interpolates is None and character in "\"'`":
                outer.append((opener, closer, interpolates))
                opener, closer, interpolates = "", character, character != "'"
            elif interpolates and self.source.startswith(self.interpolation, at):
                outer.append((opener, closer, interpolates))
                opener, closer, interpolates = "{", "}", None
                at += 1
            at += 1
        return -1
