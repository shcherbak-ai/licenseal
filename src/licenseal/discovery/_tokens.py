"""Tokens of the manifests that are program code: Ruby, Elixir, and Erlang.

A Gemfile, a ``mix.exs``, or a ``rebar.config`` is source code, which
licenseal reads and never runs. A pattern applied to the text takes a comment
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

from collections import Counter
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


# What a parser records on a manifest with code that does not end where it
# should.
UNENDED = "a string or another literal that is not closed"
UNPAIRED = "a bracket or a block that is not closed"

# What closes an opening token. Any other one opens a block, up to ``end``.
_CLOSERS = {"(": ")", "[": "]", "{": "}", "%{": "}", "<<": ">>"}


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

    def split(self, start: int, end: int, separator: str = ",") -> list[tuple[int, int]]:
        """The parts of ``tokens[start:end]`` between the separators of its own level.

        Statement ends around a part are not part of it, and an empty part (a
        trailing comma) is left out.
        """
        parts: list[tuple[int, int]] = []
        at = first = start
        while at <= end:
            if at == end or self.text(at) == separator:
                part = self.trimmed(first, at)
                if part[0] < part[1]:
                    parts.append(part)
                first = at + 1
            at = min(self.closes[at] + 1, end) if at < end else at + 1
        return parts

    def trimmed(self, start: int, end: int) -> tuple[int, int]:
        """``start`` and ``end`` without the statement ends at either side."""
        while start < end and self.tokens[start].kind is Kind.BREAK:
            start += 1
        while start < end and self.tokens[end - 1].kind is Kind.BREAK:
            end -= 1
        return start, end

    def enclosed(self, start: int, end: int, opener: str) -> bool:
        """Whether ``tokens[start:end]`` is one ``opener`` … bracket and what it holds."""
        return end - start > 1 and self.text(start) == opener and self.closes[start] == end - 1
