"""Ruby source text → tokens, and the calls in them, for Gemfile and gemspec.

The scanner knows Ruby's comments (``#``, ``=begin`` … ``=end``, ``__END__``)
and its literals: quoted strings with the code they interpolate, ``%q<…>`` and
its relatives, heredocs, regular expressions, symbols. Nothing is evaluated.

Ruby decides from what comes before whether ``/`` divides or opens a regular
expression, ``%`` and ``<<`` likewise, and whether ``if`` opens a block or
qualifies the statement before it. The scanner asks the same question, in
:func:`_ends_value`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from licenseal.discovery._tokens import Code, Kind, Range, Scanner, Token

# White space, comments, and a line break that a backslash takes away.
_BLANK_RE = re.compile(r"(?:[^\S\n]|\\\r?\n|#[^\n]*+)++")
_BLOCK_COMMENT_RE = re.compile(r"=begin(?!\w)")
_BLOCK_COMMENT_END_RE = re.compile(r"^=end(?!\w)[^\n]*+", re.MULTILINE)
_DATA_RE = re.compile(r"__END__\r?(?:\n|\Z)")
_HEREDOC_RE = re.compile(r"""<<[~-]?(["'`]?)([^\W\d]\w*+)\1""")
_PERCENT_RE = re.compile(r"%([qQwWiIrsx]?)([^\w\s])")
_CHARACTER_RE = re.compile(r"\?(?:\\\S|[^\s\\])(?!\w)")
_LABEL_RE = re.compile(r"([^\W\d]\w*+[?!]?):(?!:)")
_SYMBOL_RE = re.compile(r":(?!:)([^\W\d]\w*+(?:[?!](?!=))?|\[\]=?|[+\-*/<>=!~%&|^]++)")
_NAME_RE = re.compile(r"(?:@@?+|\$)?+[^\W\d]\w*+(?:[?!](?![=~]))?|\$(?:\d++|-\w|[^\s\w])")
_NUMBER_RE = re.compile(r"\d\w*+(?:\.\d\w*+)*+")
# ``def name(args) = expression``, which no ``end`` closes.
_ENDLESS_DEF_RE = re.compile(r"def[ \t]++[\w.]++[?!]?[ \t]*+(?:\([^()\n]*+\))?[ \t]*+=[ \t]")

# The operators of more than one character that must not be read as several.
_LONG_OPERATORS = ("=>", "**", "&.", "::", "..", "==", "=~", "!=", "&&", "||", "<<", "->", "+=")

_DELIMITERS = {"(": ")", "[": "]", "{": "}", "<": ">"}
# What a ``%`` literal is, by the letter after the percent sign.
_PERCENT_KINDS = {
    "": Kind.STRING,
    "q": Kind.STRING,
    "Q": Kind.STRING,
    "w": Kind.WORDS,
    "W": Kind.WORDS,
    "i": Kind.WORDS,
    "I": Kind.WORDS,
}

_BLOCK_KEYWORDS = frozenset({"case", "begin", "def", "class", "module", "for"})
# These open a block at the start of an expression and qualify a statement
# after one.
_MODIFIER_KEYWORDS = frozenset({"if", "unless", "while", "until"})
_LOOP_KEYWORDS = frozenset({"while", "until", "for"})
# Keywords an expression follows.
_LEADING_KEYWORDS = (
    _BLOCK_KEYWORDS
    | _MODIFIER_KEYWORDS
    | {"and", "or", "not", "then", "else", "elsif", "when", "in", "rescue", "ensure"}
)
# A statement can end after one of these.
_JUMP_KEYWORDS = frozenset({"return", "next", "break", "redo", "retry"})
# Keywords that end the arguments of a call written without parentheses.
_AFTER_CALL_KEYWORDS = _MODIFIER_KEYWORDS | {"and", "or", "then", "rescue"}
# A statement does not end at a line break after one of these.
_CONTINUING_OPERATORS = frozenset({",", "=>", "=", "+", "&&", "||", ".", "&."})


def _ends_value(token: Token | None) -> bool:
    """Whether an expression can end with ``token``."""
    if token is None:
        return False
    if token.kind is Kind.NAME:
        return token.text not in _LEADING_KEYWORDS
    return token.kind not in (Kind.LABEL, Kind.OPERATOR, Kind.OPEN, Kind.BREAK)


class _Scanner(Scanner):
    """One pass over a Ruby source text."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        # The terminators of the heredocs opened on the current line.
        self.heredocs: list[str] = []
        # Set between ``while`` / ``until`` / ``for`` and the ``do`` that
        # belongs to it.
        self.loop_header = False

    def scan(self) -> Code:
        """Tokenize the whole text."""
        source = self.source
        while self.at < len(source):
            if (self.at == 0 or source[self.at - 1] == "\n") and source[self.at] in "=_":
                if _DATA_RE.match(source, self.at):
                    break
                if _BLOCK_COMMENT_RE.match(source, self.at):
                    end = _BLOCK_COMMENT_END_RE.search(source, self.at)
                    self.ended = self.ended and end is not None
                    self.at = end.end() if end else len(source)
                    continue
            blank = _BLANK_RE.match(source, self.at)
            if blank:
                self.at = blank.end()
            elif source[self.at] in "\n;":
                self._statement_end()
            else:
                self._token()
        return Code(self.tokens, ended=self.ended)

    def _statement_end(self) -> None:
        line_ended = self.source[self.at] == "\n"
        previous = self.tokens[-1] if self.tokens else None
        goes_on = previous is None or (
            previous.kind in (Kind.BREAK, Kind.LABEL)
            or (previous.kind is Kind.OPERATOR and previous.text in _CONTINUING_OPERATORS)
        )
        if not (line_ended and goes_on):
            self.tokens.append(Token(Kind.BREAK, ""))
            self.loop_header = False
        self.at += 1
        if line_ended:
            for name in self.heredocs:
                self._skip_heredoc_body(name)
            self.heredocs = []

    def _skip_heredoc_body(self, name: str) -> None:
        if self.ended:
            terminator = re.compile(rf"^[ \t]*+{re.escape(name)}\r?$", re.MULTILINE)
            end = terminator.search(self.source, self.at)
            self.ended = end is not None
            self.at = end.end() if end else self.at

    def _token(self) -> None:
        source, at = self.source, self.at
        previous = self.tokens[-1] if self.tokens else None
        character, following = source[at], source[at + 1 : at + 2]
        after_value = _ends_value(previous)
        # Whether a character that opens a literal and is an operator too
        # opens a literal here. After a name, with white space before the
        # character and none after it, Ruby takes it for an argument.
        opens_literal = not after_value or (
            previous is not None
            and previous.kind is Kind.NAME
            and source[at - 1].isspace()
            and not (following.isspace() or following == "=")
        )
        if character in "\"'":
            self._quoted(character)
        elif character == "`":
            self.literal(Kind.OTHER, at + 1, "", "`", interpolates=True)
        elif opens_literal and character == "/":
            self.literal(Kind.OTHER, at + 1, "", "/", interpolates=True)
            self._skip_flags()
        elif opens_literal and (percent := _PERCENT_RE.match(source, at)):
            self._percent(percent)
        elif opens_literal and (heredoc := _HEREDOC_RE.match(source, at)):
            self.heredocs.append(heredoc.group(2))
            self.add(Kind.STRING, "", heredoc.end(), readable=False)
        elif not after_value and (literal := _CHARACTER_RE.match(source, at)):
            self.add(Kind.OTHER, literal.group(), literal.end())
        elif character == ":" and following in ('"', "'"):
            self.literal(Kind.SYMBOL, at + 2, "", following, interpolates=following == '"')
        elif symbol := _SYMBOL_RE.match(source, at):
            self.add(Kind.SYMBOL, symbol.group(1), symbol.end())
        elif label := _LABEL_RE.match(source, at):
            self.add(Kind.LABEL, label.group(1), label.end())
        elif name := _NAME_RE.match(source, at):
            self._name(name.group(), name.end(), previous)
        elif number := _NUMBER_RE.match(source, at):
            self.add(Kind.OTHER, number.group(), number.end())
        elif character in "([{":
            self.add(Kind.OPEN, character, at + 1)
        elif character in ")]}":
            self.add(Kind.CLOSE, character, at + 1)
        else:
            text = next(
                (text for text in _LONG_OPERATORS if source.startswith(text, at)), character
            )
            # ``.name`` on a line of its own goes on with the statement above.
            if text in (".", "&.") and previous is not None and previous.kind is Kind.BREAK:
                self.tokens.pop()
            self.add(Kind.OPERATOR, text, at + len(text))

    def _name(self, text: str, end: int, previous: Token | None) -> None:
        kind = Kind.NAME
        if previous is not None and previous.kind is Kind.OPERATOR and previous.text in (".", "&."):
            # A method's name, whatever keyword it is spelled like.
            pass
        elif text == "end":
            kind = Kind.CLOSE
        elif text == "do":
            kind = Kind.NAME if self.loop_header else Kind.OPEN
            self.loop_header = False
        elif text in _MODIFIER_KEYWORDS:
            qualifies = _ends_value(previous) or (
                previous is not None and previous.text in _JUMP_KEYWORDS
            )
            kind = Kind.NAME if qualifies else Kind.OPEN
        elif text in _BLOCK_KEYWORDS:
            endless = text == "def" and _ENDLESS_DEF_RE.match(self.source, self.at)
            kind = Kind.NAME if endless else Kind.OPEN
        if kind is Kind.OPEN and text in _LOOP_KEYWORDS:
            self.loop_header = True
        self.add(kind, text, end)

    def _percent(self, percent: re.Match[str]) -> None:
        letter, opener = percent.groups()
        self.literal(
            _PERCENT_KINDS.get(letter, Kind.OTHER),
            percent.end(),
            opener,
            _DELIMITERS.get(opener, opener),
            interpolates=letter not in ("q", "w", "i"),
        )
        if letter == "r":
            self._skip_flags()

    def _skip_flags(self) -> None:
        while self.source[self.at : self.at + 1].isalpha():
            self.at += 1

    def _quoted(self, quote: str) -> None:
        self.literal(Kind.STRING, self.at + 1, "", quote, interpolates=quote == '"')
        # ``"git": value`` is a keyword argument too.
        string = self.tokens[-1]
        after = self.source[self.at : self.at + 2]
        if string.kind is Kind.STRING and after.startswith(":") and after != "::":
            self.tokens[-1] = string._replace(kind=Kind.LABEL)
            self.at += 1


def read_ruby(text: str) -> Code:
    """The tokens of a Ruby source text."""
    return _Scanner(text).scan()


@dataclass
class Call:
    """The arguments of one method call, each a range of the code's tokens."""

    # The position after the call.
    end: int
    positional: list[Range] = field(default_factory=list)
    # ``git: "…"`` and ``:git => "…"`` alike.
    options: dict[str, Range] = field(default_factory=dict)
    # Whether it has options that are known only when the code runs
    # (``**options``).
    unread_options: bool = False


def _argument_ranges(code: Code, name: int) -> tuple[list[Range], int]:
    """The arguments of the call whose name is at ``name``, and the position after them."""
    start = name + 1
    if code.text(start) == "(":
        close = code.closes[start]
        # In ``gem ("a"), "1.0"`` and ``path (a) + b`` the parentheses belong
        # to the first argument.
        if not (code.tokens[start].spaced and code.kind(close + 1) is Kind.OPERATOR):
            return code.split(start + 1, close), close + 1
    at = start
    while at < len(code.tokens) and code.tokens[at].kind not in (Kind.BREAK, Kind.CLOSE):
        if code.text(at) == "do" or (
            code.kind(at) is Kind.NAME and code.text(at) in _AFTER_CALL_KEYWORDS
        ):
            break
        at = code.closes[at] + 1
    return code.split(start, at), at


def read_call(code: Code, name: int) -> Call:
    """The arguments of the call whose name is at position ``name``."""
    pending, end = _argument_ranges(code, name)
    call = Call(end)
    pending.reverse()
    while pending:
        start, stop = pending.pop()
        token = code.tokens[start]
        if token.kind is Kind.LABEL:
            call.options[token.text] = (start + 1, stop)
        elif code.text(start + 1) == "=>" and token.kind in (Kind.SYMBOL, Kind.STRING):
            call.options[token.text] = (start + 2, stop)
        elif code.enclosed(start, stop, "{") or code.enclosed(start, stop, "("):
            # Options written as a hash, braces and all, or an argument in
            # parentheses.
            pending.extend(reversed(code.split(start + 1, stop - 1)))
        elif code.text(start) == "**":
            call.unread_options = True
        else:
            call.positional.append((start, stop))
    return call


def _without_freeze(code: Code, start: int, end: int) -> int:
    """The end of ``tokens[start:end]`` without a ``.freeze`` after it."""
    frozen = code.text(end - 1) == "freeze" and code.text(end - 2) == "."
    return end - 2 if frozen and end - 2 > start else end


def _literal(code: Code, start: int, end: int, *kinds: Kind) -> Token | None:
    """The token of ``tokens[start:end]`` when that is one readable literal of ``kinds``."""
    if _without_freeze(code, start, end) - start != 1:
        return None
    token = code.tokens[start]
    return token if token.kind in kinds and token.readable else None


def read_string(code: Code, start: int, end: int) -> str:
    """The string ``tokens[start:end]`` is, empty for anything else."""
    literal = _literal(code, start, end, Kind.STRING)
    return literal.text.strip() if literal else ""


def read_strings(code: Code, start: int, end: int) -> list[str] | None:
    """The strings an argument names, or ``None`` when it is not made of literals.

    A string or a symbol is one; a word list, or an array of strings and
    symbols, is all of its elements. A splat before a list changes nothing.
    """
    if code.text(start) == "*":
        start += 1
    end = _without_freeze(code, start, end)
    words = _literal(code, start, end, Kind.WORDS)
    if words:
        return words.text.split()
    is_array = code.enclosed(start, end, "[")
    parts = code.split(start + 1, end - 1) if is_array else [(start, end)]
    literals = [_literal(code, *part, Kind.STRING, Kind.SYMBOL) for part in parts]
    return None if None in literals else [literal.text.strip() for literal in literals if literal]


def _arms(code: Code, start: int, end: int) -> list[Range]:
    """An argument, or both arms of one that is ``condition ? one : other``."""
    parts = code.split(start, end, "?")
    arms = code.split(*parts[1], ":") if len(parts) == 2 else []
    return arms if len(arms) == 2 else [(start, end)]


def read_requirements(code: Code, arguments: list[Range]) -> tuple[list[list[str]], list[Range]]:
    """The version requirements of a gem, and the arguments that are not made of literals.

    Which arm of ``condition ? "~> 2.0" : "~> 1.0"`` applies is known only
    when the code runs, so such an argument gives two lists of requirements,
    as two calls in the branches of an ``if`` do. A second one is not read.
    """
    lists: list[list[str]] = [[]]
    unread: list[Range] = []
    for argument in arguments:
        arms = [read_strings(code, *arm) for arm in _arms(code, *argument)]
        read = [arm for arm in arms if arm is not None]
        if len(read) < len(arms) or len(read) * len(lists) > 2:
            unread.append(argument)
        elif len(read) == 2:
            lists = [lists[0] + arm for arm in read]
        else:
            for requirements in lists:
                requirements += read[0]
    return lists, unread


def assigned_value(code: Code, attributes: tuple[str, ...]) -> Range | None:
    """What the last ``receiver.attribute = value`` for one of ``attributes`` assigns."""
    found = None
    for at in range(1, len(code.tokens) - 1):
        if code.text(at) in attributes and code.text(at - 1) == "." and code.text(at + 1) == "=":
            found = at + 1
    if found is None:
        return None
    _, end = _argument_ranges(code, found)
    return found + 1, end
