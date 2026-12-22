"""Groovy and Kotlin source text → tokens, and the names in it with a static value.

The scanner knows what a ``build.gradle`` and a ``build.gradle.kts`` can hold:
comments (Kotlin's nest), strings in one and in three quotes with the code
they interpolate, Groovy's slashy strings, and Kotlin's names in backticks.
Nothing is evaluated.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator

from licenseal.discovery._tokens import LONGEST_NAMED_VALUE, Code, Kind, Scanner, Token

# White space, a line comment, and a line break that a backslash takes away.
_BLANK_RE = re.compile(r"(?:[^\S\n]|\\\r?\n|//[^\n]*+)++")
_COMMENT_EDGE_RE = re.compile(r"/\*|\*/")
_LABEL_RE = re.compile(r"([^\W\d]\w*+):(?!:)")
_NAME_RE = re.compile(r"[^\W\d]\w*+|`([^`\n]++)`")
_NUMBER_RE = re.compile(r"\d\w*+(?:\.\d\w*+)*+")
# A string in three quotes. Kotlin knows no escapes in one, and of the quotes
# that end it the last three are the delimiter.
_TRIPLE_GROOVY_RE = re.compile(
    r'"""((?:[^\\"]|\\.|"(?!""))*+)"""' r"|'''((?:[^\\']|\\.|'(?!''))*+)'''", re.DOTALL
)
_TRIPLE_KOTLIN_RE = re.compile(r'"""((?:[^"]|"(?!""))*+"*?)"""(?!")')
# A body without interpolated code (``$name``, ``${…}``), and without an escape
# that stands for another character than the one after the backslash.
_PLAIN_BODY_RE = re.compile(r"(?:[^\\$]|\\[^\w\s]|\$(?![\w{]))*+")

# The operators of more than one character that must not be read as several.
_LONG_OPERATORS = ("->", "?.", "?:", "==", "!=", "<=", ">=", "+=", "-=", "&&", "||", "::", "..")
# A statement does not end at a line break after one of these, nor before one
# of the second set.
_CONTINUING_OPERATORS = frozenset({",", "=", "+", "&&", "||", "?", ":", "?:", ".", "?."})
_LEADING_OPERATORS = frozenset({".", "?.", "?:", "&&", "||"})

# The blocks whose code sets names for the whole build file, or for the
# declarations in the same block.
_NAMING_BLOCKS = frozenset({"ext", "buildscript", "allprojects", "dependencies"})
# ``ext.version = …`` and ``project.version = …`` set such a name too.
_NAMING_RECEIVERS = frozenset({"ext", "project"})

# What a statement holds before the parentheses that declare names: those of a
# function, of a loop, of a value taken apart. A Groovy method can have the
# type of its result there and nothing else.
_DECLARING_RE = re.compile(
    r"fun|for|catch|class|constructor|val|var|def|void|boolean|int|static|final|private|public"
    r"|protected"
)
_TYPE_END_RE = re.compile(r"[A-Z]\w*|[>\]]")
# What follows a name that is declared, and does not follow its type.
_AFTER_DECLARED = frozenset({",", ")", "=", ":", "in", "->"})


class _Scanner(Scanner):
    """One pass over a build file."""

    interpolation = "${"
    plain_body = _PLAIN_BODY_RE

    def __init__(self, text: str, *, kotlin: bool) -> None:
        super().__init__(text)
        self.kotlin = kotlin
        # The opening tokens around the current one. In parentheses and
        # square brackets a line break ends nothing.
        self.open: list[str] = []

    def scan(self) -> Code:
        """Tokenize the whole text."""
        while self.at < len(self.source):
            blank = _BLANK_RE.match(self.source, self.at)
            if blank:
                self.at = blank.end()
            elif self.source.startswith("/*", self.at):
                self._skip_comment()
            elif self.source[self.at] in "\n;":
                self._statement_end()
            else:
                self._token()
        return Code(self.tokens, ended=self.ended)

    def _skip_comment(self) -> None:
        depth = 0
        for edge in _COMMENT_EDGE_RE.finditer(self.source, self.at):
            if edge.group() == "*/":
                depth -= 1
            elif self.kotlin or not depth:
                depth += 1
            if not depth:
                self.at = edge.end()
                return
        self.ended = False
        self.at = len(self.source)

    def _statement_end(self) -> None:
        previous = self.tokens[-1] if self.tokens else None
        goes_on = self.source[self.at] == "\n" and (
            (self.open and self.open[-1] != "{")
            or previous is None
            or previous.kind in (Kind.BREAK, Kind.LABEL)
            or (previous.kind is Kind.OPERATOR and previous.text in _CONTINUING_OPERATORS)
        )
        if not goes_on:
            self.tokens.append(Token(Kind.BREAK, ""))
        self.at += 1

    def _token(self) -> None:
        source, at = self.source, self.at
        character = source[at]
        if source.startswith(('"""', "'''"), at):
            self._triple()
        elif character in "\"'":
            self._quoted(character)
        elif character == "/" and self._opens_pattern():
            self.literal(Kind.OTHER, at + 1, "", "/", interpolates=False, one_line=True)
        elif label := _LABEL_RE.match(source, at):
            self.add(Kind.LABEL, label.group(1), label.end())
        elif name := _NAME_RE.match(source, at):
            self.add(Kind.NAME, name.group(1) or name.group(), name.end())
        elif number := _NUMBER_RE.match(source, at):
            self.add(Kind.OTHER, number.group(), number.end())
        elif character in "([{":
            self.open.append(character)
            self.add(Kind.OPEN, character, at + 1)
        elif character in ")]}":
            if self.open:
                self.open.pop()
            self.add(Kind.CLOSE, character, at + 1)
        else:
            text = next(
                (text for text in _LONG_OPERATORS if source.startswith(text, at)), character
            )
            if text in _LEADING_OPERATORS and self.tokens and self.tokens[-1].kind is Kind.BREAK:
                self.tokens.pop()
            self.add(Kind.OPERATOR, text, at + len(text))

    def _opens_pattern(self) -> bool:
        """Whether a slash opens a Groovy string and does not divide.

        After a name, with white space before it and none after, it opens the
        argument of a call.
        """
        if self.kotlin:
            return False
        previous = self.tokens[-1].kind if self.tokens else Kind.BREAK
        if previous is Kind.NAME:
            return self.source[self.at - 1].isspace() and not (
                self.source[self.at + 1 : self.at + 2].isspace()
            )
        return previous in (Kind.OPERATOR, Kind.OPEN, Kind.LABEL, Kind.BREAK)

    def _quoted(self, quote: str) -> None:
        self.literal(
            Kind.STRING,
            self.at + 1,
            "",
            quote,
            interpolates=quote == '"',
            escapes=True,
            one_line=True,
        )
        # ``'group': 'org.example'`` names an argument too.
        string = self.tokens[-1]
        if string.kind is Kind.STRING and self.source.startswith(":", self.at):
            self.tokens[-1] = string._replace(kind=Kind.LABEL)
            self.at += 1

    def _triple(self) -> None:
        pattern = _TRIPLE_KOTLIN_RE if self.kotlin else _TRIPLE_GROOVY_RE
        limit = len(self.source) if self.ended else self.line_end()
        string = pattern.match(self.source, self.at, limit)
        if string is None:
            self.skip_unended()
            return
        body = string.group(string.lastindex or 0)
        plain = "\\" not in body and _PLAIN_BODY_RE.fullmatch(body) is not None
        self.add(Kind.STRING, body, string.end(), readable=plain or string.lastindex == 2)


def read_gradle(text: str, *, kotlin: bool) -> Code:
    """The tokens of a build file in Groovy, or in Kotlin."""
    return _Scanner(text, kotlin=kotlin).scan()


def _parameters(code: Code) -> Iterator[str]:
    """The names that functions, closures, and loops declare for the code in them."""
    # The parameter of a closure that declares none.
    yield "it"
    # Whether the next parenthesis opens a list of them, and where one ends.
    expected, end = False, 0
    for at, token in enumerate(code.tokens):
        text = code.text(at)
        if text == "in":
            # Behind it stands what a loop goes over.
            end = 0
        elif at < end:
            yield from _declared(code, at)
        elif text == "(" and expected:
            end = code.closes[at]
        elif text == "->":
            before = at - 1
            while code.kind(before) not in (None, Kind.BREAK) and code.text(before) not in (
                "{",
                "->",
            ):
                yield from _declared(code, before)
                before -= 1
        if token.kind is Kind.BREAK or text in ("(", "{", "=", "by"):
            expected = False
        elif _DECLARING_RE.fullmatch(text) or (
            _TYPE_END_RE.fullmatch(text) and code.kind(at + 1) is Kind.NAME
        ):
            expected = True


def _declared(code: Code, at: int) -> Iterator[str]:
    """The name that a token in a list of parameters is, unless it is a type or a mark."""
    token = code.tokens[at]
    if token.kind is Kind.LABEL or (
        token.kind is Kind.NAME and code.text(at + 1) in _AFTER_DECLARED
    ):
        yield token.text


def static_values(code: Code) -> dict[str, str]:
    """The names that the build file gives one value, a string written out, and no other.

    ``def version = '1.0'``, ``val version = "1.0"``, ``ext.version = '1.0'``,
    ``ext { version = '1.0' }``. A name that is set twice, or in a block of
    another kind, has a value that only the build knows. In parentheses
    ``version = "1.0"`` is an argument of a call, not a name that is set.
    """
    openers = {close: at for at, close in enumerate(code.closes) if close != at}
    # A parameter hides the name that is set outside it.
    assigned = Counter(_parameters(code))
    values: dict[str, str] = {}
    # The brackets around the current token, innermost last: where each ends,
    # what opens it, and whether the names set in it are read.
    blocks: list[tuple[int, str, bool]] = [(len(code.tokens), "{", True)]
    for at, token in enumerate(code.tokens):
        while blocks[-1][0] <= at and len(blocks) > 1:
            blocks.pop()
        if token.kind is Kind.OPEN:
            callee = at - 1 if code.text(at - 1) != ")" else openers.get(at - 1, 0) - 1
            naming = token.text == "{" and code.text(callee) in _NAMING_BLOCKS
            blocks.append((code.closes[at], token.text, blocks[-1][2] and naming))
        elif code.text(at) in ("=", "+=", "by") and blocks[-1][1] == "{":
            # In ``val version: String = "1.0"`` the type is between the two.
            # Kotlin's ``by`` takes the value from somewhere else.
            typed = code.kind(at - 2) is Kind.LABEL
            name = code.tokens[at - 2].text if typed else code.text(at - 1)
            before = at - 3 if typed else at - 2
            if code.text(before) == "." and code.text(before - 1) not in _NAMING_RECEIVERS:
                continue
            assigned[name] += 1
            value = code.tokens[at + 1] if at + 1 < len(code.tokens) else None
            if (
                blocks[-1][2]
                and token.text == "="
                and value is not None
                and value.kind is Kind.STRING
                and value.readable
                and len(value.text) <= LONGEST_NAMED_VALUE
                and code.kind(at + 2) in (None, Kind.BREAK, Kind.CLOSE)
            ):
                values[name] = value.text
    return {name: value for name, value in values.items() if assigned[name] == 1}
