"""Elixir source text → tokens, and the lists written in them, for ``mix.exs``.

The scanner knows Elixir's comments and its literals: strings and charlists
with the code they interpolate, heredocs, sigils (``~w(dev test)a``), atoms,
and character literals (``?"``). Nothing is evaluated: :class:`Module` follows
an expression to the literals it is built from, as far as those are written
out in the file.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator

from licenseal.discovery._paths import static_path
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE, Code, Kind, Range, Scanner, Token

# White space, comments, and a line break that a backslash takes away.
_BLANK_RE = re.compile(r"(?:[^\S\n]|\\\r?\n|#[^\n]*+)++")
_SIGIL_RE = re.compile(r"""~([a-z]|[A-Z][A-Z0-9]*+)(\"{3}|'{3}|[/|"'(\[{<])""")
_CHARACTER_RE = re.compile(r"\?(?:\\.|[^\\])", re.DOTALL)
_LABEL_RE = re.compile(r"([^\W\d][\w@]*+[?!]?):(?!:)")
_ATOM_RE = re.compile(r":(?!:)([^\W\d][\w@]*+[?!]?|[+\-*/<>=!~%&|^.@]++)")
# A variable, a call, a module (``Mix``), or a module attribute (``@version``).
_NAME_RE = re.compile(r"@?+[^\W\d]\w*+(?:[?!](?!=))?")
_NUMBER_RE = re.compile(r"\d\w*+(?:\.\d\w*+)*+")

# The operators of more than one character that must not be read as several.
_LONG_OPERATORS = (
    *("<<<", ">>>", "|||", "&&&"),
    *("++", "--", "<>", "|>", "||", "&&", "::", "..", "==", "!=", "=~", "->", "=>", "<-"),
)
# A line that starts with one of these goes on with the statement above it.
_BINARY_OPERATORS = frozenset({*_LONG_OPERATORS, "|", "=", "."})
_BINARY_NAMES = frozenset({"and", "or", "in", "when"})

_OPENERS = ("(", "[", "{", "%{", "<<")
_CLOSERS = (")", "]", "}", ">>")
_DELIMITERS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_SIGIL_KINDS = {"w": Kind.WORDS, "s": Kind.STRING, "c": Kind.STRING}


class _Scanner(Scanner):
    """One pass over an Elixir source text."""

    def scan(self) -> Code:
        """Tokenize the whole text."""
        source = self.source
        while self.at < len(source):
            blank = _BLANK_RE.match(source, self.at)
            if blank:
                self.at = blank.end()
            elif source[self.at] in "\n;":
                self._statement_end()
            else:
                self._token()
        return Code(self.tokens, ended=self.ended)

    def _statement_end(self) -> None:
        previous = self.tokens[-1] if self.tokens else None
        goes_on = previous is None or (
            previous.kind in (Kind.BREAK, Kind.LABEL, Kind.OPERATOR)
            or (previous.kind is Kind.NAME and previous.text in _BINARY_NAMES)
        )
        if not goes_on:
            self.tokens.append(Token(Kind.BREAK, ""))
        self.at += 1

    def _binary(self) -> None:
        """Join the line that starts here with the statement above it."""
        if self.tokens and self.tokens[-1].kind is Kind.BREAK:
            self.tokens.pop()

    def _token(self) -> None:
        source, at = self.source, self.at
        character, following = source[at], source[at + 1 : at + 2]
        if source.startswith(('"""', "'''"), at):
            self._heredoc(Kind.STRING, at + 3, source[at : at + 3])
        elif character in "\"'":
            self._quoted(character)
        elif sigil := _SIGIL_RE.match(source, at):
            self._sigil(sigil)
        elif literal := _CHARACTER_RE.match(source, at):
            self.add(Kind.OTHER, literal.group(), literal.end())
        elif character == ":" and following in ('"', "'"):
            self.literal(Kind.SYMBOL, at + 2, "", following, interpolates=True)
        elif atom := _ATOM_RE.match(source, at):
            self.add(Kind.SYMBOL, atom.group(1), atom.end())
        elif label := _LABEL_RE.match(source, at):
            self.add(Kind.LABEL, label.group(1), label.end())
        elif name := _NAME_RE.match(source, at):
            self._name(name.group(), name.end())
        elif number := _NUMBER_RE.match(source, at):
            self.add(Kind.OTHER, number.group(), number.end())
        else:
            self._operator()

    def _name(self, text: str, end: int) -> None:
        kind = Kind.NAME
        if text in ("do", "fn"):
            kind = Kind.OPEN
        elif text == "end":
            kind = Kind.CLOSE
        elif text in _BINARY_NAMES:
            self._binary()
        self.add(kind, text, end)

    def _operator(self) -> None:
        source, at = self.source, self.at
        long = next((text for text in _LONG_OPERATORS if source.startswith(text, at)), "")
        opener = next((text for text in _OPENERS if source.startswith(text, at)), "")
        closer = next((text for text in _CLOSERS if source.startswith(text, at)), "")
        text = long or opener or closer or source[at]
        kind = Kind.OPERATOR
        if not long and (opener or closer):
            kind = Kind.OPEN if opener else Kind.CLOSE
        elif text in _BINARY_OPERATORS:
            self._binary()
        self.add(kind, text, at + len(text))

    def _quoted(self, quote: str) -> None:
        self.literal(Kind.STRING, self.at + 1, "", quote, interpolates=True)
        # ``"git": value`` is the key of a keyword list too.
        string = self.tokens[-1]
        after = self.source[self.at : self.at + 2]
        if string.kind is Kind.STRING and after.startswith(":") and after != "::":
            self.tokens[-1] = string._replace(kind=Kind.LABEL)
            self.at += 1

    def _sigil(self, sigil: re.Match[str]) -> None:
        letter, opener = sigil.groups()
        kind = _SIGIL_KINDS.get(letter.lower(), Kind.OTHER)
        if len(opener) == 3:
            self._heredoc(kind, sigil.end(), opener)
        else:
            closer = _DELIMITERS.get(opener, opener)
            self.literal(kind, sigil.end(), "", closer, interpolates=letter.islower())
        while self.source[self.at : self.at + 1].isalnum():
            self.at += 1

    def _heredoc(self, kind: Kind, start: int, delimiter: str) -> None:
        """Skip a literal that ends at ``delimiter`` on a line of its own.

        No parser has a use for the value of one.
        """
        terminator = re.compile(rf"^[^\S\n]*+{delimiter}", re.MULTILINE)
        end = terminator.search(self.source, start) if self.ended else None
        if end is None:
            self.skip_unended()
        else:
            self.add(kind, "", end.end(), readable=False)


def read_elixir(text: str) -> Code:
    """The tokens of an Elixir source text."""
    return _Scanner(text).scan()


class Module:
    """The code of a ``mix.exs`` and what its names stand for.

    ``definitions`` holds, for each function, module attribute (with its
    ``@``), and variable, every expression it is given: the last statement of
    each clause of a function, and each value that is assigned. A parameter,
    and a name in the pattern of a ``case`` clause, has an empty one, for a
    value that is not in the file. Which of several
    applies is known only when the code runs, so a list is read from all of
    them, and a single value only from a name that has one.
    """

    def __init__(self, text: str) -> None:
        self.code = read_elixir(text)
        self.definitions: dict[str, list[Range]] = defaultdict(list)
        self._read_definitions()
        # The names already followed for the entries of a list, and whether a
        # list or a single entry was expected of each.
        self._followed: set[tuple[str, bool]] = set()
        # The code already searched for entries: for a position, the end of the
        # expression that it was reached in. What a name stands for can lie
        # inside what another one does, and is searched once.
        self._searched: dict[int, int] = {}
        # The paths already read, by the place of their expression, which any
        # number of dependencies can name.
        self._paths: dict[Range, str] = {}

    def _read_definitions(self) -> None:
        code = self.code
        at = statement = 0
        while at < len(code.tokens):
            name = code.text(at)
            if name in ("def", "defp") and code.kind(at + 1) is Kind.NAME:
                at = self._function(code.text(at + 1), at + 2)
            elif code.kind(at) is Kind.NAME and self._is_assigned(at):
                at += 1 if name.startswith("@") else 2
                self.definitions[name].append((at, self._statement_end(at)))
            else:
                if name == "->":
                    self._parameters(statement, at)
                at += 1
                if name in ("->", "do", "fn") or code.kind(at - 1) is Kind.BREAK:
                    statement = at

    def _parameters(self, start: int, end: int) -> None:
        """Give each name in ``tokens[start:end]`` a value that is not in the file."""
        for at in range(start, end):
            if self.code.kind(at) is Kind.NAME:
                self.definitions[self.code.text(at)].append((end, end))

    def _function(self, name: str, at: int) -> int:
        """Read one clause of a function from its parameters on; where to go on."""
        code = self.code
        if code.text(at) == "(":
            self._parameters(at, code.closes[at])
        while code.kind(at) not in (None, Kind.BREAK, Kind.CLOSE):
            if code.text(at) == "do":
                self.definitions[name].append(self.last_statement(at + 1, code.closes[at]))
                return at + 1
            if code.tokens[at].text == "do" and code.kind(at) is Kind.LABEL:
                self.definitions[name].append((at + 1, self._statement_end(at + 1)))
                return at + 1
            at = code.closes[at] + 1
        return at

    def _is_assigned(self, at: int) -> bool:
        """Whether the name at ``at`` is given a value there: ``@name value``, ``name = value``."""
        code = self.code
        if code.kind(at - 1) not in (None, Kind.BREAK, Kind.OPEN) and code.text(at - 1) != "->":
            return False
        if not code.text(at).startswith("@"):
            return code.text(at + 1) == "="
        ends = (None, Kind.BREAK, Kind.CLOSE, Kind.OPERATOR)
        return code.kind(at + 1) not in ends and code.tokens[at + 1].spaced

    def _statement_end(self, at: int) -> int:
        """The end of the statement that goes on at ``at``.

        It ends at the arrow of a clause and at another function as well, so
        that no part of a line is gone over for each of several on it.
        """
        code = self.code
        while code.kind(at) not in (None, Kind.BREAK, Kind.CLOSE):
            if code.text(at) in ("->", "def", "defp"):
                break
            at = code.closes[at] + 1
        return at

    def last_statement(self, start: int, end: int) -> Range:
        """The last statement of ``tokens[start:end]``, whose value a body gives."""
        code = self.code
        start, end = code.trimmed(start, end)
        at = start
        while at < end:
            if code.kind(at) is Kind.BREAK:
                start = at + 1
            at = code.closes[at] + 1
        return start, end

    def _name(self, start: int, end: int) -> str:
        """The defined name that ``tokens[start:end]`` is, or an empty string.

        ``deps``, ``@deps``, ``deps()``, and ``deps(Mix.env())`` alike.
        """
        alone = end - start == 1 or self.code.enclosed(start + 1, end, "(")
        name = self.code.text(start) if alone else ""
        return name if name in self.definitions else ""

    def value(self, start: int, end: int) -> Range:
        """``start`` and ``end``, or the place of what the name between them stands for."""
        name = self._name(start, end)
        only = self.definitions[name] if name else []
        return only[0] if len(only) == 1 else (start, end)

    def literal(self, start: int, end: int) -> str:
        """The string or the atom an expression is, or an empty string."""
        first, last = self.value(start, end)
        if last - first != 1 or self.code.kind(first) not in (Kind.STRING, Kind.SYMBOL):
            return ""
        token = self.code.tokens[first]
        too_long = first != start and len(token.text) > LONGEST_NAMED_VALUE
        return token.text.strip() if token.readable and not too_long else ""

    def path(self, start: int, end: int) -> str:
        """The path an expression is, relative to the file's directory, or an empty string."""
        place = self.value(start, end)
        if place not in self._paths:
            self._paths[place] = static_path(self.code, *place, read_elixir)
        return self._paths[place]

    def literals(self, start: int, end: int) -> list[str]:
        """The strings or atoms of a list, with an empty one for any other element.

        One that is not in a list is a list of itself.
        """
        if end - start == 1 and self.code.kind(start) is Kind.WORDS:
            return self.code.tokens[start].text.split()
        in_list = self.code.enclosed(start, end, "[")
        parts = self.code.split(start + 1, end - 1) if in_list else [(start, end)]
        return [self.literal(*part) for part in parts]

    def labelled(self, key: str) -> Iterator[Range]:
        """The value of each ``key: value`` in the code.

        Empty for one that is neither a literal nor a name.
        """
        code = self.code
        for at, token in enumerate(code.tokens[:-1], start=1):
            if token.kind is Kind.LABEL and token.text == key:
                end = code.closes[at] + 1
                ends = code.kind(end) in (None, Kind.BREAK, Kind.CLOSE) or code.text(end) == ","
                yield at, end if ends else at

    def calls(self, name: str) -> Iterator[list[Range]]:
        """The arguments of each statement that calls ``name``: ``use Mix.Project, opts``."""
        code = self.code
        starts = (None, Kind.BREAK, Kind.OPEN)
        for at in range(len(code.tokens)):
            if code.text(at) == name and code.kind(at - 1) in starts:
                start, end = at + 1, self._statement_end(at + 1)
                if code.enclosed(start, end, "("):
                    start, end = start + 1, end - 1
                yield code.split(start, end)

    def values_within(self, places: list[Range], key: str) -> list[Range]:
        """The value of each ``key: value`` in some code, whatever is done with it there.

        One in a list that another key holds (``docs: [deps: …]``) is left out.
        """
        code = self.code
        found: list[Range] = []
        for at, end in places:
            while at < end:
                if code.kind(at) is Kind.LABEL and code.tokens[at].text == key:
                    start = at = at + 1
                    while at < end and code.text(at) != "," and code.kind(at) is not Kind.CLOSE:
                        at = code.closes[at] + 1
                    found.append((start, at))
                elif code.kind(at) is Kind.LABEL and code.text(at + 1) == "[":
                    at = code.closes[at + 1] + 1
                else:
                    at += 1
        return found

    def start_over(self) -> None:
        """Let the code that was gone over so far be read again, for other entries."""
        self._followed.clear()
        self._searched.clear()

    def _branches(self, start: int, end: int) -> list[Range]:
        """The branches of an ``if``, a ``case``, or a ``cond``.

        An ``if`` is ``if … do … else … end`` or ``if …, do: …, else: …``.
        """
        code = self.code
        keyword = code.text(start)
        if keyword not in ("if", "unless", "case", "cond"):
            return []
        opener = start
        while opener < end and code.text(opener) != "do":
            opener = code.closes[opener] + 1
        if opener < end:
            if code.closes[opener] != end - 1:
                return []
            if keyword in ("case", "cond"):
                return self._clauses(opener + 1, end - 1)
            return code.split(opener + 1, end - 1, "else")
        in_parentheses = code.enclosed(start + 1, end, "(")
        parts = code.split(start + 2, end - 1) if in_parentheses else code.split(start + 1, end)
        return [
            (first + 1, last)
            for first, last in parts
            if code.kind(first) is Kind.LABEL and code.tokens[first].text in ("do", "else")
        ]

    def _clauses(self, start: int, end: int) -> list[Range]:
        """The bodies of the clauses ``pattern -> body`` in ``tokens[start:end]``."""
        code = self.code
        bodies: list[Range] = []
        at = body = statement = start
        while at < end:
            if code.kind(at) is Kind.BREAK:
                statement = at
            elif code.text(at) == "->":
                bodies.append((body, statement))
                body = at + 1
            at = code.closes[at] + 1
        # What comes before the first arrow is a pattern.
        return [*bodies[1:], (body, end)] if bodies else []

    def follow(self, name: str, *, is_entry: bool = False) -> list[Range]:
        """The expressions a name stands for, the first time that they are asked for."""
        if name not in self.definitions or (name, is_entry) in self._followed:
            return []
        self._followed.add((name, is_entry))
        return self.definitions[name]

    def entries(self, lists: list[Range]) -> tuple[list[Range], bool]:
        """The entries of the lists that some expressions give, and whether these are all.

        An entry is a tuple or a ``key: value`` pair. The lists are followed
        through names, ``++``, ``[entry | list]``, and every branch of an
        ``if``, a ``case``, or a ``cond``. Any other expression is not read,
        but the entries written out in it are among those returned.
        """
        code = self.code
        found: list[Range] = []
        complete = True
        # Each with whether it stands for a single entry, and not for a list.
        pending = [(place, False) for place in reversed(lists)]
        while pending:
            (start, end), is_entry = pending.pop()
            parts: list[tuple[Range, bool]] = []
            if is_entry and self._is_entry(start, end):
                found.append((start, end))
            elif not is_entry and code.enclosed(start, end, "["):
                for part in code.split(start + 1, end - 1):
                    around_bar = enumerate(code.split(*part, "|"))
                    parts += [(piece, index == 0) for index, piece in around_bar]
            elif code.enclosed(start, end, "("):
                parts = [(code.trimmed(start + 1, end - 1), is_entry)]
            elif start < end and (name := self._name(start, end)):
                parts = [(place, is_entry) for place in self.follow(name, is_entry=is_entry)]
                # What a function does with a list it is given is not followed.
                found += self._entries_within(start + 1, end)
            elif start < end and (branches := self._branches(start, end)):
                parts = [(self.last_statement(*place), is_entry) for place in branches]
            elif not is_entry and len(operands := code.split(start, end, "++")) > 1:
                parts = [(place, False) for place in operands]
            else:
                complete = False
                found += self._entries_within(start, end)
            pending += reversed(parts)
        return found, complete

    def _is_entry(self, start: int, end: int) -> bool:
        return self.code.kind(start) is Kind.LABEL or self.code.enclosed(start, end, "{")

    def _entries_within(self, start: int, end: int) -> list[Range]:
        """The tuples ``{:name, …}`` in the lists of any code, and of what it names."""
        code = self.code
        found: list[Range] = []
        pending = [(start, end)]
        while pending:
            at, end = pending.pop()
            while at < end:
                if at in self._searched:
                    at = self._searched[at]
                    continue
                self._searched[at] = end
                name = code.text(at)
                if name == "[":
                    entries = [
                        (first, code.closes[first] + 1)
                        for first, _ in code.split(at + 1, code.closes[at])
                        if code.text(first) == "{" and code.kind(first + 1) is Kind.SYMBOL
                    ]
                    found += entries
                    at = code.closes[at] if entries else at
                else:
                    pending += self.follow(name)
                at += 1
        return found
