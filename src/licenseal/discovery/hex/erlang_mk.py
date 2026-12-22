"""Static erlang.mk (Makefile) parser.

erlang.mk projects declare dependencies in the project ``Makefile``, which
``include``s the vendored ``erlang.mk`` build system. licenseal parses the
project Makefile but never ``erlang.mk`` itself — that file is the huge
generated package index (hundreds of ``dep_*`` entries) and would flood
discovery with false positives. Dependencies live in Make variables::

    PROJECT = myapp
    DEPS = foo bar
    TEST_DEPS = baz
    LOCAL_DEPS = crypto ssl                  # OTP apps — skipped
    dep_foo = hex 2.12.1                      # hex package + exact version
    dep_bar = git https://github.com/example/bar 1.8.1   # off-registry

A ``DEPS`` entry with no ``dep_<name>`` line resolves through erlang.mk's
package index — for our purposes a hex package looked up by name. ``hex VER``
pins an exact version (``==VER``). Every other fetch method is not a hex.pm
package: the dep is emitted with an ``origin`` (the repository URL plus the
commit-ish for ``git``, the path for ``cp`` / ``ln``) and never looked up. A
``cp`` / ``ln`` path that the scan reads is the project's own code.
There is no erlang.mk lockfile, so resolution is manifest-only (the registry
walk against hex.pm). All deps are :class:`~licenseal.models.Ecosystem.HEX`.

Nothing is run, and which branch of an ``ifdef`` applies is not known: every
assignment of a variable counts, one for a single target (``all: DEPS += baz``)
among them, and so does every branch of an ``$(if …)``.
``$(VAR)`` stands for what the file assigns to it. Any other function, and a
variable the file does not assign, is an analysis gap.
"""

from __future__ import annotations

import re
from pathlib import Path

from licenseal.discovery._origin import UNRECORDED, git_origin, path_origin, without_own
from licenseal.discovery._read import decode_text, record_unread_declaration
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE, Code, Kind, Scanner
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.hex.mix_exs import workspace_mix_names
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.HEX.identity

# A project Makefile is treated as erlang.mk only when it includes the build
# system — guards against parsing unrelated (C / generic) Makefiles.
_INCLUDE_RE = re.compile(r"include\s+\S*erlang\.mk")

# A backslash that takes away the line break after it, and is not itself
# taken away by a backslash before it.
_CONTINUATION_RE = re.compile(r"(?<!\\)((?:\\\\)*+)\\\r?\n")
_COMMENT_RE = re.compile(r"(?<!\\)#[^\n]*+")
_ASSIGNMENT_RE = re.compile(
    # The targets of an assignment that holds for them only.
    r"(?:[^:=]++::?+(?![:=]))?+"
    r"\s*+(?:(?:export|override|private)\s++)*+(?P<name>[^\s:#=+?!]++)\s*+"
    r"(?P<operator>:{0,3}|[+?!])=\s*+(?P<value>.*)"
)
# ``define NAME``, whose value is the lines up to ``endef``.
_DEFINE_RE = re.compile(r"\s*+(?:(?:export|override)\s++)*+define\s++(?P<name>[^\s:=+?!]++)")
_CONDITIONAL_RE = re.compile(r"\s*+(?:ifn?eq|ifn?def|else|endif)\b")

# Variables whose names are the project's dependencies. TEST / BUILD / DOC /
# SHELL deps are dev-time. LOCAL_DEPS lists OTP applications (crypto, ssl, …)
# which aren't external packages — not read.
_VARIABLES = {
    DependencyGroup.PROD: ("DEPS", "REL_DEPS"),
    DependencyGroup.DEV: ("TEST_DEPS", "BUILD_DEPS", "DOC_DEPS", "SHELL_DEPS"),
}
# A valid Erlang application name, which a name in erlang.mk's package index
# or on hex.pm is.
_APP_NAME_RE = re.compile(r"[a-z][a-z0-9_]*+")

_BLANK_RE = re.compile(r"\s++")
_WORD_RE = re.compile(r"[^\s$(){},]++")
# ``$(NAME)``, a reference to a variable.
_REFERENCE_RE = re.compile(r"\$(?:\(([\w.-]++)\)|\{([\w.-]++)\})")


def _logical_lines(text: str) -> list[str]:
    """Join ``\\``-continuations into logical lines and strip ``#`` comments.

    In this order, as make does it: a comment goes on over a continuation.
    """
    return _COMMENT_RE.sub("", _CONTINUATION_RE.sub(r"\1 ", text)).split("\n")


class _ValueScanner(Scanner):
    """One pass over the value of a Make variable."""

    def scan(self) -> Code:
        """Tokenize the value: words, references, and the commas between arguments."""
        while self.at < len(self.source):
            at = self.at
            character = self.source[at]
            if blank := _BLANK_RE.match(self.source, at):
                self.at = blank.end()
            elif word := _WORD_RE.match(self.source, at):
                self.add(Kind.NAME, word.group(), word.end())
            elif self.source.startswith(("$(", "${"), at):
                self.add(Kind.OPEN, self.source[at : at + 2], at + 2)
            elif character in "({":
                self.add(Kind.OPEN, character, at + 1)
            elif character in ")}":
                self.add(Kind.CLOSE, character, at + 1)
            elif character == ",":
                self.add(Kind.OPERATOR, character, at + 1)
            else:
                # ``$X``, a variable of one letter, and ``$$``, a dollar sign.
                self.add(Kind.OTHER, self.source[at : at + 2], at + 2)
        return Code(self.tokens)


class _Makefile:
    """The variables a Makefile assigns."""

    def __init__(self, text: str) -> None:
        # Every value each one is given, in the order of the file.
        self.values: dict[str, list[str]] = {}
        lines = _logical_lines(text)
        self.is_erlang_mk = any(map(_INCLUDE_RE.search, lines))
        if not self.is_erlang_mk:
            return
        # Whether a line that starts with a tab is a command of the rule
        # above it.
        in_rule = False
        for line in lines:
            if in_rule and line.startswith("\t"):
                continue
            assignment = _ASSIGNMENT_RE.match(line)
            definition = _DEFINE_RE.match(line)
            if definition:
                in_rule = False
                self.values.setdefault(definition["name"], []).append("$(define)")
            elif assignment:
                in_rule = False
                name, operator, value = assignment.group("name", "operator", "value")
                # The value of ``NAME != command`` is what a command prints.
                value = "$(shell)" if operator == "!" else value.rstrip()
                self.values.setdefault(name, []).append(value)
            elif line.strip() and not _CONDITIONAL_RE.match(line):
                in_rule = ":" in line

    @property
    def project(self) -> str:
        """The name of the application, or an empty string."""
        words, _ = self.words(("PROJECT",))
        return next(iter(words), "")

    def words(self, names: tuple[str, ...]) -> tuple[list[str], bool]:
        """The words of the values of some variables, and whether these are all.

        A reference to a variable stands for every value the file gives it,
        and ``$(if condition,these,those)`` for the words of both branches.
        """
        found: list[str] = []
        complete = True
        followed = set(names)
        pending = [self._read(value) for name in names for value in self.values.get(name, [])]
        pending.reverse()
        while pending:
            code, at, end = pending.pop()
            complete = complete and code.paired
            following: list[tuple[Code, int, int]] = []
            while at < end:
                first, at = at, code.closes[at] + 1
                name = code.text(first + 1)
                if at < end and not code.tokens[at].spaced:
                    # More than one token without white space between them: a
                    # name that is put together.
                    complete = False
                    while at < end and not code.tokens[at].spaced:
                        at = code.closes[at] + 1
                elif code.kind(first) is Kind.NAME:
                    found.append(code.text(first))
                elif not code.text(first).startswith("$"):
                    complete = False
                elif name == "if":
                    branches = code.split(first + 1, code.closes[first])[1:]
                    following += [(code, *branch) for branch in branches]
                elif code.closes[first] == first + 2 and name in self.values:
                    if name not in followed:
                        followed.add(name)
                        following += [self._read(value) for value in self.values[name]]
                else:
                    complete = False
            pending += reversed(following)
        return found, complete

    @staticmethod
    def _read(value: str) -> tuple[Code, int, int]:
        code = _ValueScanner(value).scan()
        return code, 0, len(code.tokens)

    def fetches(self, app: str) -> list[str]:
        """Every value of ``dep_<app>``, with the references that can be resolved.

        One that can is a variable with a single value and no reference in it.
        """
        values = self.values.get(f"dep_{app}", [])
        return [_REFERENCE_RE.sub(self._resolved, value) for value in values]

    def _resolved(self, reference: re.Match[str]) -> str:
        values = self.values.get(reference.group(1) or reference.group(2), [])
        if len(values) != 1 or "$" in values[0] or len(values[0]) > LONGEST_NAMED_VALUE:
            return reference.group()
        return values[0]


# erlang.mk fetch methods that clone a repository, and the VCS each one uses.
_VCS_METHODS = {"git": "git", "git-subfolder": "git", "hg": "hg", "svn": "svn"}
# Fetch methods that copy or link a local directory.
_PATH_METHODS = frozenset({"cp", "ln"})


def _parse_dep_def(
    value: str, makefile_dir: Path, scan_root: Path
) -> tuple[str | None, str, str | None]:
    """A ``dep_X`` value → (hex_name_override | None, version, origin).

    The origin is empty for a ``hex`` dep and ``None`` for a ``cp`` / ``ln``
    path that the scan reads. A value in the legacy
    ``<repository> <commit>`` form, with no fetch method, is a git
    repository. Anything else (``git-submodule``, ``fail``, a computed or
    empty value) is not resolvable against hex.pm and records no source.
    """
    # A word that still holds a reference is not known.
    tokens = ["" if "$" in word else word for word in value.split()]
    method, args = (tokens[0], tokens[1:]) if tokens else ("", [])
    if method == "hex":
        version = args[0] if args else ""
        override = args[1] if len(args) > 1 else None
        # Published under a name that is not known.
        return override or None, version, UNRECORDED if override == "" else ""
    if method in _PATH_METHODS and args and args[0]:
        return None, "", path_origin(args[0], makefile_dir, scan_root)
    if "://" in method or method.startswith("git@"):
        method, args = "git", tokens
    if method in _VCS_METHODS and args and args[0]:
        revision = args[1] if len(args) > 1 else ""
        return None, "", git_origin(args[0], revision, vcs=_VCS_METHODS[method])
    return None, "", UNRECORDED


class _MakefileReader:
    """The dependencies one erlang.mk project Makefile declares."""

    def __init__(
        self,
        text: str,
        source: str,
        makefile_dir: Path,
        scan_root: Path,
        workspace_names: frozenset[str],
    ) -> None:
        self.makefile = _Makefile(text)
        self.workspace_names = workspace_names
        self.source = source
        self.makefile_dir = makefile_dir
        self.scan_root = scan_root
        self.deps: list[Dependency] = []
        # The names of the deps that are the project's own code: copied or
        # linked from a path that the scan reads, or an app of the tree with
        # no ``dep_`` line.
        self.own: list[str] = []
        # What could not be read, in the words of a gap.
        self.unread: list[str] = []

    def read(self) -> None:
        """Read every declaration of the file."""
        if not self.makefile.is_erlang_mk:
            return
        for group, variables in _VARIABLES.items():
            apps, complete = self.makefile.words(variables)
            if not complete:
                self.unread.append("a dependency list with names that are not in the file")
            for app in dict.fromkeys(apps):
                self._dependency(app, group)

    def _dependency(self, app: str, group: DependencyGroup) -> None:
        fetches = self.makefile.fetches(app)
        if not fetches:
            # The name alone does not say where the application is: it is the
            # one in the tree, or it is looked up in erlang.mk's package
            # index, where every one is an application's name.
            if _key(app) in self.workspace_names:
                self.own.append(app)
                return
            fetches = ["hex" if _APP_NAME_RE.fullmatch(app) else ""]
        for fetch in dict.fromkeys(fetches):
            override, version, origin = _parse_dep_def(fetch, self.makefile_dir, self.scan_root)
            if fetch.startswith("hex") and "$" in fetch:
                self.unread.append("a dependency whose version or package name is not in the file")
            if origin is None:
                self.own.append(app)
                continue
            self.deps.append(
                Dependency(
                    name=override or app,
                    version_constraint=f"=={version}" if version else "",
                    ecosystem=Ecosystem.HEX,
                    group=group,
                    source=self.source,
                    origin=origin,
                )
            )


def discover_erlang_mk_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    workspace_names: frozenset[str] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover direct deps from every erlang.mk project Makefile in the tree."""
    out: list[Dependency] = []
    filtered = 0
    for makefile in walk_project_files(project_path, "Makefile", exclude_paths=exclude_paths):
        text = decode_text(makefile)
        if text is None:
            continue
        source = makefile.relative_to(project_path).as_posix()
        reader = _MakefileReader(text, source, makefile.parent, project_path, workspace_names)
        reader.read()
        filtered += sum(_key(name) in workspace_names for name in reader.own)
        for what in reader.unread:
            record_unread_declaration(makefile, what)
        own = map(_key, (reader.makefile.project, *reader.own))
        kept, by_name = without_own(reader.deps, workspace_names, own)
        out.extend(kept)
        filtered += by_name
    return out, filtered


def workspace_erlang_mk_project_names(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> frozenset[str]:
    """Return the lowercased ``PROJECT`` names of every in-tree erlang.mk app.

    Used (unioned with the Mix umbrella app names) to filter monorepo sibling
    references — e.g. in a large erlang.mk monorepo a sub-app's ``DEPS`` lists
    both external hex packages and dozens of internal ``deps/*`` apps.
    """
    names: set[str] = set()
    for makefile in walk_project_files(project_path, "Makefile", exclude_paths=exclude_paths):
        text = decode_text(makefile)
        if text is None:
            continue
        names.add(_key(_Makefile(text).project))
    return frozenset(names - {""})


def workspace_hex_names(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> frozenset[str]:
    """All in-tree Hex workspace app names: Mix umbrella apps ∪ erlang.mk PROJECTs."""
    return workspace_mix_names(
        project_path, exclude_paths=exclude_paths
    ) | workspace_erlang_mk_project_names(project_path, exclude_paths=exclude_paths)
