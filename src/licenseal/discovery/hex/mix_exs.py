"""Static ``mix.exs`` parser.

An Elixir ``mix.exs`` is a ``Mix.Project`` module: it is *code*, and licenseal
never executes it. We read its tokens (``_elixir.py``) for the load-bearing
pieces:

* the dependencies: the ``{:name, "constraint", opts}`` tuples of the list the
  project's ``deps:`` holds, with ``only: :dev|:test`` marking dev/test deps
  and ``git:`` / ``github:`` / ``path:`` marking non-hex.pm sources, which are
  emitted with an ``origin`` and never looked up; ``in_umbrella: true`` and a
  ``path:`` that the scan reads are the project's own apps and are
  not dependencies. An option is read in each spelling of its key:
  ``git: "…"``, ``"git": "…"``, and the pairs ``{:git, "…"}`` and
  ``{:"git", "…"}``;
* the ``package`` config's ``licenses: ["X", "Y"]`` (the project's own license);
* each project's ``app: :name`` atom (for the umbrella workspace-internal filter).

The list is followed through what a ``mix.exs`` builds it from: functions of
the module (every clause of one), module attributes, ``++``, and every branch
of an ``if``, a ``case``, or a ``cond``. Every dependency found that way is
reported, since which clause or branch is the one that runs is not known.
Anything else that takes part in the list (``Enum.filter``, a function of
another module, a name or options that are not literals) is recorded as an
analysis gap, and so is a project that a module it ``use``s defines, whose
options are read. A ``path:`` can be computed from the place of the file
(``_paths.py``).
"""

from __future__ import annotations

import os
from pathlib import Path

from licenseal.discovery._origin import (
    UNRECORDED,
    git_origin,
    hosted_git_origin,
    path_origin,
    without_own,
)
from licenseal.discovery._read import decode_text, record_unread_declaration
from licenseal.discovery._tokens import UNENDED, UNPAIRED, Kind, Range
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.hex._elixir import Module
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.HEX.identity

# The names in a requirement that comes from the environment or a file:
# ``System.get_env("VERSION") || "~> 1.0"``.
_VERSION_NAMES = frozenset(
    {"System", "get_env", "fetch_env!", "File", "read!", "String", "trim", "__DIR__"}
)


# What a gap names when a dependency is reported and an argument of it is not read.
_UNREAD_ARGUMENT = "a dependency with an argument that is not a literal"


class _Declaration:
    """One entry of the dependency list: ``{:name, "constraint", opts}``."""

    def __init__(self, module: Module, start: int, end: int) -> None:
        self.module = module
        code = module.code
        self.requirement = ""
        self.options: dict[str, Range] = {}
        # Whether an argument is not a literal, and whether such an argument
        # can hold a source option.
        self.computed = self.may_hold_source = False

        if code.kind(start) is Kind.LABEL:
            # ``name: "constraint"`` is the pair ``{:name, "constraint"}``.
            token = code.tokens[start]
            self.name = token.text if token.readable else ""
            arguments = [(start + 1, end)]
        else:
            name, *arguments = code.split(start + 1, end - 1) or [(end, end)]
            self.name = module.literal(*name)
        arguments.reverse()
        while arguments:
            start, end = arguments.pop()
            if code.enclosed(start, end, "["):
                arguments += reversed(code.split(start + 1, end - 1))
            elif start < end and code.kind(start) is Kind.LABEL:
                self.options.setdefault(code.tokens[start].text, (start + 1, end))
            elif code.enclosed(start, end, "{") and code.kind(start + 1) is Kind.SYMBOL:
                # The option as a pair: ``{:git, "…"}``.
                value = (min(start + 3, end - 1), end - 1)
                self.options.setdefault(code.tokens[start + 1].text, value)
            elif written := module.literal(start, end):
                self.requirement = self.requirement or written
            else:
                self.computed = True
                is_version = code.is_text(start, end, _VERSION_NAMES)
                self.may_hold_source = self.may_hold_source or not is_version

    def option(self, key: str) -> str:
        """The value of an option when it is a string or an atom, else an empty string."""
        return self.module.literal(*self.options[key]) if key in self.options else ""

    def is_dev_only(self) -> bool:
        """Whether ``only:`` restricts the dependency to other environments than ``:prod``.

        False without the option, which stands for every environment, and when
        one of the environments is not a literal.
        """
        if "only" not in self.options:
            return False
        environments = self.module.literals(*self.options["only"])
        return "" not in environments and "prod" not in environments

    def origin(self, mix_dir: Path, scan_root: Path) -> str | None:
        """Origin the options declare.

        Empty for a hex.pm package; ``None`` for one of the project's own apps
        (``in_umbrella: true``, or a ``path:`` that the scan reads). A source
        option whose value cannot be read still takes the dep off the
        registry; its origin then says only that the source is not
        recorded.
        """
        if "in_umbrella" in self.options:
            in_umbrella = self.module.code.text(self.options["in_umbrella"][0])
            if in_umbrella != "false":
                return None if in_umbrella == "true" else UNRECORDED
        revision = self.option("ref") or self.option("tag") or self.option("branch")
        if "git" in self.options:
            url = self.option("git")
            return git_origin(url, revision) if url else UNRECORDED
        if "github" in self.options:
            repository = self.option("github")
            if not repository:
                return UNRECORDED
            return hosted_git_origin("github.com", f"{repository}.git", revision)
        if "path" in self.options:
            path = self.module.path(*self.options["path"])
            return path_origin(path, mix_dir, scan_root) if path else UNRECORDED
        return UNRECORDED if self.may_hold_source else ""


class _MixExsReader:
    """The dependencies one ``mix.exs`` declares."""

    def __init__(self, text: str, source: str, mix_dir: Path, scan_root: Path) -> None:
        self.module = Module(text)
        self.source = source
        self.mix_dir = mix_dir
        self.scan_root = scan_root
        self.deps: list[Dependency] = []
        # The names of the project's own apps among the entries.
        self.own: list[str] = []
        # What could not be read, in the words of a gap.
        self.unread: list[str] = []

    def read(self) -> None:
        """Read every declaration of the file."""
        module, code = self.module, self.module.code
        if not code.ended:
            self.unread.append(UNENDED)
        if not code.paired:
            self.unread.append(UNPAIRED)
        configuration = module.follow("project")
        project, project_complete = module.entries(configuration)
        # A computed configuration can name the dependency list, which is then
        # among the code gone over.
        module.start_over()
        lists = [
            (start + 1, end)
            for start, end in project
            if code.kind(start) is Kind.LABEL and code.tokens[start].text == "deps"
        ]
        if not project_complete and not lists:
            lists = module.values_within(configuration, "deps")
        if not project_complete and not lists and "deps" not in module.definitions:
            self.unread.append("a project configuration that is not a literal list")
        if "project" not in module.definitions:
            lists = self._lists_for_another_module()
        # A ``deps`` function is read whether or not a ``deps:`` that names it
        # was found.
        for expressions in (lists, module.follow("deps")):
            entries, complete = module.entries(expressions)
            if not complete:
                self.unread.append("a dependency list that is not a literal")
            for entry in entries:
                self._dependency(_Declaration(module, *entry))

    def _lists_for_another_module(self) -> list[Range]:
        """The dependency lists given to the modules that a file without a ``project`` ``use``s.

        ``use Shared.MixProject, app: :app, deps: […]`` has that module define
        the project. What it makes of the options, and what it adds to them,
        is a gap.
        """
        module = self.module
        uses = list(module.calls("use"))
        if uses:
            self.unread.append("a project that another module defines")
        options = [module.value(*option) for arguments in uses for option in arguments[1:]]
        return module.values_within(options, "deps")

    def _dependency(self, declaration: _Declaration) -> None:
        name = declaration.name
        if not name:
            self.unread.append("a dependency whose name is not a literal")
            return
        origin = declaration.origin(self.mix_dir, self.scan_root)
        # ``hex: :real_pkg`` publishes under a different hex.pm package name;
        # the first atom (``name``) is the local app name kept for the graph /
        # dev attribution / display / workspace filter, while resolution
        # targets the hex name via registry_name. Empty when absent or
        # off-registry.
        registry_name = declaration.option("hex")
        if origin == "" and "hex" in declaration.options and not registry_name:
            origin = UNRECORDED
        if origin == UNRECORDED or (declaration.computed and origin == ""):
            self.unread.append(_UNREAD_ARGUMENT)
        if origin is None:
            self.own.append(name)
            return
        renamed = origin == "" and _key(registry_name) != _key(name)
        self.deps.append(
            Dependency(
                name=name,
                # The first string of an off-registry entry is no version of
                # a registry's.
                version_constraint="" if origin else declaration.requirement,
                ecosystem=Ecosystem.HEX,
                group=DependencyGroup.DEV if declaration.is_dev_only() else DependencyGroup.PROD,
                source=self.source,
                origin=origin,
                registry_name=registry_name if renamed else "",
            )
        )


def _parse_mix_exs_text(text: str, source: str, mix_dir: Path, scan_root: Path) -> _MixExsReader:
    """Read the dependencies of a ``mix.exs`` text.

    ``source`` is the file's project-relative path, reported as the file that
    declares each dep. ``mix_dir`` is the directory a ``path:`` option is
    relative to and ``scan_root`` the scanned directory.
    """
    reader = _MixExsReader(text, source, mix_dir, scan_root)
    reader.read()
    return reader


def discover_mix_exs_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    workspace_names: frozenset[str] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover direct deps from every ``mix.exs`` in the tree.

    ``workspace_names`` is the lowercased set of in-tree umbrella app names. A
    reference to one of them (``in_umbrella: true``, or a ``path:`` to it) is
    filtered before any registry lookup, and the count of those is returned
    alongside. A requirement without a source is one on the hex.pm package,
    whatever apps the tree holds.
    """
    out: list[Dependency] = []
    filtered = 0
    for mix_exs in walk_project_files(project_path, "mix.exs", exclude_paths=exclude_paths):
        text = decode_text(mix_exs)
        if text is None:
            continue
        source = mix_exs.relative_to(project_path).as_posix()
        mix = _parse_mix_exs_text(text, source, mix_exs.parent, project_path)
        filtered += sum(_key(name) in workspace_names for name in mix.own)
        for what in mix.unread:
            record_unread_declaration(mix_exs, what, all_named=what == _UNREAD_ARGUMENT)
        own = map(_key, (_app_name(mix.module), *mix.own))
        kept, by_name = without_own(mix.deps, workspace_names, own)
        out.extend(kept)
        filtered += by_name
    return out, filtered


def collect_dev_direct_names(deps: list[Dependency]) -> set[str]:
    """Return the lowercased Hex dep names whose only declaration is dev/test.

    A dep declared PROD anywhere outranks a DEV declaration. Used as the
    DEV-root set for reverse-BFS group propagation through ``mix.lock``.
    """
    prod_names: set[str] = set()
    dev_names: set[str] = set()
    for dep in deps:
        if dep.ecosystem != Ecosystem.HEX:
            continue
        if dep.group == DependencyGroup.DEV:
            dev_names.add(dep.identity)
        else:
            prod_names.add(dep.identity)
    return dev_names - prod_names


def own_dev_names(mix_exs: Path, scan_root: Path) -> set[str]:
    """The dependencies that one ``mix.exs`` declares for ``:dev`` and ``:test`` only."""
    text = decode_text(mix_exs) if os.path.lexists(mix_exs) else None
    if text is None:
        return set()
    return collect_dev_direct_names(_parse_mix_exs_text(text, "", mix_exs.parent, scan_root).deps)


def detect_project_license_mix_exs(mix_exs: Path) -> str:
    """Return the ``package`` ``licenses: [...]`` value of one mix.exs, or ``""``.

    Several licenses are joined with ``OR``, like those of a gemspec. A list
    with an element that is not a string literal gives no license: the rest
    of it is not the whole license of the project.
    """
    text = decode_text(mix_exs)
    if text is None:
        return ""
    module = Module(text)
    licenses = next((module.literals(*module.value(*at)) for at in module.labelled("licenses")), [])
    return "" if "" in licenses else " OR ".join(licenses)


def _app_name(module: Module) -> str:
    """The ``app: :name`` atom of a project, or an empty string."""
    # ``app: false`` is an option of a dependency.
    apps = (module.literal(*at) for at in module.labelled("app"))
    return next(filter(None, apps), "")


def workspace_mix_names(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> frozenset[str]:
    """Return the lowercased set of in-tree ``app: :name`` atoms.

    Used to filter umbrella sibling references (``in_umbrella: true`` or a
    ``path:`` to an in-tree app) before any registry lookup.
    """
    names: set[str] = set()
    for mix_exs in walk_project_files(project_path, "mix.exs", exclude_paths=exclude_paths):
        text = decode_text(mix_exs)
        if text is None:
            continue
        names.add(_key(_app_name(Module(text))))
    return frozenset(names - {""})
