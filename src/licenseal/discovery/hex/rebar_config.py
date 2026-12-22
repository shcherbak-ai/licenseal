"""Static ``rebar.config`` parser (Erlang / rebar3).

``rebar.config`` is an Erlang-terms file — licenseal never executes it. The
load-bearing terms are::

    {deps, [cowlib, {ranch, "1.8.0"}, {jsx, {git, "...", {tag, "v3.1.0"}}}]}.
    {profiles, [{test, [{deps, [{meck, "0.9.2"}]}]}, {prod, [{deps, [...]}]}]}.

The top-level ``{deps, [...]}`` lists production dependencies. Deps inside a
``test`` / ``dev`` profile are development dependencies (the rebar3
convention); deps inside any other profile are production. Only top-level
terms are read: a ``{deps, [...]}`` nested in another term (an ``overrides``
entry that rewrites one dependency's own configuration) is not the project's
dependency list.

Dep entries come as a bare atom, ``{name, "version"}``, ``{name, "version",
[opts]}``, ``{name, {pkg, hexname, "version"}}`` (hex package rename), or
``{name, Source}`` with a source tuple, optionally after a version pattern.
Every source tuple but ``{pkg, …}`` is emitted with an ``origin`` and never
looked up: ``{git, …}`` (also ``git_subdir``, ``hg``, and any other tuple
that holds a location string) with the repository, ``{path, …}`` with the
path, and a tuple that holds no location as an unrecorded source. A
``{path, …}`` that the scan reads is the project's own code and is not a
dependency. The other entries resolve from hex.pm. A list or an entry of
another shape, and a term with a bracket or a literal that is not closed, is
an analysis gap; what can be read of the file is still reported.

A ``rebar.config.script`` is Erlang code that computes the configuration, with
or without a ``rebar.config`` beside it. Its presence is an analysis gap. rebar3
runs it before it writes ``rebar.lock``, so a ``rebar.lock`` beside it lists the
dependencies it adds to the default profile. Those of the other profiles are in
no lockfile, and some of them are production: the gap is then one of a scan with
the dev dependencies only, unless the script mentions ``profiles``.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from licenseal.discovery._origin import UNRECORDED, is_own_by_name
from licenseal.discovery._read import (
    decode_text,
    partly_read_files,
    record_unread_declaration,
)
from licenseal.discovery._tokens import UNENDED, UNPAIRED, Code, Kind, Range
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.hex._erlang import (
    read_atom,
    read_terms,
    read_text,
    source_origin,
    tuple_parts,
)
from licenseal.discovery.hex.rebar_lock import find_rebar_lockfiles
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets below (see ``Ecosystem.identity``).
_key = Ecosystem.HEX.identity

# rebar3 profiles whose deps are development-only.
_DEV_PROFILES = ("test", "dev")

# What a gap names in a ``rebar.config.script``.
_COMPUTED = "a configuration that code computes"


def _values_for(code: Code, terms: list[Range], key: str) -> Iterator[Range]:
    """``Value`` from every ``{key, Value}`` 2-tuple among ``terms``."""
    for term in terms:
        parts = tuple_parts(code, *term)
        if len(parts) == 2 and read_atom(code, *parts[0]) == key:
            yield parts[1]


class _RebarConfigReader:
    """The dependencies one ``rebar.config`` declares."""

    def __init__(self, source: str, config_dir: Path, scan_root: Path) -> None:
        self.source = source
        self.config_dir = config_dir
        self.scan_root = scan_root
        self.deps: list[Dependency] = []
        # The names of the entries whose source is a path that the scan
        # reads, which are the project's own code.
        self.own: list[str] = []
        # What could not be read, in the words of a gap.
        self.unread: list[str] = []

    def read(self, text: str) -> None:
        """Read every declaration of the file."""
        for code in read_terms(text):
            if not code.ended:
                self.unread.append(UNENDED)
            if not code.paired:
                self.unread.append(UNPAIRED)
            terms = []
            at = 0
            while at < len(code.tokens):
                terms.append((at, code.closes[at] + 1))
                at = code.closes[at] + 1
            self._read_options(code, terms, DependencyGroup.PROD)
            for profiles in _values_for(code, terms, "profiles"):
                self._read_profiles(code, *profiles)

    def _read_profiles(self, code: Code, start: int, end: int) -> None:
        """Read the deps of each ``{Name, [Options]}`` in a ``profiles`` list.

        Only ``test`` / ``dev`` are development profiles; every other name is
        a production profile.
        """
        is_list = code.enclosed(start, end, "[")
        for profile in code.split(start + 1, end - 1) if is_list else [(start, end)]:
            parts = tuple_parts(code, *profile)
            if len(parts) != 2 or not code.enclosed(*parts[1], "["):
                self.unread.append("a `profiles` entry that is not a name and a list of options")
                continue
            name, (first, last) = parts
            is_dev = read_atom(code, *name) in _DEV_PROFILES
            group = DependencyGroup.DEV if is_dev else DependencyGroup.PROD
            self._read_options(code, code.split(first + 1, last - 1), group)

    def _read_options(self, code: Code, options: list[Range], group: DependencyGroup) -> None:
        for start, end in _values_for(code, options, "deps"):
            if not code.enclosed(start, end, "["):
                self.unread.append("a `deps` value that is not a list")
                continue
            for entry in code.split(start + 1, end - 1):
                self._read_dep(code, *entry, group)

    def _read_dep(self, code: Code, start: int, end: int, group: DependencyGroup) -> None:
        """Read one entry of a ``deps`` list."""
        first, *arguments = tuple_parts(code, start, end) or [(start, end)]
        name = package = read_atom(code, *first)
        if not name:
            self.unread.append("a dependency whose name is not an atom")
            return
        version = ""
        origin: str | None = ""
        computed = False
        for argument in arguments:
            source = tuple_parts(code, *argument)
            if source and read_atom(code, *source[0]) == "pkg":
                # ``{pkg, hexname}`` and ``{pkg, hexname, "version"}`` name
                # the hex package to resolve.
                package = read_atom(code, *source[1]) if len(source) > 1 else ""
                arguments += source[2:3]
            elif code.text(argument[0]) == "{":
                origin = source_origin(code, *argument, self.config_dir, self.scan_root)
                computed = computed or any(code.kind(at) is Kind.NAME for at in range(*argument))
                break
            elif written := read_text(code, *argument):
                version = version or written
            elif code.text(argument[0]) != "[":
                # ``[raw]`` holds options that say nothing of the source.
                computed = True
        if not package or (computed and origin in ("", UNRECORDED)):
            self.unread.append("a dependency with an argument that is not a literal")
            origin = UNRECORDED
        if origin is None:
            self.own.append(name)
            return
        self.deps.append(
            Dependency(
                name=package or name,
                version_constraint="" if origin else version,
                ecosystem=Ecosystem.HEX,
                group=group,
                source=self.source,
                origin=origin,
            )
        )


def discover_rebar_config_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    workspace_names: frozenset[str] = frozenset(),
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], int]:
    """Discover direct deps from every ``rebar.config`` in the tree.

    ``lockfiles_read`` says whether the scan reads rebar.lock files. One that
    does settles the scripts beside them with :func:`record_locked_scripts`.
    """
    out: list[Dependency] = []
    filtered = 0
    for rebar_config in walk_project_files(
        project_path, "rebar.config", exclude_paths=exclude_paths
    ):
        text = decode_text(rebar_config)
        if text is None:
            continue
        source = rebar_config.relative_to(project_path).as_posix()
        config = _RebarConfigReader(source, rebar_config.parent, project_path)
        config.read(text)
        filtered += sum(_key(name) in workspace_names for name in config.own)
        for what in config.unread:
            record_unread_declaration(rebar_config, what)
        for dep in config.deps:
            if is_own_by_name(dep.identity, dep.origin, workspace_names):
                filtered += 1
                continue
            out.append(dep)
    for script, locked in _scripts(project_path, exclude_paths):
        if not (locked and lockfiles_read):
            record_unread_declaration(script, _COMPUTED)
    return out, filtered


def _scripts(project_path: Path, exclude_paths: frozenset[Path]) -> list[tuple[Path, bool]]:
    """Every ``rebar.config.script``, with whether a ``rebar.lock`` is beside it."""
    locks = find_rebar_lockfiles(project_path, exclude_paths=exclude_paths)
    locked = {lockfile.parent for lockfile in locks}
    return [
        (script, script.parent in locked)
        for script in walk_project_files(
            project_path, "rebar.config.script", exclude_paths=exclude_paths
        )
    ]


def _mentions_profiles(script: Path) -> bool | None:
    """Whether an atom or a string of a script holds ``profiles``; ``None`` if it cannot be read."""
    text = decode_text(script)
    if text is None:
        return None
    terms = read_terms(text)
    if not all(code.ended and code.paired for code in terms):
        return None
    return any(
        token.kind in (Kind.SYMBOL, Kind.STRING) and "profiles" in token.text
        for code in terms
        for token in code.tokens
    )


def record_locked_scripts(
    project_path: Path, *, exclude_paths: frozenset[Path], include_dev: bool
) -> None:
    """Record what each script beside a ``rebar.lock`` can still hide, once the lockfiles are read.

    That is the dependencies of its profiles. They concern a scan with the dev
    dependencies, and any scan when the script mentions profiles: only ``test``
    and ``dev`` are development profiles. When the lockfile or the script could
    not be read, it is any dependency.
    """
    unread = {lockfile.parent for lockfile in partly_read_files("rebar.lock")}
    for script, locked in _scripts(project_path, exclude_paths):
        if not locked:
            continue
        mentions_profiles = _mentions_profiles(script)
        if mentions_profiles is None or script.parent in unread:
            record_unread_declaration(script, _COMPUTED)
        elif mentions_profiles or include_dev:
            record_unread_declaration(
                script, _COMPUTED, hidden="only the dependencies of its profiles"
            )
