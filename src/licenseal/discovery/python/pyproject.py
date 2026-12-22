"""Discover Python dependencies from pyproject.toml files."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import replace
from fnmatch import fnmatchcase
from itertools import chain
from pathlib import Path
from typing import Any, NamedTuple, cast

from licenseal.discovery._read import (
    load_toml,
    record_unexpected_type,
    record_unread_declaration,
    typed_field,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.python import (
    DEV_GROUP_NAMES,
    classifier_license,
    group_for,
    parse_requirement,
    requirement_dependency,
    source_table_origin,
    table_spec,
    with_own_extras,
)
from licenseal.discovery.python.requirements import EDITABLE_RE, RequirementsFiles
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# PEP 503: collapse runs of `-`, `_`, `.` to a single `-` and lowercase.
_pep503_normalize = Ecosystem.PYTHON.identity


def _project_table(filepath: Path, data: dict) -> dict:
    """The PEP 621 ``[project]`` table, empty when absent or not a table."""
    return typed_field(filepath, data, "project", dict) or {}


def _tool_table(filepath: Path, data: dict, name: str) -> dict:
    """The ``[tool.<name>]`` table, empty when absent or not a table."""
    tool = typed_field(filepath, data, "tool", dict) or {}
    return typed_field(filepath, tool, name, dict, f"tool.{name}") or {}


def _string_list(filepath: Path, value: object, section: str, *, entry: bool = False) -> list[str]:
    """Return the strings of a manifest array of requirement strings.

    ``value`` is ``section`` itself, or one of its entries when ``entry`` is
    set (the list behind one extra). A value that is not an array, and an
    item that is not a string, are recorded as gaps: iterating a string here
    would yield one requirement per character.
    """
    entry_of = f"an entry of {section}"
    if value is None:
        return []
    if not isinstance(value, list):
        record_unexpected_type(filepath, entry_of if entry else section)
        return []
    strings = [item for item in value if isinstance(item, str)]
    if len(strings) != len(value):
        record_unexpected_type(filepath, entry_of)
    return strings


def _extract_deps(
    dep_list: list[str], group: DependencyGroup, source: str, filepath: Path, scan_root: Path
) -> list[Dependency]:
    """Convert a list of PEP 508 strings to Dependency objects.

    A direct reference (``name @ <url>``) is a dependency with an origin; one
    to a path that the scan reads is the project's own code and is left out.
    """
    deps = []
    for dep_str in dep_list:
        dep = requirement_dependency(dep_str, group, source, filepath, scan_root)
        if dep is not None:
            deps.append(dep)
    return deps


def _dynamic_files(filepath: Path, table: dict, key: str, section: str) -> list[str]:
    """The files one ``[tool.setuptools.dynamic]`` entry reads its value from.

    ``table[key]`` is the entry, ``{file = "a.txt"}`` or ``{file = ["a.txt",
    "b.txt"]}``, and ``section`` what a gap calls it. An entry with no
    ``file`` key names none.
    """
    entry = typed_field(filepath, table, key, dict, section) or {}
    files = entry.get("file")
    if isinstance(files, str):
        return [files]
    return _string_list(filepath, files, section, entry=True)


def _setuptools_dynamic_deps(
    filepath: Path, data: dict, files: RequirementsFiles
) -> tuple[list[list[Dependency]], dict[str, list[list[Dependency]]]]:
    """The dependencies ``[tool.setuptools.dynamic]`` reads from requirements files.

    ``dependencies = {file = …}`` names the files of the production
    requirements, and each entry of ``optional-dependencies`` those of one
    extra. A file is relative to the directory of the pyproject.toml and is
    read like a ``-r`` include of a requirements file. Returns the production
    dependencies and those of each extra, a list for each file.
    """
    section = "tool.setuptools.dynamic"
    setuptools = _tool_table(filepath, data, "setuptools")
    dynamic = typed_field(filepath, setuptools, "dynamic", dict, section) or {}
    optional_section = f"{section}.optional-dependencies"
    optional = typed_field(filepath, dynamic, "optional-dependencies", dict, optional_section) or {}

    def read(names: list[str], group: DependencyGroup) -> list[list[Dependency]]:
        """The dependencies of the files called ``names``."""
        return list(chain(*(files.referenced(filepath, name, group) for name in names)))

    main = _dynamic_files(filepath, dynamic, "dependencies", f"{section}.dependencies")
    return read(main, DependencyGroup.PROD), {
        extra: read(_dynamic_files(filepath, optional, extra, optional_section), group_for(extra))
        for extra in optional
    }


def _tables_origin(
    filepath: Path, spec: object, what: str, base_dir: Path, scan_root: Path
) -> str | None:
    """Origin a Poetry dependency spec or a uv source declares.

    ``spec`` is one table, or a list holding one table per environment. In
    a list, the first table that names a source outside the registry decides:
    the dependency does not come from the registry everywhere. Empty when no
    table names one; ``None`` for the project's own code, which it is only
    when every table says so.
    """
    origins = [
        source_table_origin(filepath, cast("dict[str, Any]", table), what, base_dir, scan_root)
        for table in (spec if isinstance(spec, list) else [spec])
        if isinstance(table, dict)
    ]
    if origins and all(origin is None for origin in origins):
        return None
    return next((origin for origin in origins if origin), "")


class _PoetryEntry(NamedTuple):
    """An entry of a Poetry dependency table."""

    dep: Dependency
    # Whether it is the project's own code: its path is inside the scanned directory.
    own: bool


def _poetry_entries(
    filepath: Path,
    table: dict,
    section: str,
    group: DependencyGroup,
    source: str,
    scan_root: Path,
) -> list[_PoetryEntry]:
    """The entries of a Poetry dependency table (name → spec).

    A spec with ``git``, ``url``, or ``path`` is a dependency with an origin
    and no version constraint.
    """
    what = f"an entry of {section}"
    entries: list[_PoetryEntry] = []
    for name, spec in table.items():
        if _pep503_normalize(name) == "python":
            continue  # the interpreter constraint, not a package
        origin = _tables_origin(filepath, spec, what, filepath.parent, scan_root)
        if isinstance(spec, list):
            # One constraint table per environment: a valid form with no
            # single version, read as unconstrained.
            version = ""
            extras = frozenset(chain(*(table_spec(filepath, one, what)[1] for one in spec)))
        else:
            version, extras = table_spec(filepath, spec, what)
        dep = Dependency(
            name=name,
            version_constraint="" if origin else version,
            ecosystem=Ecosystem.PYTHON,
            group=group,
            source=source,
            origin=origin or "",
            extras=extras,
        )
        entries.append(_PoetryEntry(dep, own=origin is None))
    return entries


def _with_poetry_entries(
    declared: list[Dependency], entries: list[_PoetryEntry], own: list[str]
) -> list[Dependency]:
    """``declared`` with the entries of a Poetry dependency table read into it.

    ``declared`` are the requirements the standard table of the same
    dependencies holds: ``[project]`` for the main ones, a dependency group
    for the Poetry group of its name. Poetry reads an entry for one of them
    as more about that dependency (its source, its extras), and so does this:
    the requirement keeps its version constraint unless the entry takes it
    off the registry. Any other entry is a dependency of its own.

    The name of an entry that is the project's own code is appended to
    ``own`` instead.
    """
    names = {dep.identity for dep in declared}
    about: dict[str, _PoetryEntry] = {}
    added: list[Dependency] = []
    for entry in entries:
        if entry.own:
            own.append(entry.dep.name)
        if entry.dep.identity in names:
            about[entry.dep.identity] = entry
        elif not entry.own:
            added.append(entry.dep)
    deps: list[Dependency] = []
    for dep in declared:
        entry = about.get(dep.identity, _PoetryEntry(dep, own=False))
        if not entry.own:
            constraint = dep.version_constraint or entry.dep.version_constraint
            deps.append(
                replace(
                    dep,
                    origin=dep.origin or entry.dep.origin,
                    version_constraint="" if entry.dep.origin else constraint,
                    extras=dep.extras | entry.dep.extras,
                )
            )
    return deps + added


# Where a uv source takes a dependency from, by the identity of its name: an
# origin, ``""`` for an index, ``None`` for the project's own code.
_UvSources = dict[str, str | None]


def _uv_sources(filepath: Path, uv: dict, scan_root: Path) -> _UvSources:
    """The ``[tool.uv.sources]`` table, empty when absent.

    A path in it is taken from the directory of ``filepath``, the file that
    holds the table, whichever project of the workspace the dependency is in.
    """
    sources = typed_field(filepath, uv, "sources", dict, "tool.uv.sources") or {}
    what = "an entry of tool.uv.sources"
    origins: _UvSources = {}
    for name, spec in sources.items():
        if not all(
            isinstance(table, dict) for table in (spec if isinstance(spec, list) else [spec])
        ):
            record_unexpected_type(filepath, what)
        origins[_pep503_normalize(name)] = _tables_origin(
            filepath, spec, what, filepath.parent, scan_root
        )
    return origins


class _UvWorkspace(NamedTuple):
    """What a uv workspace root says about the projects below it."""

    # The ``members`` and ``exclude`` globs of ``[tool.uv.workspace]``, each
    # split into its path components.
    members: list[list[str]]
    exclude: list[list[str]]
    # The root's ``[tool.uv.sources]`` table.
    sources: _UvSources


_LONGEST_FILE_NAME = 255


def _glob_components(filepath: Path, value: object, section: str) -> list[list[str]]:
    """The globs of a ``[tool.uv.workspace]`` array, each as path components.

    A glob with a component no file name is long enough to need is recorded
    as a gap and left out: compiling one takes time that grows with the
    square of its length.
    """
    globs = []
    for glob in _string_list(filepath, value, section):
        parts = [part for part in glob.replace("\\", "/").split("/") if part not in {"", "."}]
        if any(len(part) > _LONGEST_FILE_NAME for part in parts):
            record_unread_declaration(filepath, f"an entry of {section}")
        else:
            globs.append(parts)
    return globs


def _uv_workspace(filepath: Path, data: dict, scan_root: Path) -> _UvWorkspace | None:
    """The uv workspace this pyproject.toml is the root of; ``None`` when it declares none."""
    uv = _tool_table(filepath, data, "uv")
    workspace = uv.get("workspace")
    if not isinstance(workspace, dict):
        return None
    return _UvWorkspace(
        members=_glob_components(filepath, workspace.get("members"), "tool.uv.workspace.members"),
        exclude=_glob_components(filepath, workspace.get("exclude"), "tool.uv.workspace.exclude"),
        sources=_uv_sources(filepath, uv, scan_root),
    )


def _matches_glob(parts: Sequence[str], glob: Sequence[str]) -> bool:
    """Whether a relative path matches a glob, both given as path components.

    ``*``, ``?``, and ``[…]`` stay inside one component, as they do when uv
    expands a ``members`` glob. A ``**`` component stands for any number of
    directories, none included.
    """
    # How many leading parts the components read so far can stand for.
    matched = {0}
    for component in glob:
        if not matched:
            return False
        if component == "**":
            matched = set(range(min(matched), len(parts) + 1))
        else:
            matched = {n + 1 for n in matched if parts[n:] and fnmatchcase(parts[n], component)}
    return len(parts) in matched


def _workspace_sources(
    project_dir: Path, workspaces: dict[Path, _UvWorkspace]
) -> _UvSources | None:
    """The ``[tool.uv.sources]`` a project inherits from its uv workspace root.

    The root is the nearest directory above ``project_dir`` that declares a
    workspace. The project is a member of it when its directory matches one
    of the root's ``members`` globs and none of its ``exclude`` globs. Any
    other project below the root is a project of its own and inherits
    nothing.
    """
    root = next((d for d in project_dir.parents if d in workspaces), None)
    if root is None:
        return None
    workspace = workspaces[root]
    parts = project_dir.relative_to(root).parts
    if not any(_matches_glob(parts, glob) for glob in workspace.members):
        return None
    if any(_matches_glob(parts, glob) for glob in workspace.exclude):
        return None
    return workspace.sources


def _pdm_groups(filepath: Path, data: dict) -> dict:
    """The ``[tool.pdm.dev-dependencies]`` table: a list of requirements for each group."""
    section = "dev-dependencies"
    pdm = _tool_table(filepath, data, "pdm")
    return typed_field(filepath, pdm, section, dict, f"tool.pdm.{section}") or {}


def _group_entries(filepath: Path, data: dict) -> tuple[dict[str, list[str]], dict[str, set[str]]]:
    """What each PEP 735 ``[dependency-groups]`` group holds, by its identity.

    Returns the requirement strings of each group, and the groups each one
    includes (``{ include-group = "<other>" }``). Names are compared under
    PEP 503, and two spellings of one name are one group. An included group
    that neither this table nor the one of Poetry or PDM declares is a gap.
    """
    strings: dict[str, list[str]] = {}
    includes: dict[str, set[str]] = {}
    section = "dependency-groups"
    table = typed_field(filepath, data, section, dict) or {}
    for name, entries in table.items():
        if not isinstance(entries, list):
            record_unexpected_type(filepath, f"an entry of {section}")
            continue
        listed = strings.setdefault(_pep503_normalize(name), [])
        included = includes.setdefault(_pep503_normalize(name), set())
        for entry in entries:
            include = entry.get("include-group") if isinstance(entry, dict) else None
            if isinstance(entry, str):
                listed.append(entry)
            elif isinstance(include, str):
                included.add(_pep503_normalize(include))
            else:
                record_unexpected_type(filepath, f"an entry of {section}")
    poetry = _tool_table(filepath, data, "poetry")
    poetry_groups = typed_field(filepath, poetry, "group", dict, "tool.poetry.group") or {}
    declared = map(_pep503_normalize, (*table, *poetry_groups, *_pdm_groups(filepath, data)))
    if not set().union(*includes.values()) <= set(declared):
        record_unread_declaration(
            filepath, "an include of a dependency group that it does not declare"
        )
    return strings, includes


def _dependency_groups(
    filepath: Path, data: dict, source: str, scan_root: Path
) -> dict[str, list[Dependency]]:
    """The dependencies of each PEP 735 ``[dependency-groups]`` group, by its identity.

    A group is DEV when its name is a development one, or when a DEV group
    includes it: a group named ``dev`` can hold nothing but includes, and the
    included groups (``build-test``, ``type-stubs``, …) say nothing by their
    own names. Every other group is PROD. A requirement is in the group that
    lists it, whatever group includes that one.
    """
    strings, includes = _group_entries(filepath, data)
    dev_reachable: set[str] = set()
    queue = [name for name in strings if name in DEV_GROUP_NAMES]
    while queue:
        name = queue.pop()
        if name not in dev_reachable:
            dev_reachable.add(name)
            queue.extend(includes.get(name, ()))
    return {
        name: _extract_deps(
            requirements,
            DependencyGroup.DEV if name in dev_reachable else DependencyGroup.PROD,
            source,
            filepath,
            scan_root,
        )
        for name, requirements in strings.items()
    }


# An extra or a dependency group of a project: which of the two, and its identity.
ListKey = tuple[str, str]
EXTRA, GROUP = "extra", "group"


class DeclaredList(NamedTuple):
    """What an extra or a dependency group of a pyproject.toml holds."""

    # The identities of the requirements it lists itself.
    names: set[str]
    # The groups it includes, and the project's own extras it requires.
    includes: set[ListKey]


def declared_lists(filepath: Path, data: dict) -> dict[ListKey, DeclaredList]:
    """The extras and dependency groups a parsed pyproject.toml declares.

    uv.lock lists a group or an extra that includes others in full. This says
    which of its requirements it holds only because it includes them.
    """
    owner = _pyproject_owner_name(filepath, data)
    strings, includes = _group_entries(filepath, data)
    uv = _tool_table(filepath, data, "uv")
    uv_section = "tool.uv.dev-dependencies"
    uv_dev = _string_list(filepath, uv.get("dev-dependencies"), uv_section)
    if uv_dev:
        strings["dev"] = strings.get("dev", []) + uv_dev
    section = "project.optional-dependencies"
    project = _project_table(filepath, data)
    optional = typed_field(filepath, project, "optional-dependencies", dict, section) or {}
    entries = [((GROUP, name), listed) for name, listed in strings.items()]
    entries += [
        ((EXTRA, _pep503_normalize(extra)), _string_list(filepath, listed, section, entry=True))
        for extra, listed in optional.items()
    ]
    lists: dict[ListKey, DeclaredList] = {
        (GROUP, name): DeclaredList(set(), {(GROUP, other) for other in others})
        for name, others in includes.items()
    }
    for key, listed in entries:
        names, included = lists.setdefault(key, DeclaredList(set(), set()))
        for requirement in filter(None, map(parse_requirement, listed)):
            name = _pep503_normalize(requirement.name)
            if name == owner and requirement.extras and not requirement.url:
                included.update((EXTRA, _pep503_normalize(extra)) for extra in requirement.extras)
            else:
                names.add(name)
    return lists


def _with_uv_sources(
    deps: list[Dependency], sources: _UvSources, own: list[str], named: set[str]
) -> list[Dependency]:
    """``deps`` with the origins that ``[tool.uv.sources]`` gives them.

    ``git`` / ``url`` / ``path`` take a requirement off the registry;
    ``index`` leaves it a registry requirement, and its identity is added to
    ``named``; ``workspace = true`` and a path that the scan reads make it
    the project's own code, and its name is appended to ``own``.
    """
    out = []
    for dep in deps:
        if dep.origin or dep.identity not in sources:
            out.append(dep)
            continue
        origin = sources[dep.identity]
        if origin is None:
            own.append(dep.name)
        elif origin:
            out.append(replace(dep, origin=origin, version_constraint=""))
        else:
            named.add(dep.identity)
            out.append(dep)
    return out


class _Project(NamedTuple):
    """What the project of one pyproject.toml requires in production, and what its extras do."""

    filepath: Path
    data: dict
    # The path of the file from the scanned directory.
    source: str
    # The identity of the project's name, "" when the file gives none.
    owner: str
    # A list for each section or requirements file that holds some.
    required: list[list[Dependency]]
    extras: dict[str, list[list[Dependency]]]
    # The entries of ``[tool.poetry.dependencies]``.
    poetry: list[_PoetryEntry]
    sources: _UvSources


def _read_project(
    filepath: Path,
    data: dict,
    source: str,
    scan_root: Path,
    files: RequirementsFiles,
    inherited_sources: _UvSources | None,
) -> _Project:
    """Read the production requirements and the extras of a parsed pyproject.toml.

    A section or an entry that is not the type its format defines is
    recorded as a gap on ``filepath`` and read as absent; every other section
    is still read.

    ``files`` reads the requirements files a setuptools table names.

    ``inherited_sources`` is the ``[tool.uv.sources]`` table of the uv
    workspace root this file's project is a member of; this file's own
    entries override it.
    """
    # PEP 621: [project.dependencies] and [project.optional-dependencies],
    # each with what setuptools reads from requirements files at build time.
    project = _project_table(filepath, data)
    prod_deps = _string_list(filepath, project.get("dependencies"), "project.dependencies")
    required = [_extract_deps(prod_deps, DependencyGroup.PROD, source, filepath, scan_root)]
    dynamic, dynamic_extras = _setuptools_dynamic_deps(filepath, data, files)
    required.extend(dynamic)
    optional_section = "project.optional-dependencies"
    optional = typed_field(filepath, project, "optional-dependencies", dict, optional_section) or {}
    extras: dict[str, list[list[Dependency]]] = {}
    for extra, listed in optional.items():
        strings = _string_list(filepath, listed, optional_section, entry=True)
        extras.setdefault(_pep503_normalize(extra), []).append(
            _extract_deps(strings, group_for(extra), source, filepath, scan_root)
        )
    for extra, lists in dynamic_extras.items():
        extras.setdefault(_pep503_normalize(extra), []).extend(lists)

    poetry = _tool_table(filepath, data, "poetry")
    section = "tool.poetry.dependencies"
    table = typed_field(filepath, poetry, "dependencies", dict, section) or {}
    entries = _poetry_entries(filepath, table, section, DependencyGroup.PROD, source, scan_root)
    # What a Poetry extra adds is in the table of the dependencies.
    for extra in typed_field(filepath, poetry, "extras", dict, "tool.poetry.extras") or {}:
        extras.setdefault(_pep503_normalize(extra), [])

    uv = _tool_table(filepath, data, "uv")
    sources = (inherited_sources or {}) | _uv_sources(filepath, uv, scan_root)
    owner = _pyproject_owner_name(filepath, data)
    return _Project(filepath, data, source, owner, required, extras, entries, sources)


def _required_extras(projects: list[_Project]) -> dict[str, set[str]]:
    """The extras that the projects of the tree require of each other in production.

    The identities of the extras, by that of the project that has them. An
    extra that a required one names is required too. What only an extra or a
    dependency group names is not here: as inside one project, that leaves
    the requirements of the extra in the group its own name gives them.

    An extra with a development name that no pyproject.toml declares is a
    gap: when it is in a ``setup.py``, its requirements are read as dev.
    """
    owners = {project.owner for project in projects}
    lists: dict[tuple[str, str], list[tuple[_Project, list[Dependency]]]] = {}
    for project in projects:
        for extra, listed in project.extras.items():
            lists.setdefault((project.owner, extra), []).extend((project, one) for one in listed)

    def is_own(project: _Project, dep: Dependency) -> bool:
        """Whether what ``project`` requires is a project of the tree."""
        if dep.identity in project.sources and dep.identity != project.owner:
            return project.sources[dep.identity] is None
        return dep.identity in owners and not dep.origin

    required: dict[str, set[str]] = {}
    pending = [(project, listed) for project in projects for listed in project.required]
    seen: set[tuple[Path, int]] = set()

    def require(project: _Project, deps: Iterable[Dependency]) -> None:
        """Take in the extras that ``project`` requires of the projects ``deps`` are."""
        for dep in deps:
            for extra in map(_pep503_normalize, dep.extras):
                if (dep.identity, extra) in lists:
                    if extra not in required.setdefault(dep.identity, set()):
                        required[dep.identity].add(extra)
                        pending.extend(lists[dep.identity, extra])
                elif dep.identity != project.owner and group_for(extra) == DependencyGroup.DEV:
                    record_unread_declaration(
                        project.filepath, "a development extra of another project"
                    )

    for project in projects:
        require(project, [dep for dep, own in project.poetry if own or is_own(project, dep)])
    while pending:
        project, listed = pending.pop()
        # Any number of extras can hold one list, by the name of its file.
        if (project.filepath, id(listed)) not in seen:
            seen.add((project.filepath, id(listed)))
            require(project, [dep for dep in listed if is_own(project, dep)])
    return required


class _Declared(NamedTuple):
    """What one pyproject.toml declares."""

    deps: list[Dependency]
    # The names of dependencies that are the project's own code: a path that
    # the scan reads, or a uv workspace member.
    own: list[str]
    # The identities of dependencies a uv source takes from an index: registry
    # packages, whatever a project of the scanned tree is called.
    from_index: set[str]


def _project_deps(project: _Project, required_extras: set[str], scan_root: Path) -> _Declared:
    """The dependencies of one project, those of its extras and dependency groups included.

    ``required_extras`` are the extras that the projects of the tree require
    of it in production.
    """
    filepath, data, source = project.filepath, project.data, project.source

    # PEP 735: [dependency-groups] (uv, pdm), and the older lists of uv and PDM,
    # which hold development dependencies only.
    groups = _dependency_groups(filepath, data, source, scan_root)
    uv = _tool_table(filepath, data, "uv")
    uv_section = "tool.uv.dev-dependencies"
    older = _string_list(filepath, uv.get("dev-dependencies"), uv_section)
    for listed in _pdm_groups(filepath, data).values():
        for line in _string_list(filepath, listed, "tool.pdm.dev-dependencies", entry=True):
            editable = EDITABLE_RE.match(line)
            older.append(editable.group("target") if editable else line)
    groups.setdefault("dev", []).extend(
        _extract_deps(older, DependencyGroup.DEV, source, filepath, scan_root)
    )

    own: list[str] = []
    from_index: set[str] = set()

    def settled(
        required: list[list[Dependency]], lists: Iterable[list[Dependency]]
    ) -> list[Dependency]:
        """The lists as one, with the project's own extras and the uv sources read into it."""
        deps = with_own_extras(required, lists, {project.owner}, project.extras, filepath)
        return _with_uv_sources(deps, project.sources, own, from_index)

    needed = [
        listed for extra in sorted(required_extras) for listed in project.extras.get(extra, ())
    ]
    main = settled([*project.required, *needed], chain(*project.extras.values()))
    groups = {name: settled([], [deps]) for name, deps in groups.items()}

    # Poetry: [tool.poetry.dependencies], [tool.poetry.group.*.dependencies],
    # and the older [tool.poetry.dev-dependencies].
    main = _with_poetry_entries(main, project.poetry, own)
    poetry = _tool_table(filepath, data, "poetry")
    section = "tool.poetry.dev-dependencies"
    table = typed_field(filepath, poetry, "dev-dependencies", dict, section) or {}
    entries = _poetry_entries(filepath, table, section, DependencyGroup.DEV, source, scan_root)
    groups["dev"] = _with_poetry_entries(groups["dev"], entries, own)
    section = "tool.poetry.group"
    entry_of = f"an entry of {section}"
    for name, group_data in (typed_field(filepath, poetry, "group", dict, section) or {}).items():
        if not isinstance(group_data, dict):
            record_unexpected_type(filepath, entry_of)
            continue
        table = typed_field(filepath, group_data, "dependencies", dict, entry_of) or {}
        entries = _poetry_entries(filepath, table, section, group_for(name), source, scan_root)
        identity = _pep503_normalize(name)
        groups[identity] = _with_poetry_entries(groups.get(identity, []), entries, own)

    deps = main + [dep for group_deps in groups.values() for dep in group_deps]
    return _Declared(deps, own, from_index)


def discover_pyproject_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    files: RequirementsFiles | None = None,
) -> tuple[list[Dependency], int]:
    """Discover dependencies from every pyproject.toml in the project tree.

    Python monorepos (uv workspaces, poetry workspaces, ad-hoc multi-package
    layouts such as a ``libs/*`` tree) declare deps in nested pyproject.toml
    files. Walk the tree, parse each, and filter out workspace-internal
    references (deps whose name matches another pyproject in the project).

    Self-referential exception: a pyproject that lists its own ``name``,
    without extras, as a dep targets the published-registry version of itself
    (e.g. doc builds pulling the installed wheel), not a workspace alias —
    that dep is preserved. So is one that its own source declaration places
    on an index or off the registry: it is not the package in the tree.

    A dependency declared from a path that the scan reads, or as
    a uv workspace member, is the project's own code and is not returned.

    Returns ``(deps, filtered_count)`` where ``filtered_count`` is the number
    of deps removed because their name matched a workspace-local package.
    ``files`` holds the requirements files the scan has read so far.
    """
    pyprojects = walk_project_files(project_path, "pyproject.toml", exclude_paths=exclude_paths)
    if not pyprojects:
        return [], 0

    parsed = [(pj, data) for pj in pyprojects if (data := load_toml(pj)) is not None]
    # A uv workspace root's ``[tool.uv.sources]`` applies to its members.
    workspaces = {
        pj.parent: workspace
        for pj, data in parsed
        if (workspace := _uv_workspace(pj, data, project_path)) is not None
    }

    files = files or RequirementsFiles(project_path)
    projects = [
        # Paths come from the walker rooted at project_path, so relative_to
        # is safe. ``as_posix`` keeps the JSON output cross-platform.
        _read_project(
            pj,
            data,
            pj.relative_to(project_path).as_posix(),
            project_path,
            files,
            _workspace_sources(pj.parent, workspaces),
        )
        for pj, data in parsed
    ]
    local_names = {project.owner for project in projects if project.owner}
    required_extras = _required_extras(projects)

    kept: list[Dependency] = []
    filtered = 0
    for project in projects:
        declared = _project_deps(project, required_extras.get(project.owner, set()), project_path)
        from_elsewhere = {project.owner, *declared.from_index}
        for dep in declared.deps:
            if (
                dep.identity in local_names
                and not dep.origin
                and dep.identity not in from_elsewhere
            ):
                filtered += 1
            else:
                kept.append(dep)
        filtered += sum(_pep503_normalize(name) in local_names for name in declared.own)
    return kept, filtered


def _pyproject_owner_name(filepath: Path, data: dict) -> str:
    """Return the PEP 503-normalized name a pyproject.toml declares for itself.

    PEP 621 ``[project].name`` takes precedence; Poetry's ``[tool.poetry].name``
    is the legacy form still seen on older packages.
    """
    for table in (_project_table(filepath, data), _tool_table(filepath, data, "poetry")):
        name = table.get("name")
        if isinstance(name, str) and name:
            return _pep503_normalize(name)
    return ""


def detect_project_license_pyproject(pyproject: Path) -> str:
    """Return the license one ``pyproject.toml`` declares for its project, or ``""``."""
    data = load_toml(pyproject)
    return "" if data is None else _detect_license_in_data(pyproject, data)


def _detect_license_in_data(filepath: Path, data: dict) -> str:
    """Read the project's license from one parsed pyproject.toml.

    The license fields describe the project, not a dependency: one of the
    wrong type reads as absent, which leaves the project at the strictest
    default rather than losing anything from the scan.
    """
    project = _project_table(filepath, data)

    # PEP 639: license field can be a string (SPDX) or dict with text/file
    license_val = project.get("license")
    if isinstance(license_val, str) and license_val:
        return license_val
    if isinstance(license_val, dict):
        text = license_val.get("text", "")
        if isinstance(text, str) and text:
            return text

    # Fallback: check classifiers
    classifiers = project.get("classifiers")
    declared = classifier_license(
        entry
        for entry in (classifiers if isinstance(classifiers, list) else [])
        if isinstance(entry, str)
    )
    if declared:
        return declared

    # Legacy Poetry layout: license lives under [tool.poetry] with no PEP 621.
    poetry_license = _tool_table(filepath, data, "poetry").get("license")
    if isinstance(poetry_license, str) and poetry_license:
        return poetry_license

    return ""
