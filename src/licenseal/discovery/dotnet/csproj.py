"""Read the dependencies that MSBuild files declare.

A .NET project declares its direct dependencies as ``<PackageReference>``
items of its project file (``.csproj``, ``.fsproj``, ``.vbproj``; SDK-style
or legacy, with or without the MSBuild XML namespace):

.. code-block:: xml

    <Project Sdk="Microsoft.NET.Sdk">
        <ItemGroup>
            <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
            <PackageReference Include="Serilog"><Version>3.1.1</Version></PackageReference>
            <PackageReference Include="Central.Lib" />
            <ProjectReference Include="..\\Other.Project\\Other.csproj" />
        </ItemGroup>
    </Project>

Three more files take part, each the nearest of its name in the directory of
the project or above it. MSBuild imports them into the project in this order,
and :mod:`._msbuild` evaluates them in it:

1. ``Directory.Build.props``;
2. ``Directory.Packages.props`` (Central Package Management): the versions of
   packages that the projects reference without one, as ``<PackageVersion>``
   items, and ``<GlobalPackageReference>`` items, which every project gets;
3. the project file;
4. ``Directory.Build.targets``.

**Version** of a reference: its ``VersionOverride``, else its ``Version``,
else the central one. What a ``<PackageReference Update="…">`` behind the
reference sets replaces its own. A version that depends on a ``Condition``
that cannot be evaluated gives one row for each value it can have. One that
holds a property no file sets keeps the ``$(…)`` and is reported as UNKNOWN.

**Conditions** decide which definition of a property or a version applies.
They never leave out a reference: the references of every ``<When>`` /
``<Otherwise>`` branch and of every target framework are reported.

**Group.** DEV for a ``<GlobalPackageReference>``, for a reference with
``PrivateAssets="all"`` (an analyzer, a test framework: not passed on to
consumers), and for one whose ``Condition``, or that of its ``<ItemGroup>``,
is as a whole a Debug / Test configuration or ``IsTestProject`` comparison.
PROD otherwise, also when the condition only contains such a comparison
(``… Or '$(Configuration)' == 'Release'``).

**Source.** A row names the file that MSBuild takes the reference from by
itself: the project file, or one of the three others. That is also the source
of a reference in a file it imports.

``<ProjectReference>`` items point at other project files and are not NuGet
dependencies: nothing is looked up for them. One that points into a directory
of the scanned tree that the scan walks is the project's own code and is no
row (the project IDs of the in-tree project files are workspace-local
sentinels). Any other one (outside the scanned directory, under a directory
the walk skips, or not there) is a ``Dependency`` named after the referenced
project file, with the path as written as its origin. A path that cannot be
located, because it holds a property no file sets, is the project's own code
when the scanned tree has a project file of that name. An ``Include`` with
wildcards (``tests/**/*.csproj``) is judged by the directory its literal part
names, and a row for it is named by the pattern, never by a file stem cut out
of it.
"""

from __future__ import annotations

import fnmatch
import re
from itertools import takewhile
from pathlib import Path, PureWindowsPath
from xml.etree.ElementTree import Element  # nosec B405

from licenseal.discovery._origin import path_origin
from licenseal.discovery._read import record_unread_declaration
from licenseal.discovery._walk import walk_project_files_matching
from licenseal.discovery.dotnet._msbuild import (
    MOST_READINGS,
    SCAN_ROOT,
    Evaluation,
    Files,
    Item,
    local_name,
    read_document,
    split_list,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem, strip_url_credentials

# File extensions we treat as .NET project files. All three share the
# MSBuild schema; ``.vcxproj`` (C++) and ``.shproj`` (shared) are
# intentionally NOT included — they don't carry NuGet PackageReferences.
_PROJECT_EXTENSIONS = (".csproj", ".fsproj", ".vbproj")

# The files MSBuild imports by itself, ahead of the project file and behind it.
_IMPORTED_BEFORE = ("Directory.Build.props", "Directory.Packages.props")
_IMPORTED_AFTER = ("Directory.Build.targets",)

# MSBuild ``Condition="…"`` values that mark a package as DEV-only, in the
# form they are compared in: lowercased, spaces removed. The match is on the
# whole condition — one of these combined with anything else (``Or``,
# ``And``, a second comparison) is not a DEV condition.
_DEV_CONDITIONS = frozenset(
    {
        "'$(configuration)'=='debug'",
        "'$(configuration)'=='test'",
        "'$(istestproject)'=='true'",
        "$(istestproject)=='true'",
    }
)

# What a package name holds when it is not written out: a property, an item
# list or its metadata, a pattern, the place of a file.
_NOT_A_NAME_RE = re.compile(rf"[$@%]\(|[*?{SCAN_ROOT}]")
_UNNAMED = "a package item whose name is not written out"

# The wildcard characters of an item ``Include`` (``**`` is two of the first).
_WILDCARDS = frozenset("*?")

_identity = Ecosystem.DOTNET.identity

# The readings of a value, None for a build in which nothing sets it.
_Readings = dict[str | None, None]
_UNSET: _Readings = {None: None}

# The metadata of a reference that is read.
_METADATA = ("versionoverride", "version", "privateassets")


def _is_dev_condition(condition: str) -> bool:
    """True when ``condition`` is, as a whole, one of the DEV-only comparisons."""
    return condition.lower().replace(" ", "") in _DEV_CONDITIONS


def _own_properties(root: Element) -> dict[str, str]:
    """The properties of a file's own ``<PropertyGroup>`` elements, as written.

    They are read whatever their ``Condition``, the last definition of each;
    those in a branch of a ``<Choose>`` are not. The names are in lower case.
    """
    return {
        local_name(element.tag): value
        for group in root
        if local_name(group.tag) == "propertygroup"
        for element in group
        if (value := (element.text or "").strip())
    }


def _discover_workspace_local_project_ids(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> set[str]:
    """Collect the package ID of every in-tree .NET project file, as identity keys.

    It is the ``<PackageId>`` that the project file writes out, else the file
    stem. NuGet ids are compared without regard to case, so the ids are returned
    as ``Ecosystem.identity`` keys, and a package id is looked up in the set
    by its own key.

    Used to filter ``<PackageReference Include="X" />`` entries where ``X``
    matches an in-tree project's ID — that would be a workspace-local
    project pulled in via NuGet by mistake (rare but observed in
    migration-state codebases). The primary filtering happens via
    ``<ProjectReference>`` which is structurally a different element;
    this set guards the corner-case overlap.
    """
    local: set[str] = set()
    for project_file in _walk_project_files(project_path, exclude_paths=exclude_paths):
        root = read_document(project_file)
        if root is None:
            continue
        package_id = _own_properties(root).get("packageid", "$(")
        local.add(_identity(project_file.stem if "$(" in package_id else package_id))
    return local


def _walk_project_files(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every ``.csproj`` / ``.fsproj`` / ``.vbproj`` under the project tree."""

    def _match(name: str) -> bool:
        return name.lower().endswith(_PROJECT_EXTENSIONS)

    return walk_project_files_matching(project_path, _match, exclude_paths=exclude_paths)


def _literal_prefix(pattern: str) -> str:
    """The directory a wildcard ``Include`` names before its first wildcard segment.

    ``tests/**/*.csproj`` → ``tests``; ``Lib*/*.csproj`` → the empty path,
    which is the directory of the project file itself.
    """
    segments = pattern.replace("\\", "/").split("/")
    return "/".join(takewhile(_WILDCARDS.isdisjoint, segments))


def _file_name_matcher(file_name: str) -> re.Pattern[str]:
    """Matcher for a referenced file name, in which ``*`` and ``?`` are wildcards.

    The expression that ``fnmatch`` builds does not go back over what a ``*``
    has matched, so many of them cost no more than one.
    """
    return re.compile(fnmatch.translate(file_name.replace("[", "[[]")))


def _is_own_project(
    path: str, project_file: Path, scan_root: Path, local_file_names: set[str]
) -> bool:
    """Whether the scan reads the project, or the projects, that ``path`` names.

    ``path`` is read from ``project_file``. With wildcards
    (``tests/**/*.csproj``) it names many project files and is judged by the
    directory its literal part names, the part before the first segment that
    holds a wildcard: when the scan walks that directory, the projects the
    pattern matches are ones it reads.

    A path that still holds a ``$(…)`` token cannot be located: it is the
    project's own code when ``local_file_names`` (the lowercased names of the
    project files of the scanned tree) has a name the file name matches.
    """
    if "$(" in path:
        matcher = _file_name_matcher(PureWindowsPath(path).name.lower())
        return any(matcher.fullmatch(name) for name in local_file_names)
    wildcard = not _WILDCARDS.isdisjoint(path)
    directory = _literal_prefix(path) if wildcard else str(PureWindowsPath(path).parent)
    base = project_file.parent
    if path.startswith(SCAN_ROOT):
        base, directory = scan_root, directory[1:]
    return path_origin(directory, base, scan_root) is None


def _project_reference_dependencies(
    evaluation: Evaluation,
    project_file: Path,
    scan_root: Path,
    local_file_names: set[str],
) -> list[Dependency]:
    """One dependency per ``<ProjectReference>`` to a project the scan does not read.

    An ``Include`` can list several paths, separated by ``;``; each is judged
    by itself. The dependency is named after the referenced project file, or
    is named by the pattern as written when the path has wildcards, and
    carries the path as written as its origin.
    """
    out: list[Dependency] = []
    for item in evaluation.items:
        if item.kind != "projectreference" or item.file.source != project_file or item.is_update:
            continue
        for written in split_list(item.spec):
            path = next(
                (
                    path
                    for value in evaluation.expand(written, item)
                    for path in split_list(value)
                    if not _is_own_project(path, project_file, scan_root, local_file_names)
                ),
                None,
            )
            if path is None:
                continue
            wildcard = not _WILDCARDS.isdisjoint(path)
            out.append(
                Dependency(
                    name=written if wildcard else PureWindowsPath(path).stem or written,
                    version_constraint="",
                    ecosystem=Ecosystem.DOTNET,
                    group=DependencyGroup.PROD,
                    source=project_file.relative_to(scan_root).as_posix(),
                    origin=strip_url_credentials(written),
                )
            )
    return out


def _package_names(evaluation: Evaluation, item: Item) -> list[str]:
    """The packages that an item names; one it does not write out is a gap."""
    names = [name for value in evaluation.expand(item.spec, item) for name in split_list(value)]
    known = [name for name in names if not _NOT_A_NAME_RE.search(name)]
    if len(known) < len(names):
        record_unread_declaration(item.file.path, _UNNAMED)
    return known


def _is_dev(item: Item, private_assets: _Readings) -> bool:
    """Whether a reference is a development dependency.

    It is included only when its own condition and that of its group both
    hold, so either one being a DEV condition makes it one. ``PrivateAssets``
    makes it one when it is ``all`` in every build.
    """
    if item.kind == "globalpackagereference" or any(map(_is_dev_condition, item.conditions)):
        return True
    return all((value or "").lower() == "all" for value in private_assets)


def _over(later: _Readings, earlier: _Readings) -> _Readings:
    """The readings of a value that ``later`` sets, or ``earlier`` where that does not."""
    if None not in later:
        return later
    both = {**earlier, **dict.fromkeys(value for value in later if value is not None)}
    # With too many, the value is not known.
    return both if len(both) <= MOST_READINGS else {"$(Version)": None}


def _set_by(evaluation: Evaluation, item: Item, name: str) -> _Readings:
    """What an item sets the metadata ``name`` of another one to, if its condition holds."""
    applies = evaluation.applies(item)
    said = _UNSET if applies is False else evaluation.metadata(item, name)
    return said if applies else {**_UNSET, **said}


def _package_versions(evaluation: Evaluation) -> list[tuple[Path, str, bool, list[str]]]:
    """The packages that the items of an evaluation reference.

    Each with its source, its name, whether it is a development dependency,
    and its versions.
    """
    items = [
        (item, name)
        for item in evaluation.items
        if item.kind != "projectreference"
        for name in _package_names(evaluation, item)
    ]
    referenced = {
        _identity(name)
        for item, name in items
        if item.kind != "packageversion" and not item.is_update
    }
    central: dict[str, _Readings] = {}
    for item, name in items:
        key = _identity(name)
        if (
            item.kind == "packageversion"
            and key in referenced
            and (key in central or not item.is_update)
        ):
            central[key] = _over(_set_by(evaluation, item, "version"), central.get(key, _UNSET))

    out: list[tuple[Path, str, bool, list[str]]] = []
    # What the updates behind an item set. An update changes the references
    # that stand before it, so the items are read from the last to the first.
    updated: dict[tuple[str, str], _Readings] = {}
    for item, name in reversed(items):
        key = _identity(name)
        if item.kind == "packageversion" or key not in referenced:
            continue
        said = {}
        for metadata in _METADATA:
            own = (
                _set_by(evaluation, item, metadata)
                if item.is_update
                else evaluation.metadata(item, metadata)
            )
            said[metadata] = _over(updated.get((key, metadata), _UNSET), own)
        if item.is_update:
            updated.update({(key, metadata): readings for metadata, readings in said.items()})
            continue
        # An empty version is none.
        override, version = (
            dict.fromkeys(value or None for value in said[metadata]) for metadata in _METADATA[:2]
        )
        versions = _over(_over(override, version), central.get(key, _UNSET))
        known = [value for value in versions if value]
        out.append((item.file.source, name, _is_dev(item, said["privateassets"]), known or [""]))
    return out[::-1]


def discover_msbuild_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover the direct dependencies that the MSBuild files under ``project_path`` declare.

    Every project file in the tree (subject to the shared ``exclude_paths``
    set) is evaluated with the ``Directory.Build`` and
    ``Directory.Packages.props`` files above it. One of those that no project
    file takes in (it can be meant for a kind of project that is not read) is
    evaluated without one, so that its references are reported too.

    Returns ``(deps, filtered_count)`` where ``filtered_count`` is the number
    of references dropped because they pointed at an in-tree workspace-local
    project ID (the rare corner case where a NuGet package shares a name
    with a sibling project).
    """
    workspace_local = _discover_workspace_local_project_ids(
        project_path, exclude_paths=exclude_paths
    )
    project_files = _walk_project_files(project_path, exclude_paths=exclude_paths)
    local_file_names = {project_file.name.lower() for project_file in project_files}
    shared_names = (*_IMPORTED_BEFORE, *_IMPORTED_AFTER)
    shared_files = walk_project_files_matching(
        project_path, shared_names.__contains__, exclude_paths=exclude_paths
    )
    walked = set(shared_files)
    files = Files(project_path)

    # The rows of each file, project files first.
    rows: dict[Path, list[Dependency]] = {path: [] for path in (*project_files, *shared_files)}
    seen: set[tuple[Path, str, str, bool]] = set()
    filtered: set[tuple[Path, str]] = set()

    def add_nearest(evaluation: Evaluation, name: str, directory: Path) -> None:
        """Add the nearest file called ``name`` in ``directory`` or above it, if there is one."""
        for parent in (directory, *directory.parents):
            if parent / name in walked:
                root = files.document(parent / name)
                if root is not None:
                    evaluation.add(parent / name, root)
                return

    def take_rows(evaluation: Evaluation, only: Path | None = None) -> None:
        """Add the evaluation's rows, or those that the file ``only`` is the source of."""
        for path, name, dev, versions in _package_versions(evaluation):
            key = _identity(name)
            if only is not None and path != only:
                continue
            if key in workspace_local:
                filtered.add((path, key))
                continue
            for version in versions:
                # Each project under a shared file takes the same reference in.
                if (path, key, version, dev) in seen:
                    continue
                seen.add((path, key, version, dev))
                rows[path].append(
                    Dependency(
                        name=name,
                        version_constraint=version,
                        ecosystem=Ecosystem.DOTNET,
                        group=DependencyGroup.DEV if dev else DependencyGroup.PROD,
                        source=path.relative_to(project_path).as_posix(),
                    )
                )

    taken_in: set[Path] = set()

    def evaluate(project_file: Path, root: Element, *, per_framework: bool = False) -> Evaluation:
        """Evaluate a project file with the shared files that a build imports into it."""
        evaluation = Evaluation(files, project_file, per_framework=per_framework)
        for name in _IMPORTED_BEFORE:
            add_nearest(evaluation, name, project_file.parent)
        evaluation.add(project_file, root, follow_imports=False)
        for name in _IMPORTED_AFTER:
            add_nearest(evaluation, name, project_file.parent)
        taken_in.update(evaluation.paths)
        return evaluation

    for project_file in project_files:
        root = read_document(project_file)
        if root is None:
            continue
        evaluation = evaluate(project_file, root)
        if evaluation.targets_several:
            evaluation = evaluate(project_file, root, per_framework=True)
        take_rows(evaluation)
        rows[project_file] += _project_reference_dependencies(
            evaluation, project_file, project_path, local_file_names
        )
    for shared_file in shared_files:
        if shared_file not in taken_in:
            evaluation = Evaluation(files)
            for name in shared_names:
                add_nearest(evaluation, name, shared_file.parent)
            take_rows(evaluation, only=shared_file)

    return [row for path in rows for row in rows[path]], len(filtered)


def detect_project_license_csproj(project_file: Path) -> str:
    """Return the license one project file declares for its package, or ``""``.

    Authored-package projects (NuGet packages that ARE the project, not
    consuming applications) carry license metadata in their project file:

    * ``<PackageLicenseExpression>MIT</PackageLicenseExpression>`` — modern
      SPDX expression, returned as declared.
    * ``<PackageLicenseUrl>https://…</PackageLicenseUrl>`` — legacy URL,
      returned as declared when there is no expression. The license
      normalizer maps a URL of a canonical license page to its SPDX ID and
      recognises no other URL.
    * Neither present → the empty string (an application project).
    """
    root = read_document(project_file)
    if root is None:
        return ""
    properties = _own_properties(root)
    return properties.get("packagelicenseexpression") or properties.get("packagelicenseurl", "")
