"""Discover Rust dependencies from Cargo.toml files.

A dependency declared with ``git``, or with a ``path`` that the scan does not
read, is not a crates.io release: it is emitted with an origin and is
never looked up. So is a registry dependency that a ``[patch]`` or
``[replace]`` entry of its workspace redirects to git or to such a path. A
``path`` the scan reads (a directory of the scanned tree that the walk enters)
is the project's own code and is not a dependency. A ``registry = "…"`` key
names another registry: that dependency stays a registry one.

A dependency declared by version is a crates.io release even when a crate of
its name is in the tree: a crate can depend on another published version of
itself, and a fork is kept beside what still uses the original.

A ``dep = { workspace = true }`` entry takes its declaration from the root of
its workspace, which is found as cargo finds it (:func:`_workspace_root`). When
the root is not in the scanned directory, what the entry stands for is not
known: it is a dependency without a version, and a gap on the manifest.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import replace
from itertools import chain
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple, cast

from licenseal.discovery._origin import (
    UNRECORDED,
    git_origin,
    is_own_by_name,
    is_remote,
    path_origin,
    same_source,
)
from licenseal.discovery._read import (
    load_toml,
    record_unexpected_type,
    record_unfollowed_reference,
    record_unread_declaration,
    rejected_path_reference,
    typed_field,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.RUST.identity

# The tables of dependencies. Before edition 2024 cargo also takes the two with
# a hyphen spelled with an underscore, and ignores that spelling where the
# hyphenated one is present.
_SECTIONS = (
    ("dependencies", DependencyGroup.PROD),
    ("build-dependencies", DependencyGroup.PROD),
    ("dev-dependencies", DependencyGroup.DEV),
)
# The keys that say which revision of a git dependency to take, most
# specific first.
_REVISION_KEYS = ("rev", "tag", "branch")
# What ends the crate name in a ``[replace]`` key (``name:1.0.0``, ``name@1.0.0``).
_PACKAGE_ID_VERSION_RE = re.compile(r"[:@]")

# The version of a dependency whose workspace root was not read: the entry
# itself, which no version satisfies. An empty one would stand for any version.
_INHERITED = "workspace = true"

# Crate identity → where a ``[patch]`` or ``[replace]`` entry takes the crate
# from: an origin, or ``None`` for a path that the scan reads.
_Redirects = dict[str, str | None]


class _Manifest(NamedTuple):
    """One parsed Cargo.toml."""

    path: Path
    # Relative to the scanned directory.
    source: str
    data: dict[str, Any]
    package: dict[str, Any]
    # ``None`` for a manifest that is not the root of a workspace.
    workspace: dict[str, Any] | None

    @property
    def directory(self) -> PurePosixPath:
        """Its directory, relative to the scanned one."""
        return PurePosixPath(self.source).parent

    def beside(self, written: str) -> PurePosixPath:
        """The path that ``written`` in it names, relative to the scanned directory.

        Worked out from the text alone: the filesystem is not asked.
        """
        return PurePosixPath(posixpath.normpath(self.directory / written.replace("\\", "/")))


class _Declared(NamedTuple):
    """What one entry of a dependency table declares."""

    dep: Dependency
    # Declared from a path that the scan reads: the project's own code.
    own: bool


def _package(path: Path, data: dict[str, Any]) -> dict[str, Any]:
    """The ``[package]`` table, which older manifests call ``[project]``."""
    return typed_field(path, data, "package" if "package" in data else "project", dict) or {}


def _read_entry(
    manifest: _Manifest,
    section: str,
    name: str,
    spec: Any,
    group: DependencyGroup,
    scan_root: Path,
) -> _Declared | None:
    """Read ``name = spec`` of a dependency table, or return None when it declares nothing.

    The crate can have another name than the entry (``my_alias = { package =
    "real_crate", version = "0.4" }``). Cargo.lock and crates.io know it by
    its own.

    A ``path`` decides over a ``version`` beside it, which cargo uses only in
    the published crate. A ``git`` or ``path`` that is not a string leaves the
    source unrecorded.
    """
    path = manifest.path
    if isinstance(spec, str):
        spec = {"version": spec}
    if not isinstance(spec, dict):
        record_unexpected_type(path, f"an entry of {section}")
        return None
    table = cast("dict[str, Any]", spec)

    def text(key: str) -> str:
        """The string at ``key``, or "" when there is none."""
        return typed_field(path, table, key, str, f"`{key}` of an entry of {section}") or ""

    version, origin = "", None
    if "git" in table:
        revision = next(filter(None, map(text, _REVISION_KEYS)), "")
        origin = git_origin(text("git"), revision) if text("git") else UNRECORDED
    elif "path" in table:
        written = text("path")
        origin = path_origin(written, path.parent, scan_root) if written else UNRECORDED
    else:
        version, origin = text("version"), ""
        if not version:
            if not table.get("version"):
                what = f"an entry of {section} without a version or a source"
                record_unread_declaration(path, what)
            return None
    dep = Dependency(
        name=text("package") or name,
        version_constraint=version,
        ecosystem=Ecosystem.RUST,
        group=group,
        source=manifest.source,
        origin=origin or "",
    )
    return _Declared(dep, own=origin is None)


def _entries(manifest: _Manifest) -> Iterator[tuple[str, DependencyGroup, str, Any]]:
    """Every entry of the dependency tables, as ``(section, group, name, spec)``.

    The target-specific tables (``[target.<cfg>.dependencies]``) count like the
    others: they gate a platform, not a legal obligation.
    """
    path, data = manifest.path, manifest.data
    tables = [("", data)]
    for table in (typed_field(path, data, "target", dict) or {}).values():
        if isinstance(table, dict):
            tables.append(("target.*.", cast("dict[str, Any]", table)))
        else:
            record_unexpected_type(path, "an entry of target")
    for prefix, table in tables:
        for section, group in _SECTIONS:
            key = section if section in table else section.replace("-", "_")
            entries = typed_field(path, table, key, dict, prefix + key) or {}
            for name, spec in entries.items():
                yield prefix + key, group, name, spec


def _redirects(root: _Manifest, scan_root: Path) -> _Redirects:
    """The crates the ``[patch]`` and ``[replace]`` tables of a workspace root redirect.

    An entry that only pins another registry version is not a redirect.
    """
    tables: list[tuple[str, dict[str, Any]]] = []
    for table in (typed_field(root.path, root.data, "patch", dict) or {}).values():
        if isinstance(table, dict):
            tables.append(("patch", cast("dict[str, Any]", table)))
        else:
            record_unexpected_type(root.path, "an entry of patch")
    # A key is a package id (``name:1.0.0``, ``<registry>#name@1.0.0``).
    replaced = typed_field(root.path, root.data, "replace", dict) or {}
    names = {
        _PACKAGE_ID_VERSION_RE.split(key.rsplit("#", 1)[-1], maxsplit=1)[0]: spec
        for key, spec in replaced.items()
    }
    tables.append(("replace", names))
    redirects: _Redirects = {}
    for section, table in tables:
        for name, spec in table.items():
            entry = _read_entry(root, section, name, spec, DependencyGroup.PROD, scan_root)
            if entry is not None and (entry.own or entry.dep.origin):
                redirects[entry.dep.identity] = None if entry.own else entry.dep.origin
    return redirects


def _lists(root: _Manifest, key: str, directory: PurePosixPath) -> bool:
    """Whether ``directory`` is at or below a path the ``[workspace]`` table lists at ``key``.

    The paths are compared as written, as cargo does: a glob stands for itself.
    """
    what = f"workspace.{key}"
    for entry in typed_field(root.path, root.workspace or {}, key, list, what) or []:
        if not isinstance(entry, str):
            record_unexpected_type(root.path, f"an entry of {what}")
        elif directory.is_relative_to(root.beside(entry)):
            return True
    return False


def _workspace_root(manifest: _Manifest, manifests: dict[PurePosixPath, _Manifest]) -> _Manifest:
    """The manifest at the root of the workspace ``manifest`` belongs to.

    ``manifests`` holds those of the scan by directory. The root is found as
    cargo finds it: the closest manifest with a ``[workspace]`` table, in the
    directory of ``manifest`` or one above it, unless that table excludes the
    directory, or the one that ``package.workspace`` names. A manifest with no
    root is a workspace of its own, and so is one whose root the scan does not
    read, since the two look the same.
    """
    for directory in (manifest.directory, *manifest.directory.parents):
        above = manifests.get(directory)
        if above is None:
            continue
        if above.workspace is not None:
            excluded = _lists(above, "exclude", manifest.directory)
            if excluded and not _lists(above, "members", manifest.directory):
                break
            return above
        named = typed_field(above.path, above.package, "workspace", str, "package.workspace")
        if named is None:
            continue
        if not rejected_path_reference(above.path, named):
            root = manifests.get(above.beside(named))
            if root is not None and root.workspace is not None:
                return root
            record_unfollowed_reference(above.path, named, "is no workspace root of the scan")
        break
    return manifest


class _CargoTree(NamedTuple):
    """What the Cargo.toml files of the scan declare."""

    # Each dependency, with the directory of the workspace root it is under.
    deps: list[tuple[PurePosixPath, Dependency]]
    # The dependencies on a path that the scan reads.
    own: list[Dependency]
    # How many dependencies are the project's own by their name alone.
    filtered: int
    # Identity of every crate of the scan.
    crates: set[str]
    # The redirects of each workspace that has some, by the directory of its root.
    redirects: dict[PurePosixPath, _Redirects]


def _scan_cargo_tomls(project_path: Path, exclude_paths: frozenset[Path]) -> _CargoTree:
    """Parse every Cargo.toml in the tree.

    ``[workspace.dependencies]`` is a version catalog, not a dependency
    list — the Cargo analogue of .NET's Central Package Management
    ``<PackageVersion>`` table. An entry becomes a dependency only when a
    member of the workspace opts in with ``dep = { workspace = true }``; an
    unreferenced entry is inert and must not be emitted (it is often absent
    from Cargo.lock entirely, and emitting it sends the transitive resolver
    on a registry walk of a dependency tree the project never builds). It is
    one dependency however many members refer to it, declared by the root:
    PROD when a prod-side table refers to it, DEV when only
    ``dev-dependencies`` do.
    """
    manifests: dict[PurePosixPath, _Manifest] = {}
    for path in walk_project_files(project_path, "Cargo.toml", exclude_paths=exclude_paths):
        data = load_toml(path)
        if data is not None:
            manifest = _Manifest(
                path=path,
                source=path.relative_to(project_path).as_posix(),
                data=data,
                package=_package(path, data),
                workspace=typed_field(path, data, "workspace", dict),
            )
            manifests[manifest.directory] = manifest
    names = (
        typed_field(manifest.path, manifest.package, "name", str, "package.name")
        for manifest in manifests.values()
    )
    crates = {_key(name) for name in names if name}

    declared: list[tuple[PurePosixPath, _Declared]] = []
    catalogs: dict[PurePosixPath, dict[str, Any]] = {}
    inherited: dict[tuple[PurePosixPath, str], DependencyGroup] = {}
    filtered = 0
    for manifest in manifests.values():
        root = _workspace_root(manifest, manifests)
        if root.workspace is not None and root.directory not in catalogs:
            catalogs[root.directory] = (
                typed_field(
                    root.path, root.workspace, "dependencies", dict, "workspace.dependencies"
                )
                or {}
            )
        catalog = catalogs.get(root.directory)
        for section, group, name, spec in _entries(manifest):
            if not (isinstance(spec, dict) and spec.get("workspace") is True):
                entry = _read_entry(manifest, section, name, spec, group, project_path)
                if entry is not None:
                    declared.append((root.directory, entry))
            elif catalog is not None and name in catalog:
                key = (root.directory, name)
                if inherited.get(key) != DependencyGroup.PROD:
                    inherited[key] = group
            else:
                record_unfollowed_reference(
                    manifest.path,
                    _INHERITED,
                    "stands for a dependency of a workspace root that was not read"
                    if catalog is None
                    else "stands for a dependency the workspace root does not declare",
                )
                if _key(name) in crates:
                    filtered += 1
                    continue
                dep = Dependency(name, _INHERITED, Ecosystem.RUST, group, source=manifest.source)
                declared.append((root.directory, _Declared(dep, own=False)))
    for (directory, name), group in sorted(inherited.items(), key=lambda item: item[0]):
        spec = catalogs[directory][name]
        section = "workspace.dependencies"
        entry = _read_entry(manifests[directory], section, name, spec, group, project_path)
        if entry is not None:
            declared.append((directory, entry))

    # Cargo reads the two tables of redirects in the root of a workspace only.
    redirects = {
        directory: found
        for directory in dict.fromkeys(directory for directory, _ in declared)
        if (found := _redirects(manifests[directory], project_path))
    }
    deps: list[tuple[PurePosixPath, Dependency]] = []
    own: list[Dependency] = []
    for directory, (dep, is_own) in declared:
        redirected = redirects.get(directory, {})
        if not is_own and not dep.origin and dep.identity in redirected:
            origin = redirected[dep.identity]
            is_own = origin is None
            dep = replace(dep, origin=origin or "", version_constraint="")
        if is_own:
            own.append(dep)
        elif is_own_by_name(dep.identity, dep.origin, crates):
            filtered += 1
        else:
            deps.append((directory, dep))
    return _CargoTree(deps, own, filtered, crates, redirects)


def discover_cargo_toml_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover Rust dependencies from every Cargo.toml in the project tree.

    A dependency declared with ``git``, or with a ``path`` the scan does not
    read, is returned with its origin and no version constraint, and so is a
    registry dependency that a ``[patch]`` or ``[replace]`` entry of its
    workspace redirects there.

    Returns ``(deps, filtered_count)`` where ``filtered_count`` is the number
    of dependencies left out as the project's own because a crate of the scan
    has their name and nothing the scan reads says where they come from.
    """
    tree = _scan_cargo_tomls(project_path, exclude_paths)
    return [dep for _directory, dep in tree.deps], tree.filtered


# What tells two declarations of one crate apart.
_DeclarationKey = tuple[str, str, str]


def _declaration_key(dep: Dependency) -> _DeclarationKey:
    return (dep.identity, dep.version_constraint, dep.origin)


class CargoSources(NamedTuple):
    """What the Cargo.toml files say about crates that are not registry releases."""

    # Identities of the path dependencies on a directory the scan walks that
    # holds no Cargo.toml of a crate of that name, by the table that declares
    # them. They have no row, and are roots of a Cargo.lock graph.
    prod_roots: set[str]
    dev_roots: set[str]
    # Identity of every crate of the scan.
    crates: set[str]
    # Crate identity → origin, for every crate declared from, or redirected
    # to, git or a path, and every crate of the scan. ``None`` when that is
    # the project's own code everywhere.
    origins: dict[str, str | None]
    # The redirects of each workspace that has some, and the workspaces that
    # make each declaration, both by the directory of the workspace root.
    redirects: dict[PurePosixPath, _Redirects]
    declared_in: dict[_DeclarationKey, list[PurePosixPath]]

    def declares(self, root: PurePosixPath, dep: Dependency) -> bool:
        """Whether the workspace whose root is in the directory ``root`` declares ``dep``."""
        return dep.ecosystem == Ecosystem.RUST and root in self.declared_in.get(
            _declaration_key(dep), []
        )

    def sourceless(self, root: PurePosixPath, deps: list[Dependency]) -> dict[str, str | None]:
        """What the crates are that the Cargo.lock in ``root`` can give no ``source``.

        Such a crate is built from a path that the lockfile does not record.
        It is at the path where a manifest of its own workspace, among those
        of ``deps``, declares it or a redirect puts it. When none does, or two
        name different places, its source is unrecorded, and so is that of a
        crate declared by version only or from a repository. ``None`` stands
        for the project's own code, which has no row.
        """
        own = self.crates | self.prod_roots | self.dev_roots
        found: dict[str, str | None] = dict.fromkeys((dep.identity for dep in deps), UNRECORDED)
        for name, origin in self.origins.items():
            found[name] = None if origin is None or name in own else UNRECORDED
        for name, origin in self.redirects.get(root, {}).items():
            if origin and not is_remote(origin):
                found[name] = origin
        declared: dict[str, list[Dependency]] = {}
        for dep in deps:
            if dep.origin and not is_remote(dep.origin) and self.declares(root, dep):
                declared.setdefault(dep.identity, []).append(dep)
        for name, (first, *others) in declared.items():
            in_one_place = all(
                same_source(
                    first.origin,
                    other.origin,
                    posixpath.dirname(other.source),
                    posixpath.dirname(first.source),
                )
                for other in others
            )
            found[name] = first.origin if in_one_place else UNRECORDED
        return found

    def scopes(self, deps: list[Dependency]) -> list[tuple[list[Dependency], _Redirects]]:
        """Split ``deps`` by the redirects that apply to them and to what they require.

        A dependency that several workspaces declare is in the part of each.
        """
        parts: dict[PurePosixPath | None, list[Dependency]] = {}
        for dep in deps:
            declaring = self.declared_in.get(_declaration_key(dep), [])
            scopes = {root if root in self.redirects else None: None for root in declaring}
            for scope in scopes or {None: None}:
                parts.setdefault(scope, []).append(dep)
        return [
            (part, {} if scope is None else self.redirects[scope]) for scope, part in parts.items()
        ]


def cargo_sources(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> CargoSources:
    """Collect the git / path sources the Cargo.toml files of the tree declare.

    A Cargo.lock records no location for a crate that is built from a path,
    and a registry walk knows nothing of a ``[patch]``; both read it here.

    ``prod_roots`` / ``dev_roots``: a path dependency that the scan
    reads is the project's own code and has no row, but the Cargo.lock
    records the registry crates it pulls in. The lockfile pass takes its
    name as a root beside the discovered direct deps, so that closure is
    attributed instead of dropped as unreachable. A path dependency on a
    crate whose Cargo.toml is scanned is left out: its dependencies are
    roots already, split into prod and dev.
    """
    tree = _scan_cargo_tomls(project_path, exclude_paths)
    roots = [dep for dep in tree.own if dep.identity not in tree.crates]
    origins: dict[str, str | None] = dict.fromkeys([*tree.crates, *(dep.identity for dep in roots)])
    located = [redirected.items() for redirected in tree.redirects.values()]
    for name, origin in (*chain(*located), *((d.identity, d.origin) for _, d in tree.deps)):
        # A Cargo.lock names the repository of a crate that comes from one, so
        # an entry without a source for a crate of the scan is that crate.
        from_git = origin is not None and origin.startswith("git+")
        if origin != "" and not (from_git and name in tree.crates):
            origins[name] = origin or origins.get(name)
    declared_in: dict[_DeclarationKey, list[PurePosixPath]] = {}
    for directory, dep in tree.deps:
        declared_in.setdefault(_declaration_key(dep), []).append(directory)
    return CargoSources(
        prod_roots={dep.identity for dep in roots if dep.group == DependencyGroup.PROD},
        dev_roots={dep.identity for dep in roots if dep.group == DependencyGroup.DEV},
        crates=tree.crates,
        origins=origins,
        redirects=tree.redirects,
        declared_in=declared_in,
    )


def detect_project_license_cargo_toml(cargo_toml: Path) -> str:
    """Return the license one ``Cargo.toml`` declares, or ``""``.

    Reads ``[package].license`` (per-crate declaration) and falls back to
    ``[workspace.package].license`` (Cargo workspace inheritance — the
    workspace's ``Cargo.toml`` declares the canonical license and member
    crates set ``license.workspace = true`` to inherit).
    """
    data = load_toml(cargo_toml)
    if data is None:
        return ""
    license_val = _package(cargo_toml, data).get("license")
    if isinstance(license_val, str) and license_val:
        return license_val
    # Cargo workspace inheritance: the root Cargo.toml of a workspace
    # may declare the license under [workspace.package] (no [package]
    # of its own), with member crates inheriting via license.workspace.
    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        ws_package = cast("dict[str, Any]", workspace).get("package")
        if isinstance(ws_package, dict):
            ws_license = cast("dict[str, Any]", ws_package).get("license")
            if isinstance(ws_license, str):
                return ws_license
    return ""
