"""Lockfile parsers for npm (package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock).

Each parser returns a flat list of `Dependency` objects pinned to exact
versions. Group attribution is reachability-based: a transitive is `prod`
iff reachable from a `prod` direct dep through the lockfile's edge graph,
otherwise `dev` if reachable from a `dev` direct dep, otherwise dropped as
an orphan. The exception is a lockfile that contains none of the roots:
nothing in it can be attributed, so every package is kept as `prod` with no
ancestors.

`yarn.lock` v1 uses a custom format; v2 (Berry) uses YAML. Both are handled.
`pnpm-lock.yaml` is YAML with importer-scoped packages map.

A package can be installed under another name than its own (an npm alias, a
repository or a directory declared by any name). The name means that package
only to the dependents that find it there, and to others the same name can
mean the real package of that name. So an edge is followed the way each
format resolves it: by install path in ``package-lock.json`` and
``bun.lock``, by the reference in a ``pnpm-lock.yaml``, by the descriptor in
a ``yarn.lock``. Graph nodes and rows carry the package's own name.

A package a lockfile records as fetched from a git repository, a tarball URL
that is not a registry's, or a path that the scan does not read is not a
registry release. Its row carries an ``origin`` and is never looked up. A
package fetched from another registry is still a registry row. A workspace
member is like any other path: one that the scan reads is the project's own
code, which stays in the edge graph and gets no row.
"""

from __future__ import annotations

import json
import re
from collections.abc import Hashable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, NamedTuple, cast
from urllib.parse import unquote

import yaml

from licenseal._graph import compute_direct_ancestors
from licenseal.discovery._origin import UNRECORDED, git_origin, path_origin, url_origin
from licenseal.discovery._read import (
    YAML_CONTENT_ERRORS,
    check_lockfile_version,
    decode_lockfile_text,
    decode_text,
    load_json,
    load_yaml,
    record_parse_failure,
    record_unexpected_type,
    record_unlisted_dependencies,
    record_unread_declaration,
    record_unread_entries,
    root_table,
    typed_field,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.npm._specs import (
    git_spec_origin,
    npm_resolved_origin,
    npm_spec_origin,
    path_spec,
    unpack_alias,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem

_NPM_LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")

# Key of a package name in the edge graphs and name sets below. npm names are
# compared as written: two that differ only in case are two packages.
_key = Ecosystem.NPM.identity


def find_npm_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every npm lockfile in the project tree, one per directory.

    Monorepos commonly ship multiple lockfiles — a root one plus per-app
    nested ones, or vendored subprojects (e.g. a desktop shell next to a web
    front-end). Each lockfile is the ground truth for its own subtree, so
    we must parse all of them rather than only the root. When a single
    directory contains more than one supported lockfile (project
    transitioning between package managers), the highest-priority wins for
    that directory: package-lock.json > pnpm-lock.yaml > yarn.lock.

    Skips lockfiles that live inside a ``test``/``tests`` directory: those
    are usually test-fixture sub-projects with their own pinned versions
    that differ from the real project's deps. Left in, their pins win the
    ``_drop_phantom_unresolved`` race against the root's unpinned spec and
    silently overwrite the root project's resolved versions with a stale
    fixture-only value. package.json/pyproject.toml/Cargo.toml discovery
    still reads test deps for license-checking; only the lockfile-derived
    version pins from test directories are filtered out.
    """
    chosen: dict[Path, Path] = {}
    for name in _NPM_LOCKFILES:
        for path in walk_project_files(project_path, name, exclude_paths=exclude_paths):
            if _is_in_test_dir(path, project_path):
                continue
            chosen.setdefault(path.parent, path)
    return list(chosen.values())


_TEST_DIR_NAMES: frozenset[str] = frozenset({"test", "tests"})


def _is_in_test_dir(lockfile_path: Path, project_path: Path) -> bool:
    """Return True if ``lockfile_path`` lives under a test/tests directory."""
    try:
        rel = lockfile_path.relative_to(project_path)
    except ValueError:
        return False
    return any(seg in _TEST_DIR_NAMES for seg in rel.parts[:-1])


def parse_npm_lockfile(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Dispatch to the appropriate parser based on filename.

    ``scan_root`` is the scanned directory, the lockfile's own directory when
    omitted. A package the lockfile takes from a path that the scan reads is
    the project's own code and gets no row.
    """
    scan_root = scan_root or path.parent
    if path.name == "package-lock.json":
        return parse_package_lock_json(
            path, prod_root_names, dev_root_names, include_dev, scan_root
        )
    if path.name == "pnpm-lock.yaml":
        return parse_pnpm_lock(path, prod_root_names, dev_root_names, include_dev, scan_root)
    if path.name == "yarn.lock":
        return parse_yarn_lock(path, prod_root_names, dev_root_names, include_dev, scan_root)
    if path.name == "bun.lock":
        return parse_bun_lock(path, prod_root_names, dev_root_names, include_dev, scan_root)
    raise ValueError(f"Unsupported npm lockfile: {path.name}")


def _attribute(
    edges: dict[str, set[str]],
    name_case: dict[str, str],
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
) -> tuple[
    dict[str, DependencyGroup],
    dict[str, tuple[str, ...]],
]:
    """Reachability-based group + direct_ancestors attribution.

    A package reachable from any prod root is PROD; otherwise if reachable
    from a dev root, DEV; otherwise absent (treated as orphan by callers).

    When no root is in the lockfile at all, reachability says nothing about
    it: every package is PROD with no ancestors.

    A package names every root in the report that reaches it: without
    ``include_dev``, a dev root only when a prod root reaches it too.
    """
    if name_case.keys().isdisjoint(prod_root_names | dev_root_names):
        # None of the direct deps discovery found is in this lockfile: its
        # manifest is missing, or declares its dependencies in a form
        # discovery does not read. Dropping every package as an orphan would
        # report nothing, so keep them all, conservatively as PROD.
        return dict.fromkeys(name_case, DependencyGroup.PROD), {}
    prod_roots = {n: name_case[n] for n in prod_root_names if n in name_case}
    prod_anc = compute_direct_ancestors(edges, prod_roots)
    dev_roots = {
        n: name_case[n] for n in dev_root_names if n in name_case and (include_dev or n in prod_anc)
    }
    dev_anc = compute_direct_ancestors(edges, dev_roots)

    group_by_name: dict[str, DependencyGroup] = {}
    ancestors_by_name: dict[str, tuple[str, ...]] = {}
    for n in prod_root_names:
        if n in name_case:
            group_by_name[n] = DependencyGroup.PROD
            ancestors_by_name[n] = ()
    for n in dev_root_names:
        if n in name_case and n not in group_by_name:
            group_by_name[n] = DependencyGroup.DEV
            ancestors_by_name[n] = ()
    for n, ancestors in prod_anc.items():
        group_by_name[n] = DependencyGroup.PROD
        ancestors_by_name[n] = ancestors
    for n, ancestors in dev_anc.items():
        if n not in group_by_name:
            group_by_name[n] = DependencyGroup.DEV
            ancestors_by_name[n] = ancestors
        else:
            ancestors_by_name[n] = tuple(sorted({*ancestors_by_name[n], *ancestors}))
    return group_by_name, ancestors_by_name


@dataclass
class _LockGraph:
    """The packages of one lockfile: the edges between their names, and the rows."""

    rows: dict[tuple[str, str, str], Dependency] = field(default_factory=dict)
    edges: dict[str, set[str]] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)

    def add(
        self,
        name: str,
        version: str,
        origin: str | None,
        children: Iterable[str] = (),
        depth: int = 1,
    ) -> None:
        """Add one entry of the lockfile, which depends on the packages ``children``.

        Entries that agree on name, version, and origin are one row, with
        the edges of all of them. An entry of the project's own code (no
        ``origin``), and one with neither a version nor a source, stays in
        the graph and is not a row.
        """
        key = _key(name)
        self.names.setdefault(key, name)
        self.edges.setdefault(key, set()).update(_key(child) for child in children)
        if origin is None or not (version or origin):
            return
        self.rows.setdefault(
            (key, version, origin),
            Dependency(
                name=name,
                version_constraint=f"=={version}" if version else "",
                ecosystem=Ecosystem.NPM,
                group=DependencyGroup.PROD,  # overwritten by reachability
                depth=depth,
                origin=origin,
            ),
        )

    def dependencies(
        self, prod_root_names: set[str], dev_root_names: set[str], include_dev: bool
    ) -> list[Dependency]:
        """The rows with their group and ancestors, without orphans and unwanted dev rows."""
        group_by_name, ancestors_by_name = _attribute(
            self.edges, self.names, prod_root_names, dev_root_names, include_dev
        )
        out: list[Dependency] = []
        for (key, _version, _origin), dep in self.rows.items():
            group = group_by_name.get(key)
            if group is None or (group == DependencyGroup.DEV and not include_dev):
                continue
            is_root = key in prod_root_names or key in dev_root_names
            out.append(
                replace(
                    dep,
                    group=group,
                    depth=0 if is_root else dep.depth,
                    direct_ancestors=() if is_root else ancestors_by_name.get(key, ()),
                )
            )
        return out


# What a gap names when an entry of a lockfile's package map, or a field inside
# one, is not the type the lockfile format defines.
_PACKAGES_ENTRY = 'an entry of "packages"'

# What a gap names when a lockfile is read and a part of it is not.
_UNREAD_ENTRY = "an entry without a package name or a version"
_UNREAD_LINE = "a line in a form Yarn does not write"
_UNLISTED_ALIAS = "an npm alias of a package that it does not list"

# The major lockfile versions each parser was written for. A lockfile that
# declares another one is still read, with a diagnostic that is not a gap;
# only a version known to be laid out differently is skipped (see
# ``_PNPM_UNREADABLE_BELOW``).
_PACKAGE_LOCK_VERSIONS = frozenset({1, 2, 3})
_PNPM_LOCK_VERSIONS = frozenset({6, 9})
_YARN_CLASSIC_VERSIONS = frozenset({1})
_YARN_BERRY_VERSIONS = frozenset({4, 5, 6, 7, 8, 9, 10})
_BUN_LOCK_VERSIONS = frozenset({0, 1})

# pnpm lockfiles before version 6 key their packages as ``/name/version``,
# which matches none of the key forms the parser reads.
_PNPM_UNREADABLE_BELOW = 6


def _record_unread(path: Path, entries: int, read: int, parts: set[str]) -> None:
    """Record what of a lockfile was not read: all of its entries, or the ``parts`` named."""
    record_unread_entries(path, entries, read)
    if read:
        for what in sorted(parts):
            record_unread_declaration(path, what)


class _Edge(NamedTuple):
    """A dependency of a lockfile entry, as the entry writes it."""

    # The name the dependency is installed under, which can be an alias.
    installed: str
    # What the entry gives for it: a range, a reference, or no string at all.
    spec: object
    # Whether a lockfile that does not list the package is incomplete.
    required: bool


def _edges(path: Path, meta: dict[str, Any], what: str) -> list[_Edge]:
    """Union dependencies + peerDependencies + optionalDependencies.

    Also captures ``transitivePeerDependencies`` (pnpm-lock v9 ``snapshots:``
    convention — peers consumed deeper in the tree that propagate to the
    consumer's resolution closure). This field is shaped as a ``list[str]``
    rather than a name-keyed dict like the other three.

    A field of another type holds edges that cannot be read: it is recorded
    as a gap on ``path``, named ``what``.
    """
    edges: list[_Edge] = []
    for field_name in ("dependencies", "peerDependencies", "optionalDependencies"):
        declared = typed_field(path, meta, field_name, dict, what) or {}
        edges += [
            _Edge(name, spec, field_name == "dependencies") for name, spec in declared.items()
        ]
    peers = typed_field(path, meta, "transitivePeerDependencies", list, what) or []
    edges += [_Edge(name, None, False) for name in peers]
    return _named_edges(path, edges, what)


def _named_edges(path: Path, edges: list[_Edge], what: str) -> list[_Edge]:
    """The edges whose name is a string. YAML reads a bare ``on`` or ``1`` as another type."""
    named = [edge for edge in edges if isinstance(edge.installed, str)]
    if len(named) < len(edges):
        record_unexpected_type(path, what)
    return named


def _alias_target(edge: _Edge) -> str | None:
    """The package an edge names when its spec is an npm alias, else ``None``."""
    alias = unpack_alias(edge.spec) if isinstance(edge.spec, str) else None
    return alias and alias[0]


def _unlisted_target(path: Path, edge: _Edge) -> str:
    """The package an edge leads to when the lockfile holds no entry for it.

    An alias is no package's name: the edge leads to the package the alias
    names. When the lockfile had to list that package, what is missing is
    recorded as a gap.
    """
    alias = _alias_target(edge)
    if alias is None:
        return edge.installed
    if edge.required:
        record_unread_declaration(path, _UNLISTED_ALIAS)
    return alias


def _reported_name(name: str, installed: Iterable[str], origin: str | None, roots: set[str]) -> str:
    """The name of a package that is installed under the names ``installed``.

    A registry package goes by its own name, whatever alias it is installed
    under: that is the name it is looked up by. One with an origin is looked
    up nowhere, and a manifest can declare it by any name. It then goes by
    the declared name, or its row would not be the declaration's.
    """
    if not origin:
        return name
    return next((alias for alias in installed if _key(alias) in roots), name)


# Protocols of the entries a lockfile holds for the project's own packages:
# ``workspace:<path>``, and bun's ``root:`` for the directory it is in.
_WORKSPACE_PROTOCOLS = ("workspace:", "root:")


def _locked_path(spec: str) -> str | None:
    """The path the spec of a lockfile entry names, ``None`` when it does not name one."""
    for protocol in _WORKSPACE_PROTOCOLS:
        if spec.startswith(protocol):
            return spec[len(protocol) :]
    return path_spec(spec)


# --- Install trees -----------------------------------------------------------


class _InstallTree:
    """Which package is installed where, for a lockfile that records an install layout.

    A dependent finds a name in its own ``node_modules``, and failing that in
    the nearest directory above it that has the name. So one name can be two
    packages, an alias for some dependents and the package itself for others.
    A directory is whatever key the parser gives it; ``""`` is the lockfile's.
    """

    def __init__(self) -> None:
        self._names: dict[Hashable, dict[str, str]] = {}
        self._parents: dict[Hashable, Hashable] = {}

    def install(self, directory: Hashable, parent: Hashable, installed: str, name: str) -> None:
        """Place the package ``name`` in ``directory``, as ``installed`` in ``parent``."""
        self._names.setdefault(parent, {})[installed] = name
        self._parents[directory] = parent

    def find(self, directory: Hashable, installed: str) -> str | None:
        """The package that ``installed`` is to the package in ``directory``."""
        while True:
            name = self._names.get(directory, {}).get(installed)
            if name is not None or directory == "":
                return name
            directory = self._parents.get(directory, "")


class _Installed(NamedTuple):
    """One entry of a lockfile that records an install layout."""

    # Where its dependencies are looked for.
    directory: Hashable
    name: str
    version: str
    origin: str | None
    edges: list[_Edge]
    depth: int


def _graph_of_tree(path: Path, tree: _InstallTree, entries: list[_Installed]) -> _LockGraph:
    """The graph of the entries of a lockfile that records an install layout."""
    graph = _LockGraph()
    for entry in entries:
        children = [
            tree.find(entry.directory, edge.installed) or _unlisted_target(path, edge)
            for edge in entry.edges
        ]
        graph.add(entry.name, entry.version, entry.origin, children, entry.depth)
    return graph


# --- package-lock.json -------------------------------------------------------


def _record_undescribed_link(path: Path) -> None:
    """Record that a lockfile links a directory without saying what it depends on."""
    record_unlisted_dependencies(
        path,
        "links packages to directories that are not scanned and does not describe them",
        "scan a directory that holds them as well",
    )


def parse_package_lock_json(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse a ``package-lock.json`` into a flat dep list.

    Handles both lockfile shapes:
    - **lockfileVersion >= 2**: flat ``packages`` map keyed by node_modules path.
    - **lockfileVersion 1**: nested ``dependencies`` tree where each entry can
      itself contain a nested ``dependencies`` map for sub-resolved versions.

    An entry whose ``resolved`` is a git URL, a tarball URL outside any
    registry, or a path outside ``scan_root`` is a row with an origin, with
    or without a ``version``; so is an entry whose ``version`` is such a spec.
    A link has the version and the edges of the directory it leads to.
    """
    scan_root = scan_root or path.parent
    data = root_table(path, load_json(path))
    if data is None:
        return []
    check_lockfile_version(path, data.get("lockfileVersion"), _PACKAGE_LOCK_VERSIONS)

    if "packages" not in data:
        dependencies = typed_field(path, data, "dependencies", dict, '"dependencies"') or {}
        try:
            graph = _read_package_lock_v1(path, dependencies, scan_root)
        except RecursionError:
            # The tree walk recurses once per nesting level, so a tree the JSON
            # parser accepted can still be too deep to walk.
            record_parse_failure(path, "JSON")
            return []
        return graph.dependencies(prod_root_names, dev_root_names, include_dev)

    packages = typed_field(path, data, "packages", dict, '"packages"') or {}
    roots = prod_root_names | dev_root_names
    tree = _InstallTree()
    entries: list[_Installed] = []
    read = 0
    unread: set[str] = set()
    for key, raw in packages.items():
        if key == "":
            # The empty-string key holds the project's own metadata; skip.
            continue
        if not isinstance(raw, dict):
            record_unexpected_type(path, _PACKAGES_ENTRY)
            continue
        meta = cast("dict[str, Any]", raw)
        # Only `node_modules/<name>` keys are installed packages. Other
        # shapes describe a directory:
        #   - `packages/foo`        — workspace member (npm/pnpm workspaces).
        #   - `../path/to/pkg`      — out-of-tree workspace ref or `file:` dep.
        #   - `apps/web` etc.       — any non-prefixed relative path.
        # Their declared `name` is the directory's own, NOT a registry
        # package; emitting them treats a local sibling as a published dep and
        # poisons resolution. Each one that is installed has a
        # `node_modules/<name>` entry that links to it, which is where the
        # version and the edges of the directory are read.
        above, in_node_modules, installed = key.rpartition("node_modules/")
        if not in_node_modules:
            read += 1
            continue
        if not installed:
            unread.add(_UNREAD_ENTRY)
            continue
        resolved = typed_field(path, meta, "resolved", str, _PACKAGES_ENTRY) or ""
        directory, described = key, meta
        origin: str | None
        if typed_field(path, meta, "link", bool, _PACKAGES_ENTRY):
            origin = path_origin(resolved, path.parent, scan_root) if resolved else UNRECORDED
            target = packages.get(resolved) if resolved else None
            if not isinstance(target, dict):
                target = {}
                if origin is not None:
                    _record_undescribed_link(path)
            directory, described = resolved, cast("dict[str, Any]", target)
        else:
            integrity = typed_field(path, meta, "integrity", str, _PACKAGES_ENTRY) or ""
            origin = npm_resolved_origin(resolved, integrity, path.parent, scan_root)
        version = typed_field(path, described, "version", str, _PACKAGES_ENTRY) or ""
        # An entry taken over from a version 1 lockfile can hold the spec there.
        spec_origin = npm_spec_origin(version)
        if spec_origin:
            origin, version = spec_origin if origin == "" else origin, ""
        if version or origin != "":
            read += 1
        elif isinstance(described.get("version") or "", str):
            unread.add(_UNREAD_ENTRY)

        # The entry of an npm alias, and of a repository whose package has
        # another name than the one it is installed under, states the name.
        name = (
            typed_field(path, meta, "name", str, _PACKAGES_ENTRY)
            or typed_field(path, described, "name", str, _PACKAGES_ENTRY)
            or installed
        )
        name = _reported_name(name, [installed], origin, roots)
        tree.install(key, above.rstrip("/"), installed, name)
        edges = _edges(path, described, _PACKAGES_ENTRY)
        entries.append(
            _Installed(directory, name, version, origin, edges, key.count("node_modules/"))
        )
    _record_unread(path, len(packages) - ("" in packages), read, unread)
    graph = _graph_of_tree(path, tree, entries)
    return graph.dependencies(prod_root_names, dev_root_names, include_dev)


def _read_package_lock_v1(path: Path, dependencies: dict[str, Any], scan_root: Path) -> _LockGraph:
    """Read the legacy lockfileVersion=1 nested ``dependencies`` tree.

    Each entry exposes ``version`` (pinned), an optional ``requires`` map of
    edge children, and an optional nested ``dependencies`` map for
    deeper-installed copies (npm's old conflict resolution). Recurses
    depth-first.

    For a package that is not a registry release, ``version`` holds the spec
    it was installed from (``git+ssh://…#<commit>``, ``github:user/repo#…``,
    a tarball URL, ``file:../dir``) instead of a version: that entry is a
    row with an origin and no version. For an npm alias it holds the alias
    spec, ``npm:<name>@<version>``.
    """
    entry_of = 'an entry of "dependencies"'
    tree = _InstallTree()
    entries: list[_Installed] = []
    read = 0
    unread: set[str] = set()

    def _walk(current: dict[str, Any], parent: Hashable, depth: int) -> None:
        nonlocal read
        for installed, raw in current.items():
            if not isinstance(raw, dict):
                record_unexpected_type(path, entry_of)
                continue
            meta = cast("dict[str, Any]", raw)
            version = typed_field(path, meta, "version", str, entry_of) or ""
            name, version = unpack_alias(version) or (installed, version)
            origin: str | None
            spec_path = path_spec(version)
            if not name:
                origin, version = "", ""
            elif spec_path is not None:
                origin, version = path_origin(spec_path, path.parent, scan_root), ""
            elif npm_spec_origin(version):
                origin, version = npm_spec_origin(version), ""
            else:
                resolved = typed_field(path, meta, "resolved", str, entry_of) or ""
                integrity = typed_field(path, meta, "integrity", str, entry_of) or ""
                origin = npm_resolved_origin(resolved, integrity, path.parent, scan_root)
            if version or origin != "":
                read += 1
            elif isinstance(meta.get("version") or "", str):
                unread.add(_UNREAD_ENTRY)

            directory = len(entries)
            tree.install(directory, parent, installed, name)
            requires = typed_field(path, meta, "requires", dict, entry_of) or {}
            edges = [_Edge(child, spec, True) for child, spec in requires.items()]
            entries.append(_Installed(directory, name, version, origin, edges, depth))
            nested = typed_field(path, meta, "dependencies", dict, entry_of)
            if nested:
                _walk(nested, directory, depth + 1)

    _walk(dependencies, "", 1)
    _record_unread(path, len(dependencies), read, unread)
    return _graph_of_tree(path, tree, entries)


# --- pnpm-lock.yaml ----------------------------------------------------------


class _PnpmPackage(NamedTuple):
    """One entry of a pnpm ``packages`` map."""

    name: str
    version: str
    origin: str | None


def parse_pnpm_lock(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse a `pnpm-lock.yaml` into a flat dep list.

    Written for ``lockfileVersion`` 6 (``/name@version`` keys) and 9
    (``name@version`` keys, edges in ``snapshots``). Version 5 keys its
    packages as ``/name/version``, which this parser does not read: such a
    lockfile is a gap, by its declared version or, failing that, because
    none of its keys can be read. Any other version is read as it stands.

    A package that does not come from the registry (a git repository, a
    tarball URL, a directory or archive outside ``scan_root``) is a row with
    an origin, read from its ``resolution``; it is never looked up. One
    that the scan reads is the project's own code and gets no row.
    """
    scan_root = scan_root or path.parent
    data = root_table(path, load_yaml(path))
    if data is None or not check_lockfile_version(
        path,
        data.get("lockfileVersion"),
        _PNPM_LOCK_VERSIONS,
        unreadable_below=_PNPM_UNREADABLE_BELOW,
    ):
        return []

    # The packages by reference, and the entries that hold their edges: those of
    # ``packages`` in version 6, and since version 9 those of ``snapshots``. Two
    # entries that differ in their peers only (``react-dom@18.0.0(react@18.0.0)``)
    # are one package with the edges of both: for license scanning we want
    # every transitive that any variant reached. A snapshot that ``packages``
    # does not hold is the package its key names.
    known: dict[str, _PnpmPackage] = {}
    described: list[tuple[str, dict[str, Any], str]] = []
    entries = 0
    unread: set[str] = set()
    for section in ("packages", "snapshots"):
        what = f'an entry of "{section}"'
        for key, raw in (typed_field(path, data, section, dict, f'"{section}"') or {}).items():
            entries += 1
            # A package key always holds an ``@``, so YAML never reads a real
            # one as anything but a string.
            if not isinstance(key, str) or not isinstance(raw, dict):
                record_unexpected_type(path, what)
                continue
            meta = cast("dict[str, Any]", raw)
            reference = _pnpm_reference(key)
            if reference not in known:
                package = _pnpm_package(path, key, meta, what, scan_root)
                if package is None:
                    unread.add(_UNREAD_ENTRY)
                    continue
                known[reference] = package
            described.append((reference, meta, what))
    _record_unread(path, entries, len(known), unread)

    def _referenced(installed: str, value: str) -> str:
        """The reference of the package a dependency map gives for a name, or ``""``.

        The value is the resolved version (``1.0.0``), and for a package that
        is installed under another name its whole reference
        (``real@1.0.0``), each with an optional ``(peer@version)`` suffix.
        """
        reference = _pnpm_reference(value)
        return next((r for r in (f"{installed}@{reference}", reference) if r in known), "")

    roots = prod_root_names | dev_root_names
    for installed, value in _pnpm_direct_references(path, data):
        reference = _referenced(installed, value)
        if reference:
            package = known[reference]
            name = _reported_name(package.name, [installed], package.origin, roots)
            known[reference] = package._replace(name=name)

    graph = _LockGraph()

    def _child(edge: _Edge, what: str) -> str:
        """The package a dependency-map entry leads to."""
        if not isinstance(edge.spec, str):
            if edge.spec is not None:
                # It cannot say which package it means.
                record_unexpected_type(path, what)
            return edge.installed
        reference = _referenced(edge.installed, edge.spec)
        if reference:
            return known[reference].name
        if edge.spec.startswith("link:"):
            # A directory is not in the packages map: no entry says what it
            # depends on.
            origin = path_origin(edge.spec[len("link:") :], path.parent, scan_root)
            if origin is not None:
                graph.add(edge.installed, "", origin)
                _record_undescribed_link(path)
            return edge.installed
        target = _pnpm_edge_target(edge.installed, edge.spec)
        if target != edge.installed and edge.required:
            record_unread_declaration(path, _UNLISTED_ALIAS)
        return target

    for reference, meta, what in described:
        children = [_child(edge, what) for edge in _edges(path, meta, what)]
        graph.add(*known[reference], children)
    return graph.dependencies(prod_root_names, dev_root_names, include_dev)


def _pnpm_direct_references(path: Path, data: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """The name and the resolved version of each dependency the project's manifests declare.

    They are listed by importer (a workspace member), or at the top level in
    the version 6 lockfile of a project without a workspace.
    """
    what = '"importers"'
    importers = typed_field(path, data, "importers", dict, what) or {}
    for importer in (data, *importers.values()):
        if not isinstance(importer, dict):
            record_unexpected_type(path, what)
            continue
        importer = cast("dict[str, Any]", importer)
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for installed, entry in (
                typed_field(path, importer, section, dict, what) or {}
            ).items():
                version = entry.get("version") if isinstance(entry, dict) else entry
                if isinstance(installed, str) and isinstance(version, str):
                    yield installed, version


def _pnpm_reference(text: str) -> str:
    """A packages-map key, or a reference to one, without what tells variants apart.

    That is the leading slash of version 6 and the ``(peer@version)`` suffix.
    """
    return text.removeprefix("/").partition("(")[0]


_PNPM_KEY_RE = re.compile(r"^/?(?P<name>(?:@[^/]+/)?[^/@]+)@(?P<version>[^()/]+)")

# Spec prefixes pnpm embeds after the `@` for non-registry sources. Entries
# matching these aren't fetchable from npmjs.org — the package is either a
# local tarball, workspace sibling, git repo, or HTTP URL.
_PNPM_NON_REGISTRY_PREFIXES = (
    "file:",
    "link:",
    "workspace:",
    "git+",
    "git:",
    "github:",
    "http:",
    "https:",
    "tarball:",
)


def _pnpm_key_spec(key: str) -> tuple[str, str]:
    """Split a pnpm packages-map key into ``(name, spec)``; empty when it has no ``@``."""
    head = _pnpm_reference(key)
    # Skip a leading scope (@scope/name) so the next `@` separates name@spec.
    scope_end = head.find("/") + 1 if head.startswith("@") else 0
    sep = head.find("@", scope_end)
    if sep < 0 or (head.startswith("@") and not scope_end):
        return "", ""
    return head[:sep], head[sep + 1 :]


def _pnpm_package(
    path: Path, key: str, meta: dict[str, Any], what: str, scan_root: Path
) -> _PnpmPackage | None:
    """Read which package an entry (``what``) is, ``None`` when it does not say.

    An entry that does not come from the registry is recognised by the spec
    its key embeds (``pkg@git+https://…``, ``pkg@https://…/pkg.tgz``,
    ``pkg@file:../pkg``), which holds a ``:`` where no version does, or, when
    the key is a location instead (``github.com/user/repo/<sha>``,
    ``git@host+user/repo/<sha>``, ``file:../pkg``), by a ``name`` field
    beside a ``resolution`` that names a repository, a tarball, or a
    directory. There is no package on npmjs.org under that name and version.
    The origin comes from ``resolution`` (the repository and commit, the
    tarball URL and integrity, the directory) and from the key's spec when
    ``resolution`` holds none of those. It is ``None`` for the project's own
    code.
    """
    package, version = _parse_pnpm_package_key(key)
    name, spec = _pnpm_key_spec(key)
    if version[:1].isdigit() and ":" not in package and ":" not in spec:
        return _PnpmPackage(package, version, "")

    resolution = typed_field(path, meta, "resolution", dict, what) or {}
    repo, commit, tarball, integrity, directory = (
        typed_field(path, resolution, field_name, str, what) or ""
        for field_name in ("repo", "commit", "tarball", "integrity", "directory")
    )
    if ":" in name or ":" not in spec:
        name = typed_field(path, meta, "name", str, what) or ""
        if not name or not (repo or tarball or directory):
            return None
    version = typed_field(path, meta, "version", str, what) or ""
    spec_path = _locked_path(spec)
    origin: str | None
    if repo:
        origin = git_origin(repo, commit)
    elif directory:
        origin = path_origin(directory, path.parent, scan_root)
    elif tarball.startswith("file:"):
        origin = path_origin(tarball, path.parent, scan_root)
    elif tarball:
        origin = url_origin(tarball, integrity)
    elif spec_path is not None:
        origin = path_origin(spec_path, path.parent, scan_root)
    else:
        origin = npm_spec_origin(spec) or url_origin(spec) or UNRECORDED
    return _PnpmPackage(name, version, origin)


def _parse_pnpm_package_key(key: str) -> tuple[str, str]:
    """Parse a pnpm packages-map key into (name, version).

    Examples:
        /react@18.2.0 -> ("react", "18.2.0")
        /@types/node@20.10.0 -> ("@types/node", "20.10.0")
        /react@18.2.0(react-dom@18.2.0) -> ("react", "18.2.0")
    """
    m = _PNPM_KEY_RE.match(key)
    if not m:
        return "", ""
    return m.group("name"), m.group("version")


# A dependency-map value that is the resolved version itself, with or without
# a peer suffix.
_PNPM_PLAIN_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")


def _pnpm_edge_target(child_name: str, value: str) -> str:
    """Return the package a dependency-map entry names when no ``packages`` entry is its target.

    For a package installed under another name the value is a reference that
    states the real one: ``real@1.0.0`` (v9), ``/real@1.0.0`` (v6),
    ``@scope/real@2.0.0``, ``real@https://…``, each optionally
    peer-suffixed. Anything else keeps pointing at the key: plain versions,
    ``link:`` / ``file:`` / ``workspace:`` specs, and URLs.
    """
    if value.startswith(_PNPM_NON_REGISTRY_PREFIXES) or _PNPM_PLAIN_VERSION_RE.match(value):
        return child_name
    name, version = _parse_pnpm_package_key(value.split("(", 1)[0])
    if name and (version[:1].isdigit() or version.startswith(_PNPM_NON_REGISTRY_PREFIXES)):
        return name
    return child_name


# --- yarn.lock ---------------------------------------------------------------


# The commit a Berry resolution pins a repository to: ``…#commit=<sha>``.
_BERRY_COMMIT_RE = re.compile(r"(?:^|&)commit=(?P<commit>[^&]+)")
# The version Berry writes for a package that it links instead of installing.
_BERRY_LINKED_VERSION = "0.0.0-use.local"
# How many patches of a patched package are looked through for the package.
_BERRY_MAX_PATCHES = 10
# The comment a v1 lockfile opens with: ``# yarn lockfile v1``.
_YARN_CLASSIC_HEADER_RE = re.compile(r"^# yarn lockfile v(\S+)", re.MULTILINE)
# One descriptor of a v1 entry header, quoted or bare.
_YARN_DESCRIPTOR_RE = re.compile(r'"([^"]*)"|([^",]+)')
# A ``key value`` line of a v1 entry. Yarn quotes a string that starts with
# anything but a letter or that holds a character of its own syntax, and
# writes any other one bare: ``ms "^2.1.1"``, ``ms latest``, ``ms user/repo``.
_YARN_PROPERTY_RE = re.compile(r'("[^"]*"|[^\s"]+)\s+("[^"]*"|[^\s"]+)')
# Optional dependencies are installed too (platform-specific builds are usually
# declared this way), so both blocks of a v1 entry are edges.
_YARN_EDGE_BLOCKS = ("dependencies", "optionalDependencies")


def _split_descriptor(descriptor: str) -> tuple[str, str]:
    """Split ``name@spec``, ``@scope/name@spec`` included; the spec is empty without one."""
    sep = descriptor.find("@", 1)
    return (descriptor, "") if sep < 0 else (descriptor[:sep], descriptor[sep + 1 :])


class _YarnEntry(NamedTuple):
    """One entry of a ``yarn.lock``: a package and the descriptors that resolve to it."""

    descriptors: list[str]
    name: str
    version: str
    origin: str | None
    edges: list[_Edge]


def _graph_of_descriptors(path: Path, entries: list[_YarnEntry], roots: set[str]) -> _LockGraph:
    """The graph of a ``yarn.lock``, whose edges name the descriptor they resolve to.

    ``resolutions`` in the root manifest redirect a dependency without a
    trace in the dependent's entry, which goes on naming the descriptor it
    declares. They leave an entry that no dependent names. Unless a manifest
    declares its package, it is taken for that of every dependent that asks
    for the name. A descriptor the lockfile does not hold leads to what is
    installed under its name, unless it is an alias: that says which package
    it means.
    """
    by_descriptor: dict[str, str] = {}
    by_name: dict[str, set[str]] = {}
    unclaimed: dict[str, set[str]] = {}
    named = {
        descriptor
        for entry in entries
        for edge in entry.edges
        for descriptor in (f"{edge.installed}@{edge.spec}", f"{edge.installed}@npm:{edge.spec}")
    }
    for entry in entries:
        claimed = _key(entry.name) in roots or not named.isdisjoint(entry.descriptors)
        for descriptor in entry.descriptors:
            installed = _split_descriptor(descriptor)[0]
            by_descriptor.setdefault(descriptor, entry.name)
            by_name.setdefault(installed, set()).add(entry.name)
            if not claimed:
                unclaimed.setdefault(installed, set()).add(entry.name)

    graph = _LockGraph()
    for entry in entries:
        children: set[str] = set()
        for edge in entry.edges:
            # Berry writes the protocol in the descriptor, and since version 8
            # in the dependency too.
            exact = by_descriptor.get(f"{edge.installed}@{edge.spec}") or by_descriptor.get(
                f"{edge.installed}@npm:{edge.spec}"
            )
            targets = unclaimed.get(edge.installed, set())
            if exact:
                targets = targets | {exact}
            elif not targets and _alias_target(edge) is None:
                targets = by_name.get(edge.installed, set())
            children |= targets or {_unlisted_target(path, edge)}
        graph.add(entry.name, entry.version, entry.origin, children)
    return graph


def _yarn_spec_origin(spec: str, lock_dir: Path, scan_root: Path) -> str | None:
    """Origin the spec of a Yarn Classic descriptor declares.

    Empty for a registry spec (a range, a tag); ``None`` for a path that the
    scan reads.
    """
    spec_path = path_spec(spec)
    if spec_path is not None:
        return path_origin(spec_path, lock_dir, scan_root)
    return npm_spec_origin(spec)


def _berry_origin(spec: str, checksum: str, lock_dir: Path, scan_root: Path) -> str | None:
    """Origin of a Yarn Berry resolution, from the protocol after ``name@``.

    ``npm:``, and a spec with no protocol, is a registry release. ``patch:``
    is a locally patched package and resolves like the package it patches.
    ``workspace:`` / ``file:`` / ``portal:`` / ``link:`` are a path, ``None``
    when the scan reads it. A resolution with a ``#commit=`` is a repository
    at that commit, and so is a git URL without one. Any other spec is a
    direct URL, with ``checksum`` as its hash, or a protocol this parser does
    not know; both are origins as written.
    """
    for _ in range(_BERRY_MAX_PATCHES):
        if spec.startswith("patch:"):
            patched = unquote(spec[len("patch:") :].partition("#")[0])
            spec = _split_descriptor(patched)[1]
    if spec.startswith("npm:") or not spec:
        return ""
    location, _, fragment = spec.partition("#")
    spec_path = _locked_path(location.partition("::")[0])
    if spec_path is not None:
        return path_origin(spec_path, lock_dir, scan_root)
    if ":" not in location:
        # No protocol at all: a plain version or range.
        return ""
    commit = _BERRY_COMMIT_RE.search(fragment)
    if commit:
        return git_origin(location, commit.group("commit"))
    return git_spec_origin(location) or url_origin(location, checksum)


def parse_yarn_lock(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse `yarn.lock` (v1 custom format or v2/Berry YAML) into a flat dep list.

    A lockfile with merge-conflict markers, and one whose entries cannot be
    read at all, are each recorded as a gap and yield nothing. One that
    declares a format version this parser was not written for is read all
    the same, and the unknown version is recorded without being a gap.

    An entry resolved from a git repository, a tarball URL outside any
    registry, or a path outside ``scan_root`` is a row with an origin.
    """
    scan_root = scan_root or path.parent
    text = decode_lockfile_text(path)
    if text is None:
        return []
    # Both v1 and Berry lockfiles open with a comment header; skip those
    # so the format check looks at the first real content line. Berry's
    # first non-comment line is always ``__metadata:`` — anything else
    # means v1 (where the first non-comment line is a dep descriptor like
    # ``"@types/node@^18.0.0":``).
    first = next(
        (line for line in map(str.strip, text.splitlines()) if line and not line.startswith("#")),
        "",
    )
    roots = prod_root_names | dev_root_names
    if first.startswith("__metadata"):
        entries = _read_yarn_berry(text, path, roots, scan_root)
    else:
        header = _YARN_CLASSIC_HEADER_RE.search(text)
        check_lockfile_version(path, header and header.group(1), _YARN_CLASSIC_VERSIONS)
        entries = _read_yarn_v1(text, path, roots, scan_root)
    graph = _graph_of_descriptors(path, entries, roots)
    return graph.dependencies(prod_root_names, dev_root_names, include_dev)


def _read_yarn_berry(text: str, path: Path, roots: set[str], scan_root: Path) -> list[_YarnEntry]:
    """Read the entries of a Berry lockfile, which is YAML.

    A key lists the descriptors that resolve to the entry
    (``"react@npm:^18, react@npm:18.2.0"``), and ``resolution`` the package
    itself (``react@npm:18.2.0``). Only the second says what an entry is: an
    alias (``"nick@npm:real@^1"``) resolves to ``real@npm:1.0.0``, and a
    range that a workspace member satisfies to that member.
    """
    try:
        data = root_table(path, yaml.safe_load(text))
    except YAML_CONTENT_ERRORS:
        record_parse_failure(path, "YAML")
        return []
    if data is None:
        return []
    metadata = typed_field(path, data, "__metadata", dict, "__metadata") or {}
    check_lockfile_version(path, metadata.get("version"), _YARN_BERRY_VERSIONS)
    what = "a package entry"
    entries: list[_YarnEntry] = []
    read = 0
    unread: set[str] = set()
    for key, raw in data.items():
        if key == "__metadata":
            continue
        # A descriptor key always holds an ``@``, so YAML never reads a real
        # one as anything but a string.
        if not isinstance(key, str) or not isinstance(raw, dict):
            record_unexpected_type(path, what)
            continue
        meta = cast("dict[str, Any]", raw)
        descriptors = [d for d in map(str.strip, key.split(",")) if d]
        resolution = typed_field(path, meta, "resolution", str, what)
        if resolution:
            name, spec = _split_descriptor(resolution)
        elif descriptors:
            name, spec = _split_descriptor(descriptors[0])
            alias = unpack_alias(spec)
            if alias and alias[1]:
                name, spec = alias
        else:
            unread.add(_UNREAD_ENTRY)
            continue
        checksum = typed_field(path, meta, "checksum", str, what) or ""
        origin = _berry_origin(spec, checksum, path.parent, scan_root)
        version = typed_field(path, meta, "version", str, what) or ""
        if version == _BERRY_LINKED_VERSION:
            version = ""
        if version or origin != "":
            read += 1
        elif isinstance(meta.get("version") or "", str):
            unread.add(_UNREAD_ENTRY)
        installed = [_split_descriptor(descriptor)[0] for descriptor in descriptors]
        edges: list[_Edge] = []
        for child, value in (typed_field(path, meta, "dependencies", dict, what) or {}).items():
            # ``npm:`` is also the protocol of a plain range and of a tag
            # here. An alias has a range of its own.
            if isinstance(value, str) and "@" not in value[len("npm:@") :]:
                value = value.removeprefix("npm:")
            edges.append(_Edge(child, value, True))
        name = _reported_name(name, installed, origin, roots)
        edges = _named_edges(path, edges, what)
        entries.append(_YarnEntry(descriptors, name, version, origin, edges))
    _record_unread(path, len(data) - ("__metadata" in data), read, unread)
    return entries


def _read_yarn_v1(text: str, path: Path, roots: set[str], scan_root: Path) -> list[_YarnEntry]:
    """Read the entries of a yarn v1 lockfile (custom format, not YAML).

    Where an entry comes from is read from its ``resolved`` line, and from
    the spec in its header (``name@github:user/repo``, ``name@file:../dir``)
    when ``resolved`` does not say.
    """
    blocks, unread = _split_yarn_v1(text)
    entries: list[_YarnEntry] = []
    read = 0
    for descriptors, fields, edges in blocks:
        if not descriptors:
            unread.add(_UNREAD_ENTRY)
            continue
        name, spec = _split_descriptor(descriptors[0])
        name, spec = unpack_alias(spec) or (name, spec)
        origin = npm_resolved_origin(
            fields.get("resolved", ""), fields.get("integrity", ""), path.parent, scan_root
        )
        if origin == "":
            origin = _yarn_spec_origin(spec, path.parent, scan_root)
        version = fields.get("version", "")
        if origin == "" and not version[:1].isdigit():
            unread.add(_UNREAD_ENTRY)
            version = ""
        else:
            read += 1
        if origin:
            # A repository's package can have another name than the one it is
            # declared by. (For an npm alias the field can hold the alias.)
            name = fields.get("name") or name
        installed = [_split_descriptor(descriptor)[0] for descriptor in descriptors]
        name = _reported_name(name, installed, origin, roots)
        entries.append(_YarnEntry(descriptors, name, version, origin, edges))
    # Every line that starts in the first column is an entry header; one
    # that is not followed by a version line was not read as a package.
    _record_unread(path, len(blocks), read, unread)
    return entries


# An entry of a v1 lockfile: its descriptors, its fields, and its edges.
_YarnBlock = tuple[list[str], dict[str, str], list[_Edge]]


def _split_yarn_v1(text: str) -> tuple[list[_YarnBlock], set[str]]:
    """Split a yarn v1 lockfile into its entries, and name what could not be read.

    A header starts in the first column. The fields of the entry are indented
    by two spaces, and the lines of a block among them (``dependencies:``)
    further. A line that is none of what Yarn writes is skipped, and the
    lines after it are read all the same.
    """
    blocks: list[_YarnBlock] = []
    unread: set[str] = set()
    block = ""
    for line in text.splitlines():
        content = line.strip()
        if not content or content.startswith("#"):
            continue
        if not line[0].isspace():
            header = _YARN_DESCRIPTOR_RE.finditer(content.removesuffix(":"))
            descriptors = [(m.group(1) or m.group(2) or "").strip() for m in header]
            blocks.append(([d for d in descriptors if d], {}, []))
            block = ""
            continue
        is_field = len(line) - len(line.lstrip()) <= 2
        if is_field and content.endswith(":"):
            block = content[:-1]
            continue
        if is_field:
            block = ""
        elif block and block not in _YARN_EDGE_BLOCKS:
            continue
        pair = _YARN_PROPERTY_RE.fullmatch(content)
        if pair is None or not blocks or not (is_field or block):
            unread.add(_UNREAD_LINE)
            continue
        key, value = (token.strip('"') for token in pair.groups())
        if is_field:
            blocks[-1][1][key] = value
        else:
            blocks[-1][2].append(_Edge(key, value, block == "dependencies"))
    return blocks, unread


# --- bun.lock ----------------------------------------------------------------


# Bun's text lockfile (replaced the binary ``bun.lockb`` in late 2024) is JSONC:
# JSON-with-trailing-commas. Python's stdlib ``json`` doesn't accept those, so
# strip them before parsing. The regex matches a ``,`` followed by whitespace
# and a closing ``}`` or ``]``. JSON strings don't legitimately contain that
# sequence (a comma inside a string is followed by more string content, not a
# closing bracket), so it's safe to apply globally.
_BUN_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")


def parse_bun_lock(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse a ``bun.lock`` (JSONC) into a flat dep list.

    Bun's lockfile shape::

        {
          "lockfileVersion": 1,
          "workspaces": { "": { "name": "...", "dependencies": {...}, ... } },
          "packages": {
            "<name>": ["<name>@<version>", "", { "dependencies": {...} }, "sha512-..."],
            "<dependent>/<name>": ["<name>@<other version>", "", {...}, "sha512-..."],
            ...
          },
        }

    A key is an install path without its ``node_modules``. Each ``packages``
    entry is a tuple where index 0 is the resolved ``name@version`` string,
    with the package's own name whatever name the key ends in, and index 2 is
    a metadata dict carrying ``dependencies`` / ``peerDependencies`` /
    ``optionalDependencies`` (whose values are version constraints). The dict
    at index 2 is what drives the edge graph for reachability attribution.

    For a package that is not a registry release, what follows ``name@`` is
    the spec it was installed from (``github:user/repo#<commit>``, a git or
    tarball URL, ``file:../dir``): that entry is a row with an origin and no
    version, or no row when the scan reads the path. The entry of a
    workspace member (``workspace:<path>``) has no metadata dict: its edges
    are under that path in ``workspaces``.
    """
    scan_root = scan_root or path.parent
    raw_text = decode_text(path)
    if raw_text is None:
        return []
    cleaned = _BUN_TRAILING_COMMA_RE.sub(r"\1", raw_text)
    try:
        data = root_table(path, json.loads(cleaned))
    except (ValueError, RecursionError):  # JSONDecodeError is a ValueError subclass
        record_parse_failure(path, "JSON")
        return []
    if data is None:
        return []
    check_lockfile_version(path, data.get("lockfileVersion"), _BUN_LOCK_VERSIONS)

    packages = typed_field(path, data, "packages", dict, '"packages"') or {}
    workspaces = typed_field(path, data, "workspaces", dict, '"workspaces"') or {}
    roots = prod_root_names | dev_root_names
    tree = _InstallTree()
    entries: list[_Installed] = []
    read = 0
    unread: set[str] = set()
    for key, raw in packages.items():
        # First element is the resolved "name@version" id; second is URL or
        # empty; third is the meta dict; fourth is the integrity hash. An
        # entry that is not a registry release has no URL element, so its
        # meta dict comes second. The meta dict is read wherever it is; only
        # the entry of a workspace member has none.
        if not isinstance(raw, list) or not raw or not isinstance(raw[0], str):
            record_unexpected_type(path, _PACKAGES_ENTRY)
            continue
        meta = next((item for item in raw[1:] if isinstance(item, dict)), None)
        name, version = _split_descriptor(raw[0])
        if not name or not version:
            unread.add(_UNREAD_ENTRY)
            continue
        read += 1

        if version.startswith("workspace:"):
            member = version[len("workspace:") :]
            meta = typed_field(path, workspaces, member, dict, '"workspaces"') or meta or {}
        elif meta is None:
            record_unexpected_type(path, _PACKAGES_ENTRY)
        origin: str | None
        spec_path = _locked_path(version)
        if spec_path is not None:
            origin, version = path_origin(spec_path, path.parent, scan_root), ""
        elif npm_spec_origin(version):
            origin, version = npm_spec_origin(version), ""
        else:
            origin = ""
        above, installed = _split_bun_key(key)
        name = _reported_name(name, [installed], origin, roots)
        tree.install(key, above, installed, name)
        edges = _edges(path, meta or {}, _PACKAGES_ENTRY)
        entries.append(_Installed(key, name, version, origin, edges, 1))

    _record_unread(path, len(packages), read, unread)
    graph = _graph_of_tree(path, tree, entries)
    return graph.dependencies(prod_root_names, dev_root_names, include_dev)


def _split_bun_key(key: str) -> tuple[str, str]:
    """Split a packages-map key into the key of the dependent it is under and its own name.

    ``@scope/parent/child`` is ``child`` under ``@scope/parent``, and
    ``parent/@scope/child`` is ``@scope/child`` under ``parent``.
    """
    above, _, name = key.rpartition("/")
    scope = above.rpartition("/")[2]
    if scope.startswith("@"):
        return above[: -len(scope)].rstrip("/"), f"{scope}/{name}"
    return above, name
