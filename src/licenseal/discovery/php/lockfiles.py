"""composer.lock parser.

composer.lock is unique among lockfiles licenseal handles in two ways:

1. It lists the packages that only ``require-dev`` needs apart, under
   ``packages-dev``. That is the group of a package unless a production
   requirement of the scan reaches it (:func:`parse_composer_lockfile`).
2. Each entry embeds a structured SPDX ``license`` field — same shape as
   composer.json's: bare string or array (array semantics are disjunctive
   per the Composer schema). This means most license resolutions can answer
   from the lockfile without any HTTP request to Packagist.

Edges live in each entry's ``require`` map (transitive children). We extract
them for ancestor attribution via :func:`_graph.compute_direct_ancestors`,
matching the Go / npm / Java lockfile paths. An edge can name a package that
no entry has, because a locked one stands in for it through its ``replace`` or
``provide`` map; it is followed to that one.

An entry with ``dist.type == "path"`` is a local source reference. A path the
scan reads is the project's own code (workspace sibling, monorepo internal)
and gets no row; any other is a row with the path as origin.

An entry Composer took from a version-control repository looks, in the
lockfile, like one it took from Packagist: both carry a ``source`` (the
repository) and a ``dist``. The lockfile alone does not tell them apart, so
the composer.json beside it is consulted. An entry is not a Packagist package
when its ``source.url`` is the URL of a ``vcs`` repository that composer.json
declares, or when its name is one a ``package`` repository there defines; its
origin is then the repository plus the locked ``source.reference``. An entry
with no ``source`` whose ``dist.url`` is a filesystem path is an archive from
an ``artifact`` repository: the dist of a registry package is always a URL.
Every other entry is a registry row, including one from a ``composer``
repository (another registry).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from licenseal._graph import compute_direct_ancestors
from licenseal.discovery._origin import UNRECORDED, path_origin, repository_key
from licenseal.discovery._read import (
    load_json,
    record_unexpected_type,
    record_unread_entries,
    root_table,
    typed_field,
)
from licenseal.discovery._walk import walk_project_files, with_scan_scope
from licenseal.discovery.php._repositories import (
    VCS_REPOSITORY_TYPES,
    composer_map,
    composer_repositories,
    inline_package_origins,
    package_key,
    package_origin,
    repository_url,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem, strip_url_credentials

# What a gap names when an entry of ``packages`` / ``packages-dev``, or a
# field inside one, is not the type the lockfile format defines.
_PACKAGES_ENTRY = 'an entry of "packages"'

# The license each locked package records, by package key, resolved version, and
# origin (empty for a registry package). One name at one version can be a
# registry package in one lockfile and a fork of it in another.
LockfileLicenseMap = dict[tuple[str, str, str], str]


def find_composer_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every composer.lock in the project tree.

    Monorepos sometimes ship multiple lockfiles (one per nested PHP project),
    so we walk the full tree rather than looking only at the root.
    """
    return walk_project_files(project_path, "composer.lock", exclude_paths=exclude_paths)


def _license_array_to_raw(value: object) -> str:
    """Same shape rule as composer.json: array → ``OR``-joined disjunction.

    composer.lock can carry ``"license": "MIT"`` (legacy bare string),
    ``"license": ["MIT"]`` (modern single-entry array), or ``"license":
    ["MIT", "Apache-2.0"]`` (multi-entry, disjunctive per the Composer
    schema). The ``"proprietary"`` placeholder passes through to the SPDX
    normalizer which maps it to the Proprietary sentinel.
    """
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        items: list[str] = [v.strip() for v in value if isinstance(v, str) and v.strip()]
        if not items:
            return ""
        if len(items) == 1:
            return items[0]
        return " OR ".join(items)
    return ""


def _declared_off_registry(lock: Path, scan_root: Path) -> tuple[set[str], dict[str, str | None]]:
    """What the composer.json beside ``lock`` declares outside Packagist.

    Returns ``(vcs_keys, inline)``: the comparable URLs of its ``vcs``
    repositories, and the packages its ``package`` repositories define.
    Both are empty when there is no readable composer.json there.
    """
    manifest = lock.parent / "composer.json"
    data = root_table(manifest, load_json(manifest)) if os.path.lexists(manifest) else None
    if data is None:
        return set(), {}
    repositories = composer_repositories(manifest, data)
    vcs_keys = {
        repository_key(url)
        for kind, repository in repositories
        if kind in VCS_REPOSITORY_TYPES and (url := repository_url(manifest, repository))
    }
    return vcs_keys, inline_package_origins(manifest, repositories, scan_root)


def _entry_origin(
    path: Path,
    entry: dict[str, Any],
    name: str,
    scan_root: Path,
    vcs_keys: set[str],
    inline: dict[str, str | None],
) -> str | None:
    """Origin of an entry of the lockfile ``path``: empty for a registry package.

    ``None`` for the project's own code.
    """
    source = composer_map(path, entry, "source", _PACKAGES_ENTRY)
    dist = composer_map(path, entry, "dist", _PACKAGES_ENTRY)
    source_url = typed_field(path, source, "url", str, _PACKAGES_ENTRY)
    dist_url = typed_field(path, dist, "url", str, _PACKAGES_ENTRY)
    paths = [
        url
        for table, url in ((dist, dist_url), (source, source_url))
        if typed_field(path, table, "type", str, _PACKAGES_ENTRY) == "path"
    ]
    if paths:
        url = next(filter(None, paths), None)
        # A path entry that records no path is not shown to be inside the
        # scanned directory.
        return UNRECORDED if url is None else path_origin(url, path.parent, scan_root)
    from_vcs = source_url is not None and repository_key(source_url) in vcs_keys
    if from_vcs or package_key(name) in inline:
        return package_origin(path, entry, scan_root, _PACKAGES_ENTRY)
    # An archive on the local filesystem, as an ``artifact`` repository
    # provides: the dist of a registry package is always a URL.
    if source_url is None and dist_url and "://" not in dist_url:
        return path_origin(dist_url, path.parent, scan_root)
    return ""


def _is_platform_require(name: str) -> bool:
    """Skip platform requirements in a package's ``require`` edge map.

    Platform names never contain a ``/``, so a ``vendor/package`` edge is kept
    even when its vendor starts with ``php-`` / ``ext-`` / ``lib-``.
    """
    lowered = name.lower()
    if "/" in lowered:
        return False
    if lowered in {"php", "hhvm", "composer-plugin-api", "composer-runtime-api"}:
        return True
    return lowered.startswith(("ext-", "lib-", "php-"))


@dataclass(frozen=True)
class _Entry:
    """One package of a composer.lock."""

    name: str
    # Without the decorative ``v`` prefix, so that the license map and the
    # pinned-version extractor agree on one form however the release is tagged.
    version: str
    # Empty for a registry package, ``None`` for the project's own code.
    origin: str | None
    license: str
    # Keys of the packages it requires.
    requires: frozenset[str]
    # Name → version of each package it stands in for: one it replaces, or a
    # virtual one it provides.
    stands_in: dict[str, str]
    dev: bool

    @property
    def key(self) -> str:
        """The package's key in the name sets and graphs."""
        return package_key(self.name)


def _stood_in_for(path: Path, entry: dict[str, Any], version: str) -> dict[str, str]:
    """Name → version of each package that a lock entry replaces or provides."""
    names: dict[str, str] = {}
    for field_name in ("replace", "provide"):
        for name, written in composer_map(path, entry, field_name, _PACKAGES_ENTRY).items():
            if _is_platform_require(name):
                continue
            if not isinstance(written, str):
                record_unexpected_type(path, _PACKAGES_ENTRY)
                written = ""
            names[name] = version if written == "self.version" else written
    return names


def _read_entries(path: Path, scan_root: Path) -> list[_Entry]:
    """Every package the composer.lock ``path`` holds, in file order.

    A value of a type the format does not allow is recorded as a gap, and so
    is a file with entries of which none can be read.
    """
    data = root_table(path, load_json(path))
    if data is None:
        return []
    vcs_keys, inline = _declared_off_registry(path, scan_root)
    entries: list[_Entry] = []
    total = 0
    for section in ("packages", "packages-dev"):
        listed = typed_field(path, data, section, list, f'"{section}"') or []
        total += len(listed)
        for item in listed:
            if not isinstance(item, dict):
                record_unexpected_type(path, _PACKAGES_ENTRY)
                continue
            table = cast("dict[str, Any]", item)
            name = typed_field(path, table, "name", str, _PACKAGES_ENTRY)
            version = typed_field(path, table, "version", str, _PACKAGES_ENTRY)
            if name is None or version is None:
                continue
            version = version.lstrip("v")
            entries.append(
                _Entry(
                    name=name,
                    version=version,
                    origin=_entry_origin(path, table, name, scan_root, vcs_keys, inline),
                    license=_license_array_to_raw(table.get("license")),
                    requires=frozenset(
                        package_key(child)
                        for child in composer_map(path, table, "require", _PACKAGES_ENTRY)
                        if not _is_platform_require(child)
                    ),
                    stands_in=_stood_in_for(path, table, version),
                    # A ``dev`` flag that is not a boolean is not trusted to
                    # move a package out of the production set.
                    dev=section == "packages-dev"
                    or bool(typed_field(path, table, "dev", bool, _PACKAGES_ENTRY)),
                )
            )
    record_unread_entries(path, total, len(entries))
    return entries


def parse_composer_lockfile(
    path: Path,
    *,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> tuple[list[Dependency], list[Dependency]]:
    """Parse ``composer.lock`` into ``(rows, stand_ins)``.

    ``prod_root_names`` and ``dev_root_names`` are the keys of the packages
    that the composer.json files of the scan require, under ``require`` and
    under ``require-dev``. A row for one of them is a direct dependency
    (depth 0), and so is a row for a package that stands in for one of them.
    A direct dependency is a root of the ancestor attribution, along the
    lockfile's ``require`` edges.

    A package in ``packages-dev`` is a dev dependency unless a production
    requirement reaches it. The lockfile tells the two apart for the
    composer.json beside it, as of the last ``composer update``: that file
    may have moved the package since, and another composer.json may require
    it for production. With ``include_dev=False``, dev rows are left out.

    ``stand_ins`` are what the lockfile covers without a row: each name that
    no entry has and a locked package replaces or provides, at the version
    it is replaced or provided in, with that package as its ancestor.

    ``scan_root`` is the scanned directory, the lockfile's own directory when
    omitted. A path entry that the scan reads gets no row.
    """
    entries = _read_entries(path, scan_root or path.parent)
    locked = {entry.key for entry in entries}
    stand_ins: list[Dependency] = []
    edges: dict[str, set[str]] = {}
    for entry in entries:
        if entry.origin is not None:
            edges.setdefault(entry.key, set()).update(entry.requires)
        for name, version in entry.stands_in.items():
            if package_key(name) not in locked:
                stand_in = _php_dependency(name, version)
                stand_ins.append(replace(stand_in, direct_ancestors=(entry.name,)))
                # What requires the name leads to the package in its place.
                edges.setdefault(package_key(name), set()).add(entry.key)

    declared = prod_root_names | dev_root_names
    direct = declared | {provider for name in declared - locked for provider in edges.get(name, ())}
    # The empty name, which no package has, requires all that production does.
    production = prod_root_names | {entry.key for entry in entries if not entry.dev}
    reached = compute_direct_ancestors({**edges, "": production}, {"": ""})
    ancestors = compute_direct_ancestors(
        edges,
        # Every root with a row in the report.
        {
            entry.key: entry.name
            for entry in entries
            if entry.key in direct and (include_dev or entry.key in reached)
        },
    )

    rows: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        if entry.origin is None or (entry.key, entry.version) in seen:
            continue
        seen.add((entry.key, entry.version))
        is_prod = entry.key in reached
        if not is_prod and not include_dev:
            continue
        is_direct = entry.key in direct
        rows.append(
            replace(
                _php_dependency(entry.name, entry.version),
                group=DependencyGroup.PROD if is_prod else DependencyGroup.DEV,
                depth=0 if is_direct else 1,
                direct_ancestors=() if is_direct else ancestors.get(entry.key, ()),
                origin=entry.origin,
            )
        )
    return rows, stand_ins


def read_locked_origins(path: Path, scan_root: Path) -> dict[str, str | None]:
    """Package key → origin of every package the composer.lock ``path`` holds.

    Empty for a registry package, ``None`` for the project's own code.
    """
    return {entry.key: entry.origin for entry in _read_entries(path, scan_root)}


def _php_dependency(name: str, version: str) -> Dependency:
    """A package at a locked version."""
    return Dependency(name=name, version_constraint=f"=={version}", ecosystem=Ecosystem.PHP)


def extract_composer_lock_licenses(path: Path, scan_root: Path) -> LockfileLicenseMap:
    """The license map of one composer.lock, empty when it cannot be read.

    The CLI uses this to pre-populate a lockfile-license cache that the
    Packagist resolver consults before any HTTP fetch. An empty license says
    that the lockfile holds the package without one. The project's own path
    packages are left out: they have no row to resolve a license for.
    """
    return {
        (entry.key, entry.version, entry.origin): strip_url_credentials(entry.license)
        for entry in _read_entries(path, scan_root)
        if entry.origin is not None
    }


@with_scan_scope
def read_composer_lock_licenses(
    project_path: Path, *, exclude_paths: frozenset[Path] = frozenset()
) -> LockfileLicenseMap:
    """The license map of every composer.lock in the project tree, in one.

    Two lockfiles that record different licenses for one package at one
    version did not take it from one place, whatever they say of it. Neither
    is believed then: the license is left empty, and Packagist is asked.
    """
    licenses: LockfileLicenseMap = {}
    for lockfile in find_composer_lockfiles(project_path, exclude_paths=exclude_paths):
        for package, recorded in extract_composer_lock_licenses(lockfile, project_path).items():
            if licenses.setdefault(package, recorded) != recorded:
                licenses[package] = ""
    return licenses
