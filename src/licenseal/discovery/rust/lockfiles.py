"""Lockfile parser for Rust (Cargo.lock).

Cargo.lock encodes the actually-resolved graph as a flat list of `[[package]]`
blocks with `name`, `version`, optional `source`, and `dependencies = [...]`.
A registry-sourced crate has `source = "registry+https://github.com/rust-lang/crates.io-index"`
(or the `registry+` / `sparse+` URL of another registry, which is still a
registry row). A git dependency has `source = "git+<url>?<ref>#<commit>"`: it
is a row with the repository and the locked commit as its origin. A crate
built from a path has no `source` field at all, and neither have the crates
of the scanned workspace; the lockfile does not say which is which, so such a
crate is a row only when the caller names an origin for it: the path a
Cargo.toml of the scan declares it from, when the scan does not read that
path, or an unrecorded source when a Cargo.toml declares it by version only
and none locates it. A crate without a row stays in the edge graph, so the
registry crates only it pulls in are attributed to it, except a crate of the
scan, whose Cargo.toml declares them.
"""

from __future__ import annotations

from collections.abc import Container, Mapping
from pathlib import Path
from typing import Any, cast

from licenseal._graph import compute_direct_ancestors
from licenseal.discovery._origin import UNRECORDED, git_origin, url_origin
from licenseal.discovery._read import (
    check_lockfile_version,
    load_toml,
    record_unexpected_type,
    record_unread_entries,
    typed_field,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.RUST.identity

# A ``source`` that names a registry: crates.io, or another one. Either way
# the crate is looked up on crates.io by name.
_REGISTRY_PREFIXES = ("registry+", "sparse+")

# The formats this parser was written for. Older ones declare no version, and
# list the same packages.
_KNOWN_VERSIONS = frozenset({3, 4})


def find_rust_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every Cargo.lock in the project tree.

    Polyglot setups commonly nest a Rust workspace (e.g. ``desktop/native/
    Cargo.lock``) next to JS / Python code that has its own ecosystem
    lockfiles. The nested Cargo.lock is the ground truth for that subtree
    and must be parsed alongside any root-level one.
    """
    return walk_project_files(project_path, "Cargo.lock", exclude_paths=exclude_paths)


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
    """Reachability-based group + ancestor attribution.

    PROD if reachable from any prod root, else DEV if reachable from a dev
    root, else absent (orphan, dropped by caller).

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


def parse_cargo_lock(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    origins: Mapping[str, str | None] | None = None,
    scanned: Container[str] = frozenset(),
) -> tuple[list[Dependency], list[Dependency]]:
    """Parse a `Cargo.lock` into ``(rows, rowless)``.

    Reverse-BFS from prod and dev root sets attributes group + direct
    ancestors per crate. A crate no root reaches is dropped, unless the
    lockfile contains none of the roots at all: then every crate with a row
    is kept as PROD with no ancestors. A root need not have a row: a path
    dependency that the scan reads has none, and the registry
    crates it reaches name it in ``direct_ancestors``.

    ``origins`` maps a lowercased crate name to the origin of that crate
    when the lockfile gives it no ``source``: what a Cargo.toml of the scan
    declares for it (see ``cargo_sources``), or an unrecorded source for a
    crate that is declared by version only. One it maps to an origin is a
    row with that origin, and any other one (a crate of the scanned
    workspace, a path that the scan reads, a path dependency of a crate it
    does not read) is no row.

    ``rowless`` holds an entry for each crate without a row, at its locked
    version and with an unrecorded source. It is never reported. It tells
    ``transitive.py`` that a declaration its version satisfies is built from
    a path: fetching the crate of that name from crates.io would report
    another version than what is built, and its different transitive set
    (chains of crates the project never compiles). A declaration on another
    version is not covered by it: a crate can depend on another published
    version of itself.

    ``scanned`` holds the names of the crates whose Cargo.toml the scan
    reads. What such a crate requires is declared there, split into prod and
    dev; the lockfile lists both together. So a crate without a row that is one
    of them has no edges: they would make a dev dependency of the project a
    production dependency of whatever has the crate's name. Any other crate
    without a row is in the graph, so that the BFS can traverse it.
    """
    data = load_toml(path)
    if data is None:
        return [], []
    check_lockfile_version(path, data.get("version"), _KNOWN_VERSIONS)

    packages = typed_field(path, data, "package", list) or []
    raw_pkgs: list[tuple[str, str, str]] = []  # (name, version, origin)
    rowless: list[Dependency] = []
    name_case: dict[str, str] = {}
    edges: dict[str, set[str]] = {}
    seen: set[tuple[str, str, str]] = set()
    for raw in packages:
        if not isinstance(raw, dict):
            record_unexpected_type(path, "an entry of package")
            continue
        pkg = cast("dict[str, Any]", raw)
        name = typed_field(path, pkg, "name", str, "an entry of package")
        version = typed_field(path, pkg, "version", str, "an entry of package")
        if not name or not version:
            continue

        normalized = _key(name)

        # One version of a crate can be locked from two sources (the
        # registry release beside a git fork of it): each is an entry.
        source = typed_field(path, pkg, "source", str, "an entry of package") or ""
        if (normalized, version, source) in seen:
            continue
        seen.add((normalized, version, source))

        origin: str | None
        if not source:
            # Built from a path: a row only when a manifest declares that
            # path and the scan does not read it.
            origin = (origins or {}).get(normalized)
        elif source.startswith(_REGISTRY_PREFIXES):
            origin = ""
        elif source.startswith("git+"):
            # ``git+<url>?<branch|tag|rev>=…#<commit>``
            location, _, commit = source.partition("#")
            origin = git_origin(location, commit)
        else:
            origin = url_origin(source)
        if origin is None:
            rowless.append(Dependency(name, f"=={version}", Ecosystem.RUST, origin=UNRECORDED))
            if normalized in scanned:
                continue
        else:
            raw_pkgs.append((name, version, origin))

        name_case[normalized] = name
        children = edges.setdefault(normalized, set())
        for entry in typed_field(path, pkg, "dependencies", list, "an entry of package") or []:
            if isinstance(entry, str):
                # Entries are either "name", "name 1.2.3", or "name 1.2.3 (registry+...)"
                children.add(_key(entry.split(" ", 1)[0]))
            else:
                record_unexpected_type(path, "an entry of package")
    record_unread_entries(path, len(packages), len(seen))

    group_by_name, ancestors_by_name = _attribute(
        edges, name_case, prod_root_names, dev_root_names, include_dev
    )

    out: list[Dependency] = []
    for name, version, origin in raw_pkgs:
        normalized = _key(name)
        group = group_by_name.get(normalized)
        if group is None:
            continue
        if group == DependencyGroup.DEV and not include_dev:
            continue
        is_root = normalized in prod_root_names or normalized in dev_root_names
        out.append(
            Dependency(
                name=name,
                version_constraint=f"=={version}",
                ecosystem=Ecosystem.RUST,
                group=group,
                depth=0 if is_root else 1,
                direct_ancestors=() if is_root else ancestors_by_name.get(normalized, ()),
                origin=origin,
            )
        )
    return out, rowless
