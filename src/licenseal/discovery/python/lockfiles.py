"""Lockfile parsers for Python (uv.lock, poetry.lock, Pipfile.lock).

Lockfiles represent the actually-resolved dependency graph and are the ground
truth for transitive scanning. Each parser returns a flat list of `Dependency`
objects pinned to exact versions, with `depth`, `group`, and
`direct_ancestors` populated.

For uv.lock / poetry.lock, group attribution is reachability-based: a
transitive is `prod` iff it can be reached (via the lockfile's edge graph)
from a `prod` direct dep, otherwise `dev` if reachable from a `dev` direct
dep. Anything reachable from neither is dropped — these are typically
dev-tool chains that no longer have a live root, or stale lockfile entries.
The exception is a lockfile that contains none of the roots: nothing in it
can be attributed, so every package is kept as `prod` with no ancestors.

uv.lock keeps the dependencies behind an extra (``django[argon2]`` →
``argon2-cffi``) in a separate ``[package.optional-dependencies]`` table.
Those edges count for every extra that is requested somewhere in the lock,
by the project or by another package; without them, packages reachable only
through an extra would be dropped as orphans.

uv.lock also has an entry for the project itself and for every workspace
member, with what each one requires. Those requirements are roots of the
graph beside the direct deps discovery found, so a project whose manifest
does not list its dependencies in a form discovery reads (a ``dynamic``
field a build plugin fills in) is reported like any other.

Pipfile.lock has no per-package dependency graph (each entry only carries
``version`` / ``hashes`` / ``markers``), so its attribution falls back to
the section the entry lives in: ``default`` is PROD, ``develop`` is DEV, and
a package category is one or the other by its name. Without edges,
transitive ancestors stay empty for that format.

A package a lockfile takes from a git repository, a direct URL, or a path
that the scan does not read is not a PyPI release. Its row carries an
``origin`` (the repository and the locked commit, the URL and its hash, the
path) and is never looked up. A package pinned to an alternate index is still
a registry row. A path that the scan reads is the project's own
code: it stays in the edge graph and gets no row.
"""

from __future__ import annotations

import posixpath
from functools import cache, partial
from pathlib import Path
from typing import Any, cast

from licenseal._graph import compute_direct_ancestors
from licenseal.discovery._origin import UNRECORDED, git_origin, path_origin, url_origin
from licenseal.discovery._read import (
    check_lockfile_version,
    followed_inside,
    load_json,
    load_toml,
    record_unexpected_type,
    record_unread_entries,
    root_table,
    typed_field,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.python import group_for, source_table_origin
from licenseal.discovery.python.pyproject import (
    EXTRA,
    GROUP,
    DeclaredList,
    ListKey,
    declared_lists,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem


def _canon_name(name: str) -> str:
    """PEP 503 canonical distribution name.

    Folds runs of ``-``, ``_``, ``.`` to a single ``-`` and lowercases, so
    ``zope.interface`` / ``zope-interface`` / ``zope_interface`` collapse to
    one graph node. Package nodes, edge endpoints, and the incoming root sets
    must all pass through this; otherwise a lockfile that spells a name one way
    in ``[[package]] name`` and another in a parent's ``dependencies`` table
    fails to connect the edge and the dep is dropped as an orphan *before*
    the dedupe in ``transitive`` (which keys names the same way) can recover
    it.
    """
    return Ecosystem.PYTHON.identity(name)


_PYTHON_LOCKFILES = ("uv.lock", "poetry.lock", "Pipfile.lock")

# The major lockfile versions each parser was written for: ``version`` in
# uv.lock, ``metadata.lock-version`` in poetry.lock, ``_meta.pipfile-spec`` in
# Pipfile.lock. A lockfile that declares another one is still read, with a
# diagnostic that is not a gap.
_UV_LOCK_VERSIONS = frozenset({1})
_POETRY_LOCK_VERSIONS = frozenset({1, 2})
_PIPFILE_LOCK_VERSIONS = frozenset({6})


def find_python_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every Python lockfile in the project tree, one per directory.

    Polyglot monorepos commonly nest Python lockfiles under a service or
    package subdir (e.g. ``machine-learning/uv.lock`` next to a JS root).
    Each lockfile is the ground truth for its own subtree, so we parse them
    all. When a directory has more than one (transitional state), the
    higher-priority one wins for that directory: uv.lock > poetry.lock >
    Pipfile.lock.
    """
    chosen: dict[Path, Path] = {}
    for name in _PYTHON_LOCKFILES:
        for path in walk_project_files(project_path, name, exclude_paths=exclude_paths):
            chosen.setdefault(path.parent, path)
    return list(chosen.values())


def parse_python_lockfile(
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
    if path.name == "uv.lock":
        return parse_uv_lock(path, prod_root_names, dev_root_names, include_dev, scan_root)
    if path.name == "poetry.lock":
        return parse_poetry_lock(path, prod_root_names, dev_root_names, include_dev, scan_root)
    if path.name == "Pipfile.lock":
        return parse_pipfile_lock(path, prod_root_names, dev_root_names, include_dev, scan_root)
    raise ValueError(f"Unsupported Python lockfile: {path.name}")


def _load_toml(path: Path) -> dict[str, Any]:
    """Load a TOML file; return ``{}`` on parse or IO error.

    Scan targets ship malformed test-fixture lockfiles (e.g. a deliberately
    broken ``uv.lock`` containing a literal ``!``) that the walker picks up
    by name. A parse failure on one such file must not crash the whole scan
    — return an empty dict and let the caller decide whether the absence
    of expected keys is an actionable error.

    The failure is *not* silent, though: ``load_toml`` records the unreadable /
    unparseable file as an analysis gap on the active read-diagnostics sink
    (surfaced on stderr and failing ``--strict``), because a lockfile we
    couldn't read is a set of dependencies we couldn't vouch for. The empty
    dict here only keeps the parse loop from crashing.
    """
    return load_toml(path) or {}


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
    """Compute per-package group + direct_ancestors via reverse-BFS from each root set.

    A package is PROD if reachable from any prod root, else DEV if reachable
    from any dev root, else absent (orphan).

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
    # Roots themselves are reachable from themselves; record them too.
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


_Entry = tuple[str, tuple[str, ...]]  # (canonical name, requested extras)

# What a gap names when a ``[[package]]`` entry, or a field inside one, is not
# the type the lockfile format defines.
_PACKAGE_ENTRY = "an entry of package"


def _entries(path: Path, field: object) -> list[_Entry]:
    """Parse a uv.lock dependency list such as ``[{ name = "django", extra = ["argon2"] }]``.

    The requirements in the ``[manifest]`` table spell the key ``extras``. An
    absent field is an empty list. A value of a type the format does not
    define is recorded as a gap and read as absent: a field that is not a
    list is empty, an entry without a string ``name`` is no edge, and an
    ``extra`` that is not a list of strings keeps only the strings.
    """
    if field is None:
        return []
    if not isinstance(field, list):
        record_unexpected_type(path, _PACKAGE_ENTRY)
        return []
    out: list[_Entry] = []
    for raw in field:
        if not isinstance(raw, dict):
            record_unexpected_type(path, _PACKAGE_ENTRY)
            continue
        entry = cast("dict[str, Any]", raw)
        name = typed_field(path, entry, "name", str, _PACKAGE_ENTRY)
        if name is None:
            continue
        key = "extra" if "extra" in entry else "extras"
        extras = typed_field(path, entry, key, list, _PACKAGE_ENTRY) or []
        if not all(isinstance(e, str) for e in extras):
            record_unexpected_type(path, _PACKAGE_ENTRY)
        out.append((_canon_name(name), tuple(e for e in extras if isinstance(e, str))))
    return out


def _entries_by_key(path: Path, table: dict[str, Any], key: str) -> dict[str, list[_Entry]]:
    """``_entries`` for each key of a package's extras or dependency-groups table."""
    field = typed_field(path, table, key, dict, _PACKAGE_ENTRY) or {}
    return {name: _entries(path, value) for name, value in field.items()}


def _own_lists(path: Path, scan_root: Path, place: str) -> dict[ListKey, DeclaredList]:
    """The extras and groups the project's own package at ``place`` declares.

    ``place`` is its directory as uv.lock writes it, relative to the lockfile
    ``path``. Empty when no pyproject.toml that the scan reads is there, or
    when it cannot be read.
    """
    if path_origin(place, path.parent, scan_root) is not None:
        return {}
    root = scan_root.resolve()
    try:
        manifest = followed_inside(path.parent.resolve() / place / "pyproject.toml", root)
    except OSError:
        return {}
    if manifest is None or not manifest.is_file():
        return {}
    # Spelled as the directory walk spells it: a gap in it is reported once.
    manifest = scan_root / manifest.relative_to(root)
    return declared_lists(manifest, load_toml(manifest) or {})


def _own_roots(
    dependencies: list[_Entry],
    extras: dict[str, list[_Entry]],
    groups: dict[str, list[_Entry]],
    declared: dict[ListKey, DeclaredList],
) -> tuple[set[str], set[str]]:
    """The names one of the project's own packages requires: ``(prod, dev)``.

    An extra and a dependency group count as discovery counts them: by their
    name, and a group also when a development one includes it. The lock lists
    each in full, with what it includes, and does not say what that is. A
    requirement counts for the lists that hold it themselves: a group ``all``
    that includes ``dev`` does not make what ``dev`` requires production.

    ``declared`` is what the package's pyproject.toml says each list holds.
    For a list that is not in it, inclusion is inferred from the lists with a
    development name: it includes the ones whose requirements it holds all
    of, and a group is included in the ones that hold all of its own. What no
    included list accounts for counts for the list it is in.
    """
    held: dict[ListKey, set[str]] = {}
    for kind, lists in ((EXTRA, extras), (GROUP, groups)):
        for name, entries in lists.items():
            held.setdefault((kind, _canon_name(name)), set()).update(n for n, _ in entries)
    named = {key: names for key, names in held.items() if group_for(key[1]) == DependencyGroup.DEV}

    dev = set(named)
    pending = [key for key in named if key[0] == GROUP]
    while pending:
        key = pending.pop()
        included: set[ListKey] = set()
        if key in declared:
            included = {other for other in declared[key].includes if other[0] == GROUP}
        elif key in named:
            included = {k for k, names in held.items() if k[0] == GROUP and names <= named[key]}
        pending += included - dev
        dev |= included

    prod = {name for name, _ in dependencies}
    for key, names in held.items():
        if key in dev:
            continue
        listed: set[str] = set()
        if key in declared:
            listed, includes = declared[key]
        else:
            kinds = {EXTRA, key[0]}
            includes = {k for k, required in named.items() if k[0] in kinds and required <= names}
        accounted = set().union(*(names & held[other] for other in includes if other in held))
        prod |= names - (accounted - listed)
    in_dev = set().union(*(names for key, names in held.items() if key in dev))
    # Production lists that include each other account for nothing.
    prod |= set().union(*held.values()) - in_dev
    return prod, in_dev - prod


def _behind_extras(required: list[_Entry], extras: dict[tuple[str, str], list[_Entry]]) -> set[str]:
    """The names behind the extras that ``required`` asks for, and those that these ask for.

    ``required`` is what the project's own packages require in production,
    and ``extras`` what each of their extras does, by the package and its own
    name. An extra that one package requires of another (``app[test]``) is
    production, whatever it is called.
    """
    names: set[str] = set()
    seen: set[tuple[str, str]] = set()
    pending = [*required]
    while pending:
        package, asked = pending.pop()
        for key in {(package, extra) for extra in asked} - seen:
            seen.add(key)
            entries = extras.get(key, [])
            names.update(name for name, _ in entries)
            pending += entries
    return names


def _first_hash(path: Path, pkg: dict[str, Any]) -> str:
    """The hash uv.lock records for a package's one artifact, ``""`` when it records none."""
    sdist = typed_field(path, pkg, "sdist", dict, _PACKAGE_ENTRY) or {}
    wheels = typed_field(path, pkg, "wheels", list, _PACKAGE_ENTRY) or []
    for artifact in (sdist, *wheels):
        digest = artifact.get("hash") if isinstance(artifact, dict) else None
        if isinstance(digest, str) and digest:
            return digest
    return ""


# The keys of a uv.lock source that hold the directory of an own package.
_OWN_PLACES = ("virtual", "path", "directory", "editable")


def locked_projects(path: Path, scan_root: Path) -> set[str]:
    """The directories of the packages whose own requirements a uv.lock or poetry.lock records.

    Each is written relative to ``scan_root``. A path in a lockfile is
    compared by its text: nothing on this machine is looked up.
    """
    places: list[object] = []
    for pkg in typed_field(path, _load_toml(path), "package", list) or []:
        source = pkg.get("source") if isinstance(pkg, dict) else None
        if isinstance(source, dict):
            keys = ["url"] if source.get("type") == "directory" else _OWN_PLACES
            places += [source.get(key) for key in keys]
    directory = path.parent.relative_to(scan_root).as_posix()
    return {
        posixpath.normpath(posixpath.join(directory, place.replace("\\", "/")))
        for place in places
        if isinstance(place, str)
    }


def _uv_source_origin(
    path: Path, pkg: dict[str, Any], source: dict[str, Any], scan_root: Path
) -> str | None:
    """Origin of a uv.lock ``[[package]]``, from its ``source`` table.

    Empty for ``registry`` (PyPI or an alternate index) and for a package
    with no source table. ``git`` is the repository plus the commit uv
    writes as the URL fragment; ``url`` the URL plus the artifact's hash;
    ``path`` / ``directory`` / ``editable`` a path, ``None`` for one that
    the scan reads. ``virtual`` is always the project itself.
    """
    if "virtual" in source:
        return None
    for key in ("git", "url", "path", "directory", "editable"):
        if key not in source:
            continue
        value = typed_field(path, source, key, str, _PACKAGE_ENTRY)
        if not value:
            return UNRECORDED
        if key == "git":
            location, _, commit = value.partition("#")
            return git_origin(location, commit)
        if key == "url":
            return url_origin(value, _first_hash(path, pkg))
        return path_origin(value, path.parent, scan_root)
    return ""


def parse_uv_lock(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse a `uv.lock` file into a flat dependency list.

    uv.lock encodes parent → child edges as
    `dependencies = [{ name = "..." }, ...]` per `[[package]]` block, plus
    `[package.optional-dependencies]` for the children behind each extra; we
    harvest those (the latter only for extras requested somewhere in the
    lock), then run reverse-BFS from prod and dev root sets to determine each
    package's group and direct ancestors. Packages reachable from neither root
    set are dropped (orphans / stale).

    A package whose ``source`` is ``git``, ``url``, or a path outside
    ``scan_root`` is a row with an origin, at the version the lock records
    for it. The project itself and its own packages (``virtual``, and an
    ``editable`` / ``directory`` / ``path`` that the scan reads) are not
    rows: what each requires joins the root sets (:func:`_own_roots`), and so
    do the dependency groups of a workspace root that is no package, which
    the lock keeps in its ``[manifest]`` table.

    uv writes one entry for each source of a package, at one version or
    several. Each source is a row, and the package's edges are those of all
    its entries.
    """
    scan_root = scan_root or path.parent
    prod_root_names = {_canon_name(n) for n in prod_root_names}
    dev_root_names = {_canon_name(n) for n in dev_root_names}
    data = _load_toml(path)
    check_lockfile_version(path, data.get("version"), _UV_LOCK_VERSIONS)
    packages = typed_field(path, data, "package", list) or []

    raw_pkgs: list[tuple[str, str, str]] = []  # (name, version, origin)
    name_case: dict[str, str] = {}
    edges: dict[str, set[str]] = {}
    optional: dict[str, dict[str, list[_Entry]]] = {}  # package → extra → entries
    requested: list[tuple[str, str]] = []  # (package, extra) pairs the lock installs
    seen: set[tuple[str, str, str]] = set()
    own_packages = 0
    manifest = typed_field(path, data, "manifest", dict) or {}
    manifest_groups = _entries_by_key(path, manifest, "dependency-groups")
    own_lists = cache(partial(_own_lists, path, scan_root))
    own_roots = [_own_roots([], {}, manifest_groups, own_lists(".") if manifest_groups else {})]
    own_required: list[_Entry] = []
    behind_own: dict[tuple[str, str], list[_Entry]] = {}  # (package, extra) → entries
    requested += [
        (child, extra)
        for entries in manifest_groups.values()
        for child, extras in entries
        for extra in extras
    ]
    for raw in packages:
        if not isinstance(raw, dict):
            record_unexpected_type(path, _PACKAGE_ENTRY)
            continue
        pkg = cast("dict[str, Any]", raw)
        entries = _entries(path, pkg.get("dependencies"))

        # uv.lock includes the project being scanned as a [[package]] entry
        # itself: source = { editable = "." } for an installable project,
        # source = { virtual = "." } for a non-package project, and the same
        # with the member's path for workspace members. They are not external
        # deps to license-check, but their dependency tables (including extras
        # and dependency groups) say which extras of their deps get installed.
        source = typed_field(path, pkg, "source", dict, _PACKAGE_ENTRY) or {}
        origin = _uv_source_origin(path, pkg, source, scan_root)
        if origin is None:
            own_extras = _entries_by_key(path, pkg, "optional-dependencies")
            own_groups = _entries_by_key(path, pkg, "dev-dependencies")
            place = next((source[key] for key in _OWN_PLACES if key in source), None)
            declared = own_lists(place) if isinstance(place, str) else {}
            own_roots.append(_own_roots(entries, own_extras, own_groups, declared))
            own_required += entries
            own_name = _canon_name(typed_field(path, pkg, "name", str, _PACKAGE_ENTRY) or "")
            for extra, extra_entries in own_extras.items():
                behind_own.setdefault((own_name, extra), []).extend(extra_entries)
            for group_entries in (*own_extras.values(), *own_groups.values()):
                entries += group_entries
            requested += [(child, extra) for child, extras in entries for extra in extras]
            own_packages += 1
            continue

        name = typed_field(path, pkg, "name", str, _PACKAGE_ENTRY)
        version = typed_field(path, pkg, "version", str, _PACKAGE_ENTRY)
        # A package that is not a registry release can have no version (a
        # local project with a dynamic one); a registry package always has.
        if name is None or (version is None and not origin):
            continue
        version = version or ""

        normalized = _canon_name(name)
        requested += [(child, extra) for child, extras in entries for extra in extras]
        for extra, extra_entries in _entries_by_key(path, pkg, "optional-dependencies").items():
            optional.setdefault(normalized, {}).setdefault(extra, []).extend(extra_entries)

        name_case[normalized] = name
        edges.setdefault(normalized, set()).update(child for child, _ in entries)
        if (normalized, version, origin) not in seen:
            seen.add((normalized, version, origin))
            raw_pkgs.append((name, version, origin))
    record_unread_entries(path, len(packages), len(raw_pkgs) + own_packages)

    # Follow each requested extra into the package's optional dependencies,
    # which can request further extras of their own.
    expanded: set[tuple[str, str]] = set()
    while requested:
        package, extra = requested.pop()
        if (package, extra) in expanded:
            continue
        expanded.add((package, extra))
        for child, extras in optional.get(package, {}).get(extra, []):
            edges.setdefault(package, set()).add(child)
            requested += [(child, e) for e in extras]

    for own_prod, own_dev in own_roots:
        prod_root_names |= own_prod
        dev_root_names |= own_dev
    prod_root_names |= _behind_extras(own_required, behind_own)
    group_by_name, ancestors_by_name = _attribute(
        edges, name_case, prod_root_names, dev_root_names, include_dev
    )

    out: list[Dependency] = []
    for name, version, origin in raw_pkgs:
        normalized = _canon_name(name)
        group = group_by_name.get(normalized)
        if group is None:
            continue  # orphan: not reachable from any root
        if group == DependencyGroup.DEV and not include_dev:
            continue
        is_root = normalized in prod_root_names or normalized in dev_root_names
        out.append(
            Dependency(
                name=name,
                version_constraint=f"=={version}" if version else "",
                ecosystem=Ecosystem.PYTHON,
                group=group,
                depth=0 if is_root else 1,
                direct_ancestors=() if is_root else ancestors_by_name.get(normalized, ()),
                origin=origin,
            )
        )
    return out


def _poetry_source_origin(path: Path, pkg: dict[str, Any], scan_root: Path) -> str | None:
    """Origin of a poetry.lock ``[[package]]``, from its ``[package.source]`` table.

    Empty for a package with no source table and for ``legacy`` (an alternate
    index). ``git`` is the repository plus ``resolved_reference`` (the locked
    commit), or ``reference`` when no commit is recorded. ``url`` is the URL
    plus the hash of the package's one file. ``directory`` and ``file`` are a
    path, ``None`` when the scan reads it. Any other type is not a
    registry and records only its URL.
    """
    source = typed_field(path, pkg, "source", dict, _PACKAGE_ENTRY) or {}
    kind = source.get("type")
    if kind is None or kind == "legacy":
        return ""
    url = typed_field(path, source, "url", str, _PACKAGE_ENTRY) or ""
    if not url:
        return UNRECORDED
    if kind == "git":
        revision = source.get("resolved_reference") or source.get("reference")
        return git_origin(url, revision if isinstance(revision, str) else "")
    if kind in ("directory", "file"):
        return path_origin(url, path.parent, scan_root)
    files = typed_field(path, pkg, "files", list, _PACKAGE_ENTRY) or []
    digest = files[0].get("hash") if len(files) == 1 and isinstance(files[0], dict) else None
    return url_origin(url, digest if isinstance(digest, str) else "")


def _is_optional(spec: object) -> bool:
    """Whether a poetry.lock dependency is one an extra adds, in every environment it names."""
    tables = spec if isinstance(spec, list) else [spec]
    return all(isinstance(table, dict) and table.get("optional") is True for table in tables)


def parse_poetry_lock(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse a `poetry.lock` file into a flat dependency list.

    Edges come from each `[[package]]`'s `[package.dependencies]` table whose
    keys are dep names; we union those into the edge graph and reverse-BFS
    from each root set to determine group + direct ancestors.

    poetry.lock entries also carry a per-package `category = "main"|"dev"`
    field, but we let reachability be authoritative — a dep marked
    `category = "main"` that's only reachable from a dev root still gets
    classified DEV (it's how it actually reaches the install graph).

    A package whose ``[package.source]`` is ``git``, ``url``, or a
    ``directory`` / ``file`` outside ``scan_root`` is a row with an origin.
    One that the scan reads stays in the edge graph and is not a row, and
    what it requires joins the prod roots: the project declares it, whether
    or not discovery could read where. Entries that differ only in their
    source are a row each.
    """
    scan_root = scan_root or path.parent
    prod_root_names = {_canon_name(n) for n in prod_root_names}
    dev_root_names = {_canon_name(n) for n in dev_root_names}
    data = _load_toml(path)
    metadata = typed_field(path, data, "metadata", dict) or {}
    check_lockfile_version(path, metadata.get("lock-version"), _POETRY_LOCK_VERSIONS)
    packages = typed_field(path, data, "package", list) or []

    raw_pkgs: list[tuple[str, str, str | None]] = []  # (name, version, origin)
    name_case: dict[str, str] = {}
    edges: dict[str, set[str]] = {}
    seen: set[tuple[str, str, str | None]] = set()
    for raw in packages:
        if not isinstance(raw, dict):
            record_unexpected_type(path, _PACKAGE_ENTRY)
            continue
        pkg = cast("dict[str, Any]", raw)
        name = typed_field(path, pkg, "name", str, _PACKAGE_ENTRY)
        version = typed_field(path, pkg, "version", str, _PACKAGE_ENTRY)
        if name is None or version is None:
            continue

        normalized = _canon_name(name)
        deps_field = typed_field(path, pkg, "dependencies", dict, _PACKAGE_ENTRY) or {}
        # tomllib guarantees string keys, so no per-key isinstance check.
        children = [_canon_name(k) for k in deps_field]

        name_case[normalized] = name
        edges.setdefault(normalized, set()).update(children)
        origin = _poetry_source_origin(path, pkg, scan_root)
        if origin is None:
            prod_root_names |= {
                _canon_name(child) for child, spec in deps_field.items() if not _is_optional(spec)
            }
        if (normalized, version, origin) not in seen:
            seen.add((normalized, version, origin))
            raw_pkgs.append((name, version, origin))
    record_unread_entries(path, len(packages), len(raw_pkgs))

    group_by_name, ancestors_by_name = _attribute(
        edges, name_case, prod_root_names, dev_root_names, include_dev
    )

    out: list[Dependency] = []
    for name, version, origin in raw_pkgs:
        normalized = _canon_name(name)
        group = group_by_name.get(normalized)
        if group is None or origin is None:
            continue
        if group == DependencyGroup.DEV and not include_dev:
            continue
        is_root = normalized in prod_root_names or normalized in dev_root_names
        out.append(
            Dependency(
                name=name,
                version_constraint=f"=={version}",
                ecosystem=Ecosystem.PYTHON,
                group=group,
                depth=0 if is_root else 1,
                direct_ancestors=() if is_root else ancestors_by_name.get(normalized, ()),
                origin=origin,
            )
        )
    return out


_PIPFILE_LOCK_GROUPS = {"default": DependencyGroup.PROD, "develop": DependencyGroup.DEV}


def parse_pipfile_lock(
    path: Path,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse a ``Pipfile.lock`` (Pipenv) into a flat dep list.

    Pipfile.lock is JSON with a top-level section for each list of the
    Pipfile — ``default`` (PROD), ``develop`` (DEV), and one with the name of
    each package category — beside ``_meta``. Each entry's ``version`` field
    is already in PEP 440 specifier form (``"==2.31.0"``) — used as-is.

    Unlike uv.lock / poetry.lock, Pipfile.lock entries don't list their
    own dependencies, so there's no edge graph to BFS over. Group comes
    straight from the section; transitives get ``direct_ancestors = ()``
    because the lockfile doesn't tell us which root pulled them in.
    Direct deps (matched against ``prod_root_names`` / ``dev_root_names``)
    are still depth=0; everything else is depth=1.

    An entry with ``git`` (and its ``ref``, the locked commit), ``path``, or
    ``file`` is not a PyPI release: it is a row with an origin, at the
    version the entry records, if any. One whose path is inside
    ``scan_root`` is the project's own code and is not a row.
    """
    scan_root = scan_root or path.parent
    prod_root_names = {_canon_name(n) for n in prod_root_names}
    dev_root_names = {_canon_name(n) for n in dev_root_names}
    data = root_table(path, load_json(path))
    if data is None:
        return []
    lock_meta = typed_field(path, data, "_meta", dict, '"_meta"') or {}
    check_lockfile_version(path, lock_meta.get("pipfile-spec"), _PIPFILE_LOCK_VERSIONS)

    out: list[Dependency] = []
    total = read = 0
    # Every section is read whatever ``include_dev`` is, so a malformed
    # ``develop`` section is on record in either mode; only its rows are gated.
    for section in data:
        if section == "_meta":
            continue
        group = _PIPFILE_LOCK_GROUPS.get(section, group_for(section))
        table = f'"{section}"' if section in _PIPFILE_LOCK_GROUPS else "a package category"
        entry_of = f"an entry of {table}"
        entries = typed_field(path, data, section, dict, table) or {}
        total += len(entries)
        for name, raw in entries.items():
            if not isinstance(raw, dict):
                record_unexpected_type(path, entry_of)
                continue
            meta = cast("dict[str, Any]", raw)
            origin = source_table_origin(path, meta, entry_of, path.parent, scan_root)
            if origin is None:
                read += 1
                continue
            version = typed_field(path, meta, "version", str, entry_of) or ""
            if not version and not origin:
                continue
            read += 1
            if group == DependencyGroup.DEV and not include_dev:
                continue
            normalized = _canon_name(name)
            is_root = normalized in prod_root_names or normalized in dev_root_names
            out.append(
                Dependency(
                    name=name,
                    version_constraint=version,
                    ecosystem=Ecosystem.PYTHON,
                    group=group,
                    depth=0 if is_root else 1,
                    direct_ancestors=(),
                    origin=origin,
                )
            )
    record_unread_entries(path, total, read)
    return out
