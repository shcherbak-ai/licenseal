"""R ``DESCRIPTION`` manifest parser.

A DESCRIPTION is a single DCF record. Direct dependencies live in five fields:
``Depends`` / ``Imports`` / ``LinkingTo`` (runtime / build → PROD) and
``Suggests`` / ``Enhances`` (optional / test / vignette → DEV). The project's
own license is the ``License:`` field; ``Package:`` names the package (used for
the multi-package workspace-internal filter).

Two R-specific filters apply: the ``R`` language pseudo-package
(``Depends: R (>= 4.1)``) and the base-priority packages bundled with R itself.
Neither is published to CRAN, so a registry lookup would 404. Recommended
packages (MASS, Matrix, lattice, …) *are* on CRAN and pass through.

The ``Remotes`` field says where a dependency is installed from when that is
not CRAN (``_remotes.py`` reads it). A dependency it names is emitted with an
``origin`` and is never looked up in the CRAN index; a ``local::`` path that
the scan reads is the project's own code and is not a dependency. An entry that
matches none of the dependencies is for a package that one of them requires
when a lockfile holds it, and is a gap and a row of its own otherwise.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from licenseal.discovery._origin import is_own_by_name, off_registry_names
from licenseal.discovery._read import decode_text, record_unread_declaration
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.r._dcf import parse_dcf, parse_package_list
from licenseal.discovery.r._remotes import read_remotes
from licenseal.discovery.r.packrat import find_packrat_lockfiles, parse_packrat_lock
from licenseal.discovery.r.renv_lock import find_renv_lockfiles, parse_renv_lock
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.R.identity

_PROD_FIELDS = ("Depends", "Imports", "LinkingTo")
_DEV_FIELDS = ("Suggests", "Enhances")

# Fields whose presence marks a DCF record as an R DESCRIPTION (rather than an
# unrelated file that happens to be named DESCRIPTION). Guards both dependency
# discovery and project-license detection against stray files.
_R_DESCRIPTION_MARKERS = (
    "Package",
    "Type",
    "Depends",
    "Imports",
    "Suggests",
    "LinkingTo",
    "Enhances",
)

# Base-priority packages bundled with R (``installed.packages(priority="base")``)
# plus the ``R`` language pseudo-package. None are published to CRAN, so they're
# filtered before any CRAN lookup. Compared case-insensitively for safety
# (R package names are case-sensitive, but no CRAN package collides with a base
# name under case folding).
_R_BASE_PACKAGES = frozenset(
    _key(name)
    for name in (
        "R",
        "base",
        "compiler",
        "datasets",
        "grDevices",
        "graphics",
        "grid",
        "methods",
        "parallel",
        "splines",
        "stats",
        "stats4",
        "tcltk",
        "tools",
        "translations",
        "utils",
    )
)


def is_base_package(name: str) -> bool:
    """True for the R language pseudo-package and base-priority packages.

    These ship with R and aren't published to CRAN, so discovery and the
    registry walker must skip them (they aren't in the CRAN PACKAGES index).
    """
    return _key(name) in _R_BASE_PACKAGES


def _is_r_description(record: dict[str, str]) -> bool:
    return any(marker in record for marker in _R_DESCRIPTION_MARKERS)


def _locked_packages(
    project_path: Path, exclude_paths: frozenset[Path]
) -> frozenset[tuple[str, str]]:
    """The identity key and the origin of each package that the R lockfiles hold."""
    return frozenset(
        (dep.identity, dep.origin)
        for find, parse in (
            (find_renv_lockfiles, parse_renv_lock),
            (find_packrat_lockfiles, parse_packrat_lock),
        )
        for lock in find(project_path, exclude_paths=exclude_paths)
        for dep in parse(
            lock,
            direct_names=set(),
            dev_direct_names=set(),
            include_dev=True,
            scan_root=project_path,
        )
    )


def _parse_description_deps(
    record: dict[str, str],
    desc: Path,
    scan_root: Path,
    workspace_names: frozenset[str],
    locked: frozenset[tuple[str, str]],
) -> tuple[list[Dependency], int]:
    """Read the dependency fields of a DESCRIPTION record.

    Returns the dependencies and the number of those left out as packages of
    the tree. A dependency states its name and nothing about where the
    package is, so one that no remote names is taken for the package of the
    tree, and so is one that a remote places at a path that the scan reads.
    """
    source = desc.relative_to(scan_root).as_posix()
    declared: dict[tuple[str, DependencyGroup], tuple[str, str]] = {}
    for fields, group in (
        (_PROD_FIELDS, DependencyGroup.PROD),
        (_DEV_FIELDS, DependencyGroup.DEV),
    ):
        for field in fields:
            for name, constraint in parse_package_list(record.get(field, "")):
                if not is_base_package(name):
                    declared.setdefault((_key(name), group), (name, constraint))

    remotes = read_remotes(
        record.get("Remotes", ""),
        {key for key, _group in declared},
        desc.parent,
        scan_root,
        locked,
    )
    if not remotes.is_readable:
        record_unread_declaration(desc, "a `Remotes` entry that is not a package reference")
    out: list[Dependency] = []
    filtered = 0
    own = {_key(record.get("Package", "").strip())}
    for (key, group), (name, constraint) in declared.items():
        origin = remotes.origins.get(key, "")
        is_unsourced = key not in remotes.origins and key in workspace_names
        if (
            origin is None
            or is_unsourced
            or is_own_by_name(key, origin, workspace_names, labels=True)
        ):
            filtered += key in workspace_names
            own.add(key)
            continue
        out.append(
            Dependency(
                name=name,
                version_constraint="" if origin else constraint,
                ecosystem=Ecosystem.R,
                group=group,
                source=source,
                origin=origin,
            )
        )
    for name, origin in remotes.unmatched:
        # One of the dependencies above may be this one, under a name that
        # only the repository states.
        record_unread_declaration(desc, "a `Remotes` entry that cannot be matched to a dependency")
        if is_own_by_name(_key(name), origin, workspace_names, labels=True):
            filtered += 1
            own.add(_key(name))
            continue
        out.append(
            Dependency(
                name=name,
                version_constraint="",
                ecosystem=Ecosystem.R,
                group=DependencyGroup.PROD,
                source=source,
                origin=origin,
            )
        )
    names = off_registry_names(own, out)
    return [replace(dep, off_registry_names=names) for dep in out], filtered


def discover_description_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    workspace_names: frozenset[str] = frozenset(),
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], int]:
    """Discover direct deps from every ``DESCRIPTION`` in the tree.

    ``workspace_names`` is the lowercased set of in-tree package names; sibling
    references (multi-package R repos) are filtered before any registry lookup.
    The filter count is returned alongside. ``lockfiles_read`` says whether the
    scan reads R lockfiles.
    """
    out: list[Dependency] = []
    filtered = 0
    records_by_file: dict[Path, dict[str, str]] = {}
    for desc in walk_project_files(project_path, "DESCRIPTION", exclude_paths=exclude_paths):
        text = decode_text(desc)
        if text is None:
            continue
        records = parse_dcf(text)
        if records and _is_r_description(records[0]):
            records_by_file[desc] = records[0]
    has_remotes = any("Remotes" in record for record in records_by_file.values())
    locked = (
        _locked_packages(project_path, exclude_paths)
        if lockfiles_read and has_remotes
        else frozenset()
    )
    for desc, record in records_by_file.items():
        deps, own = _parse_description_deps(record, desc, project_path, workspace_names, locked)
        out.extend(deps)
        filtered += own
    return out, filtered


def collect_dev_direct_names(deps: list[Dependency]) -> set[str]:
    """Return the lowercased R dep names whose only declaration is dev.

    A dep declared PROD anywhere (``Imports``/``Depends``/``LinkingTo``)
    outranks a DEV (``Suggests``/``Enhances``) declaration. Used as the DEV-root
    set for reverse-BFS group propagation through the lockfile.
    """
    prod_names: set[str] = set()
    dev_names: set[str] = set()
    for dep in deps:
        if dep.ecosystem != Ecosystem.R:
            continue
        if dep.group == DependencyGroup.DEV:
            dev_names.add(dep.identity)
        else:
            prod_names.add(dep.identity)
    return dev_names - prod_names


def detect_project_license_description(description: Path) -> str:
    """Return the ``License:`` field of one R ``DESCRIPTION``, or ``""``.

    The value is returned as declared, in R's license grammar (``GPL (>= 2)``,
    ``MIT + file LICENSE``). ``analysis.spdx.normalize_r_license`` is what
    turns it into SPDX: the generic normalizer would mis-handle ``GPL-2``-style
    tokens.
    """
    text = decode_text(description)
    if text is None:
        return ""
    records = parse_dcf(text)
    if not records or not _is_r_description(records[0]):
        return ""
    return records[0].get("License", "").strip()


def workspace_r_names(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> frozenset[str]:
    """Return the lowercased set of in-tree DESCRIPTION ``Package:`` names.

    Used to filter sibling references in multi-package R repositories before
    any registry lookup.
    """
    names: set[str] = set()
    for desc in walk_project_files(project_path, "DESCRIPTION", exclude_paths=exclude_paths):
        text = decode_text(desc)
        if text is None:
            continue
        records = parse_dcf(text)
        if records and records[0].get("Package"):
            names.add(_key(records[0]["Package"].strip()))
    return frozenset(names)
