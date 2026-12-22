"""Discover PHP dependencies from composer.json files.

composer.json carries production deps under ``require`` and development deps
under ``require-dev``. Both maps are ``{vendor/package: version-constraint}``.

Platform pseudo-packages (``php``, ``php-64bit``, ``ext-*``, ``lib-*``,
``hhvm``, ``composer-plugin-api``, …) are filtered out — they aren't published
artifacts on Packagist (any HTTP fetch would 404), they're the runtime / engine
the project requires. They are recognized by having no ``/``: an installable
package is always ``vendor/package``, so a vendor that merely starts with
``php-`` / ``ext-`` / ``lib-`` is a real package.

``replace`` and ``provides`` are out of scope for the initial PHP ecosystem
landing — a small fraction of real projects fulfill another package via
``replace`` (e.g. shim packages for deprecated names). The lockfile-first
resolver path masks the most common cases because composer.lock records the
real replacement; manifest-only mode may emit a phantom dep that resolves
UNKNOWN until the package is reviewed away.

``repositories`` says where a package comes from when that is not Packagist.
What composer.json alone lets us determine:

* a ``package`` repository defines a package inline, with its ``source`` or
  ``dist``: a requirement of that name is not a Packagist package and is
  emitted with that origin;
* a ``path`` repository that the scan reads holds the project's own
  packages: a requirement that names one (by the ``name`` of a composer.json
  found there) is not a dependency.

What it does not: which requirements a ``vcs`` repository, an ``artifact``
repository, or a ``path`` repository that the scan does not read, provides.
Composer learns that by reading the repository. Those names are looked up on
Packagist unless a composer.lock says where each package came from, so a
composer.json that declares such a repository and requires a registry
package is recorded as a gap when no composer.lock is read for it. A
``composer`` repository is another registry: its packages are looked up on
Packagist by name.
"""

from __future__ import annotations

import os
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from licenseal.discovery._origin import path_origin
from licenseal.discovery._read import (
    load_json,
    record_unexpected_type,
    record_unmapped_repositories,
    root_table,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.php._repositories import (
    VCS_REPOSITORY_TYPES,
    composer_map,
    composer_repositories,
    inline_package_origins,
    package_key,
    repository_url,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem


def _license_field_to_raw(value: object) -> str:
    """Normalize composer's license field shape into a single raw string.

    composer schema accepts either a single string (``"MIT"``) or an array
    of strings (``["MIT", "Apache-2.0"]``). Per the Composer documentation
    the array form expresses *disjunctive* licensing — the consumer may
    choose either license — so we join with ``OR`` to preserve that intent
    when the value flows through :func:`analysis.spdx.normalize_license`.
    Empty / non-string entries are dropped; bare-string passes through.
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


def _own_path_packages(
    manifest: Path, repositories: list[tuple[str, dict[str, Any]]], names_by_dir: dict[Path, str]
) -> set[str]:
    """Lowercased names of the in-tree packages the ``path`` repositories hold.

    ``names_by_dir`` maps the directory of each composer.json in the scanned
    tree to the name it declares. A ``path`` repository URL is relative to
    the directory of ``manifest`` and may hold ``*`` wildcards
    (``packages/*``).
    """
    patterns = [
        repository_url(manifest, repository).replace("\\", "/").removeprefix("./").rstrip("/")
        for kind, repository in repositories
        if kind == "path"
    ]
    own: set[str] = set()
    for directory, name in names_by_dir.items():
        relative = Path(os.path.relpath(directory, manifest.parent)).as_posix()
        if any(fnmatchcase(relative, pattern) for pattern in patterns):
            own.add(package_key(name))
    return own


# A character that starts the wildcard part of a ``path`` repository URL.
_GLOB_CHARS = frozenset("*?[{")


def _unmapped_repository_kinds(
    manifest: Path, repositories: list[tuple[str, dict[str, Any]]], scan_root: Path
) -> list[str]:
    """Types of the repositories whose packages composer.json does not name.

    A version-control repository and an ``artifact`` repository (a directory
    of archives) say nothing about what they hold. A ``path`` repository
    does not either, but the scan reads the composer.json files of one it
    walks; it counts here when the scan does not read the directory its URL
    names, taken up to the first wildcard segment (``packages/*``). Each
    type is listed once, in declaration order.
    """
    kinds: list[str] = []
    for kind, repository in repositories:
        if kind == "path":
            literal: list[str] = []
            for segment in repository_url(manifest, repository).replace("\\", "/").split("/"):
                if not _GLOB_CHARS.isdisjoint(segment):
                    break
                literal.append(segment)
            if path_origin("/".join(literal), manifest.parent, scan_root) is None:
                continue
        elif kind not in VCS_REPOSITORY_TYPES and kind != "artifact":
            continue
        if kind not in kinds:
            kinds.append(kind)
    return kinds


def _parse_composer_json(
    filepath: Path,
    data: dict[str, Any],
    source: str,
    scan_root: Path,
    names_by_dir: dict[Path, str],
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], int]:
    """Parse a single composer.json document into direct Dependencies.

    A section that is not a map, and a constraint that is not a string, are
    recorded as gaps and read as absent: the section declares nothing, the
    package is unconstrained. The other section is still read.

    Returns ``(deps, filtered)``. A requirement on a package that a
    ``package`` repository of this file defines carries that origin. One on
    a package of the scanned tree, held by a ``path`` repository of this
    file, is the project's own code: it is counted in ``filtered`` and not
    returned.

    A gap is recorded when the file requires a registry package, declares a
    repository whose packages it does not name, and no composer.lock is read
    for it: none beside it, or ``lockfiles_read`` is false.
    """
    deps: list[Dependency] = []
    filtered = 0
    repositories = composer_repositories(filepath, data)
    inline = inline_package_origins(filepath, repositories, scan_root)
    own = _own_path_packages(filepath, repositories, names_by_dir)

    for field_name, group in (
        ("require", DependencyGroup.PROD),
        ("require-dev", DependencyGroup.DEV),
    ):
        for name, spec in composer_map(filepath, data, field_name).items():
            # No ``/`` means a platform pseudo-package (or a malformed name),
            # never an installable ``vendor/package``.
            if "/" not in name:
                continue
            if not isinstance(spec, str):
                record_unexpected_type(filepath, f'an entry of "{field_name}"')
                spec = ""
            origin = inline.get(package_key(name), "")
            if package_key(name) in own or origin is None:
                filtered += 1
                continue
            deps.append(
                Dependency(
                    name=name,
                    version_constraint="" if origin else spec,
                    ecosystem=Ecosystem.PHP,
                    group=group,
                    source=source,
                    origin=origin,
                )
            )
    locked = lockfiles_read and (filepath.parent / "composer.lock").is_file()
    if not locked and any(not dep.origin for dep in deps):
        kinds = _unmapped_repository_kinds(filepath, repositories, scan_root)
        if kinds:
            record_unmapped_repositories(filepath, kinds, "composer.lock", "Packagist")
    return deps, filtered


def discover_composer_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], int]:
    """Discover all PHP dependencies from composer.json files in the tree.

    Returns ``(deps, filtered_count)``. The filter count is the number of
    requirements on a package of the scanned tree that a ``path`` repository
    of the requiring composer.json holds: the project's own code.

    ``lockfiles_read`` says whether the scan reads composer.lock files. A
    direct-only scan does not, and passes false: a composer.json whose
    repositories do not name their packages is then a gap whether or not a
    composer.lock lies beside it.
    """
    composer_files = walk_project_files(project_path, "composer.json", exclude_paths=exclude_paths)
    parsed = [
        (cj, data) for cj in composer_files if (data := root_table(cj, load_json(cj))) is not None
    ]
    names_by_dir = {
        cj.parent: data["name"] for cj, data in parsed if isinstance(data.get("name"), str)
    }
    deps: list[Dependency] = []
    filtered = 0
    for cj, data in parsed:
        source = cj.relative_to(project_path).as_posix()
        file_deps, file_filtered = _parse_composer_json(
            cj, data, source, project_path, names_by_dir, lockfiles_read
        )
        deps.extend(file_deps)
        filtered += file_filtered
    return deps, filtered


def detect_project_license_composer_json(composer_json: Path) -> str:
    """Return the license one ``composer.json`` declares for its package, or ``""``.

    Array values are joined with ``OR`` per Composer's disjunctive-array
    convention; a downstream normalizer maps that through SPDX
    canonicalization.
    """
    data = root_table(composer_json, load_json(composer_json))
    if data is None:
        return ""
    return _license_field_to_raw(data.get("license", ""))
