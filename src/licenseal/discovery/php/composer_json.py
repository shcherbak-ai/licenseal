"""Discover PHP dependencies from composer.json files.

composer.json carries production deps under ``require`` and development deps
under ``require-dev``. Both maps are ``{vendor/package: version-constraint}``.

Platform pseudo-packages (``php``, ``php-64bit``, ``ext-*``, ``lib-*``,
``hhvm``, ``composer-plugin-api``, …) are filtered out — they aren't published
artifacts on Packagist (any HTTP fetch would 404), they're the runtime / engine
the project requires. They are recognized by having no ``/``: an installable
package is always ``vendor/package``, so a vendor that merely starts with
``php-`` / ``ext-`` / ``lib-`` is a real package.

``replace`` and ``provide`` are followed in a composer.lock, whose entries say
which package stands in for which name. Without one, a requirement on such a
name is looked up on Packagist like any other.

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
package, itself or through a package that a ``path`` repository of it holds,
is recorded as a gap when no composer.lock is read for it. A ``composer``
repository is another registry: its packages are looked up on Packagist by
name.
"""

from __future__ import annotations

import itertools
import os
import posixpath
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from licenseal.discovery._origin import path_origin
from licenseal.discovery._read import (
    load_json,
    record_unexpected_type,
    record_unfollowed_reference,
    record_unmapped_repositories,
    root_table,
    typed_field,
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
from licenseal.discovery.php.lockfiles import read_locked_origins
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


# Longest ``path`` repository URL whose braces are expanded, and the most
# patterns one may expand to. A real one is far below both; a few dozen braces
# are enough to exhaust the memory.
_MAX_URL_LENGTH = 4096
_MAX_PATTERNS = 256

# The innermost braces of a pattern: ``{core,api}``.
_BRACES_RE = re.compile(r"\{([^{}]+)\}")


def _path_patterns(manifest: Path, url: str) -> list[str]:
    """The patterns a ``path`` repository URL stands for, with its braces expanded.

    Composer hands the URL to ``glob()``, which reads ``*``, ``?``, ``[...]``,
    and ``{a,b}``.
    """
    pending = [url.replace("\\", "/")] if url else []
    patterns: list[str] = []
    while pending:
        pattern = pending.pop()
        braces = _BRACES_RE.search(pattern)
        if braces is None:
            patterns.append(pattern)
            continue
        choices = braces.group(1).split(",")
        if (
            len(url) > _MAX_URL_LENGTH
            or len(pending) + len(patterns) + len(choices) > _MAX_PATTERNS
        ):
            record_unfollowed_reference(manifest, url, "stands for too many paths")
            return []
        pending.extend(
            pattern[: braces.start()] + choice + pattern[braces.end() :] for choice in choices
        )
    return patterns


def _is_match(directory: str, pattern: str) -> bool:
    """Whether ``glob()`` finds ``directory`` for ``pattern``, both from one place.

    A wildcard stands for a part of one path segment: it matches no ``/``,
    and no dot at the start of a name.
    """
    names, wanted = directory.split("/"), pattern.split("/")
    return len(names) == len(wanted) and all(
        fnmatchcase(name, part) and (part.startswith(".") or not name.startswith("."))
        for name, part in zip(names, wanted, strict=True)
    )


# A character that starts the wildcard part of a pattern.
_GLOB_CHARS = frozenset("*?[")


def _is_read(manifest: Path, pattern: str, scan_root: Path) -> bool:
    """Whether the scan reads the directory ``pattern`` names, up to its first wildcard segment."""
    literal = itertools.takewhile(_GLOB_CHARS.isdisjoint, pattern.split("/"))
    return path_origin("/".join(literal), manifest.parent, scan_root) is None


def _directory(manifest: Path, project_path: Path) -> str:
    """The directory of a manifest, relative to the scanned directory."""
    return manifest.parent.relative_to(project_path).as_posix()


@dataclass(frozen=True)
class _Sources:
    """What a composer.json, and the composer.lock beside it, say of where packages come from."""

    manifest: Path
    # Package key → origin of every package they locate: ``None`` for the
    # project's own, empty for a registry package.
    origins: dict[str, str | None]
    # The directories of the packages its ``path`` repositories hold, relative
    # to the scanned directory.
    holds: frozenset[str]
    # Types of the repositories that provide packages it does not name, each
    # once, in declaration order.
    unmapped: tuple[str, ...]


def _read_sources(
    manifest: Path,
    data: dict[str, Any],
    names_by_dir: dict[str, str],
    project_path: Path,
    lockfiles_read: bool,
) -> _Sources:
    """Read the ``repositories`` of a composer.json, and the composer.lock beside it.

    ``names_by_dir`` maps the directory of each composer.json in the scanned
    tree, relative to the scanned directory, to the name it declares: a
    ``path`` repository holds those its URL matches.

    A version-control repository and an ``artifact`` repository (a directory
    of archives) say nothing about what they hold, and neither does a
    ``path`` repository the scan does not read. A composer.lock says it for
    all of them.
    """
    repositories = composer_repositories(manifest, data)
    held: set[str] = set()
    unmapped: dict[str, None] = {}
    for kind, repository in repositories:
        if kind == "path":
            for pattern in _path_patterns(manifest, repository_url(manifest, repository)):
                located = posixpath.normpath(
                    posixpath.join(_directory(manifest, project_path), pattern)
                )
                held.update(d for d in names_by_dir if _is_match(d, located))
                if not _is_read(manifest, pattern, project_path):
                    unmapped[kind] = None
        elif kind in VCS_REPOSITORY_TYPES or kind == "artifact":
            unmapped[kind] = None

    origins: dict[str, str | None] = {}
    lockfile = manifest.parent / "composer.lock"
    if lockfiles_read and os.path.lexists(lockfile):
        origins.update(read_locked_origins(lockfile, project_path))
        unmapped.clear()
    origins.update(inline_package_origins(manifest, repositories, project_path))
    origins.update((package_key(names_by_dir[directory]), None) for directory in held)
    return _Sources(manifest, origins, frozenset(held), tuple(unmapped))


def discover_composer_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], int]:
    """Discover all PHP dependencies from composer.json files in the tree.

    Returns ``(deps, filtered_count)``. The filter count is the number of
    requirements on a package of the scanned tree that a ``path`` repository
    holds: the project's own code, which is not a dependency.

    Where a required package comes from is what the requiring composer.json
    and its composer.lock say (:class:`_Sources`). When they do not locate
    it, a composer.json that holds this one in a ``path`` repository does:
    Composer reads the repositories of the file it is run on only, so a
    package of a monorepo is installed from those of the root.

    A section that is not a map, and a constraint that is not a string, are
    recorded as gaps and read as absent: the section declares nothing, the
    package is unconstrained. The other section is still read.

    A gap is recorded on a composer.json that declares a repository whose
    packages it does not name, when one of the packages it was asked for may
    come from there.

    ``lockfiles_read`` says whether the scan reads composer.lock files. A
    direct-only scan does not, and passes false: a composer.json whose
    repositories do not name their packages is then a gap whether or not a
    composer.lock lies beside it.
    """
    parsed = [
        (manifest, data)
        for manifest in walk_project_files(
            project_path, "composer.json", exclude_paths=exclude_paths
        )
        if (data := root_table(manifest, load_json(manifest))) is not None
    ]
    names_by_dir = {
        _directory(manifest, project_path): name
        for manifest, data in parsed
        if (name := typed_field(manifest, data, "name", str, '"name"'))
    }
    sources = [
        _read_sources(manifest, data, names_by_dir, project_path, lockfiles_read)
        for manifest, data in parsed
    ]

    deps: list[Dependency] = []
    filtered = 0
    unanswered: set[Path] = set()
    for (manifest, data), own in zip(parsed, sources, strict=True):
        directory = _directory(manifest, project_path)
        consulted = [own, *(s for s in sources if s is not own and directory in s.holds)]
        for field_name, group in (
            ("require", DependencyGroup.PROD),
            ("require-dev", DependencyGroup.DEV),
        ):
            for name, spec in composer_map(manifest, data, field_name).items():
                # No ``/`` means a platform pseudo-package (or a malformed
                # name), never an installable ``vendor/package``.
                if "/" not in name:
                    continue
                if not isinstance(spec, str):
                    record_unexpected_type(manifest, f'an entry of "{field_name}"')
                    spec = ""
                key = package_key(name)
                located = [s.origins[key] for s in consulted if key in s.origins]
                origin = located[0] if located else ""
                if origin is None:
                    filtered += 1
                    continue
                if not located:
                    unanswered.update(s.manifest for s in consulted if s.unmapped)
                deps.append(
                    Dependency(
                        name=name,
                        version_constraint="" if origin else spec,
                        ecosystem=Ecosystem.PHP,
                        group=group,
                        source=manifest.relative_to(project_path).as_posix(),
                        origin=origin,
                    )
                )
    for source in sources:
        if source.manifest in unanswered:
            record_unmapped_repositories(
                source.manifest, list(source.unmapped), "composer.lock", "Packagist"
            )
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
