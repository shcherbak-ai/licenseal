"""Where a Composer document says its packages come from, shared by the two PHP parsers.

A composer.json names repositories, and an inline ``package`` definition there
has the ``source`` and ``dist`` tables of a composer.lock entry. Every value is
read with its type checked: one of a type Composer does not allow is recorded
as a gap on the file that holds it, and read as absent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

from licenseal.discovery._origin import UNRECORDED, git_origin, path_origin, url_origin
from licenseal.discovery._read import record_unexpected_type, typed_field
from licenseal.models import Ecosystem

# Key of a package name in the name sets and graphs of the PHP parsers (see
# ``Ecosystem.identity``).
package_key = Ecosystem.PHP.identity

# What a gap names when an entry of ``repositories``, or a field inside one,
# is not the type Composer defines.
_REPOSITORIES_ENTRY = 'an entry of "repositories"'

# Repository types that fetch a package from a version-control repository.
VCS_REPOSITORY_TYPES = frozenset(
    {
        "vcs",
        "git",
        "github",
        "gitlab",
        "bitbucket",
        "git-bitbucket",
        "forgejo",
        "hg",
        "svn",
        "fossil",
        "perforce",
    }
)
# The ``source.type`` values that are not git.
_OTHER_VCS = frozenset({"hg", "svn", "fossil"})


def composer_map(path: Path, table: dict[str, Any], key: str, what: str = "") -> dict[str, Any]:
    """Return the ``key`` map of a Composer document, empty when absent.

    PHP serialises an empty map as an empty array, so ``[]`` is an empty map
    here. Any other value that is not an object is recorded as a gap named
    ``what`` (the quoted key when omitted).
    """
    if table.get(key) == []:
        return {}
    return typed_field(path, table, key, dict, what or f'"{key}"') or {}


def composer_repositories(path: Path, data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """The ``(type, table)`` of each repository ``path`` declares, in its list or its map form.

    ``false`` in place of a table turns a default repository off, and a table
    with no ``type`` (``{"packagist.org": false}``) does the same.
    """
    declared = data.get("repositories")
    if isinstance(declared, dict):
        declared = list(declared.values())
    if declared is None:
        return []
    if not isinstance(declared, list):
        record_unexpected_type(path, '"repositories"')
        return []
    repositories: list[tuple[str, dict[str, Any]]] = []
    for entry in declared:
        if isinstance(entry, dict):
            table = cast("dict[str, Any]", entry)
            kind = typed_field(path, table, "type", str, _REPOSITORIES_ENTRY)
            if kind is not None:
                repositories.append((kind, table))
        elif entry is not None and entry is not False:
            record_unexpected_type(path, _REPOSITORIES_ENTRY)
    return repositories


def repository_url(path: Path, repository: dict[str, Any]) -> str:
    """The ``url`` of a repository that ``path`` declares, empty when it has none."""
    return typed_field(path, repository, "url", str, _REPOSITORIES_ENTRY) or ""


def package_origin(path: Path, package: dict[str, Any], scan_root: Path, what: str) -> str | None:
    """Origin of a Composer package definition, from its ``source`` or ``dist``.

    ``package`` is an entry of the composer.lock ``path``, or a definition of
    a ``package`` repository in the composer.json ``path``; ``what`` names it
    in a gap. ``source`` is the repository plus its ``reference`` (the locked
    commit in a lockfile). Without one, ``dist`` is a path (``None`` when the
    scan reads it) or a download URL plus its ``shasum``.
    """
    for key in ("source", "dist"):
        table = composer_map(path, package, key, what)
        url = typed_field(path, table, "url", str, what)
        if not url:
            continue
        kind = typed_field(path, table, "type", str, what)
        if kind == "path":
            return path_origin(url, path.parent, scan_root)
        if key == "dist":
            return url_origin(url, typed_field(path, table, "shasum", str, what) or "")
        reference = typed_field(path, table, "reference", str, what) or ""
        return git_origin(url, reference, vcs=kind if kind in _OTHER_VCS else "git")
    return UNRECORDED


def inline_package_origins(
    path: Path, repositories: list[tuple[str, dict[str, Any]]], scan_root: Path
) -> dict[str, str | None]:
    """Key → origin of each package a ``package`` repository of ``path`` defines."""
    origins: dict[str, str | None] = {}
    for kind, repository in repositories:
        if kind != "package":
            continue
        defined = repository.get("package")
        for package in defined if isinstance(defined, list) else [defined]:
            if not isinstance(package, dict):
                record_unexpected_type(path, _REPOSITORIES_ENTRY)
                continue
            table = cast("dict[str, Any]", package)
            name = typed_field(path, table, "name", str, _REPOSITORIES_ENTRY)
            if name is not None:
                origins.setdefault(
                    package_key(name), package_origin(path, table, scan_root, _REPOSITORIES_ENTRY)
                )
    return origins
