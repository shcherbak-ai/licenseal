"""Shared constants and helpers for Python dependency discovery.

A requirement on a registry release carries a version specifier. One that
points at a URL, a VCS repository, or a path does not come from PyPI: the
helpers here turn it into a dependency with an origin (see
:mod:`licenseal.discovery._origin`), or into nothing when the path is inside
the scanned directory, which makes it the project's own code.
"""

from __future__ import annotations

import re
import threading
import warnings
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

from packaging.requirements import Requirement

from licenseal.analysis.spdx import read_license_array, versions_stated_beside
from licenseal.discovery._origin import (
    UNRECORDED,
    git_origin,
    path_origin,
    url_origin,
    written_path,
)
from licenseal.discovery._read import (
    record_unexpected_type,
    record_unread_declaration,
    typed_field,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem, strip_url_credentials

# Everything ``Requirement(text)`` raises on text it cannot parse.
# ``InvalidRequirement`` is a ``ValueError``. The marker parser adds the rest:
# a quoted value is evaluated as a Python string literal, so one that is not a
# valid literal (a stray backslash, a line break) is a ``SyntaxError``, an
# embedded NUL a ``SyntaxError`` or ``ValueError`` depending on the
# interpreter, and parentheses nested too deeply a ``RecursionError``.
_REQUIREMENT_PARSE_ERRORS = (ValueError, SyntaxError, RecursionError)
# ``warnings.catch_warnings`` changes the filters of the whole process, and the
# registry walk parses requirements on several threads: two that overlapped
# could leave the filters of one in place for good.
_WARNING_FILTERS_LOCK = threading.Lock()

# pip's comment rule: ``#`` starts a comment at the start of a line or after
# whitespace. A ``#fragment`` glued to a URL (``...repo.git#egg=name``) is not
# a comment and survives.
_COMMENT_RE = re.compile(r"(?<!\S)#.*")
# A leading token that contains a path separator is a local wheel, archive, or
# directory path rather than a requirement. A ``scheme://`` URL is not a path.
# A backslash only counts when more of the token follows it.
_PATH_TOKEN_RE = re.compile(r"(?!\S*://)\S*(?:/|\\\S)")
# A requirement given as a bare URL: ``https://…/pkg.whl``, ``git+https://…``.
_URL_TOKEN_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*://|(?:git|hg|svn|bzr)\+)")
_VCS_URL_RE = re.compile(r"(?:git|hg|svn|bzr)\+")
# File names of the archives a requirement can point at.
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".zip")
# ``<name>-<version>…``, the layout of a wheel or sdist file name.
_ARCHIVE_NAME_RE = re.compile(r"(?P<name>.+?)-\d")
_EGG_RE = re.compile(r"(?:^|&)egg=(?P<name>[^&\[]+)")
# A hash a URL carries in its fragment: ``#sha256=…``.
_HASH_FRAGMENT_RE = re.compile(r"(?:^|&)(?P<hash>(?:sha\d+|md5|blake2b?)=[0-9A-Fa-f]+)")
# The keys of a Poetry, uv, or Pipfile source table that name a repository,
# and the ones that name the revision to take from it.
_VCS_KEYS = ("git", "hg", "svn", "bzr")
_REVISION_KEYS = ("rev", "ref", "tag", "branch")

# Group names that indicate development (not production) dependencies.
# Used across pyproject.toml optional-dependencies/dependency-groups,
# setup.cfg extras_require, and requirements filename patterns.
DEV_GROUP_NAMES = frozenset({"dev", "test", "tests", "testing", "lint", "ci", "docs"})


def table_spec(path: Path, spec: object, what: str) -> tuple[str, frozenset[str]]:
    """Read a Poetry or Pipfile dependency spec into ``(version, extras)``.

    A spec is a version string, or a table whose ``version`` is a string and
    whose ``extras`` is a list of strings; both keys are optional. Anything
    of another type is recorded as a gap on ``path``, named ``what``, and
    read as absent: the dependency is kept, without the constraint or the
    extras that could not be read.
    """
    if isinstance(spec, str):
        return spec, frozenset()
    if not isinstance(spec, dict):
        record_unexpected_type(path, what)
        return "", frozenset()
    table = cast("dict[str, Any]", spec)
    version = typed_field(path, table, "version", str, what) or ""
    extras = typed_field(path, table, "extras", list, what) or []
    if not all(isinstance(extra, str) for extra in extras):
        record_unexpected_type(path, what)
    return version, frozenset(extra for extra in extras if isinstance(extra, str))


def group_for(name: str) -> DependencyGroup:
    """The group of what an extra, a dependency group, or a package category requires.

    Names are compared under PEP 503, as the tools that read them do.
    """
    dev = Ecosystem.PYTHON.identity(name) in DEV_GROUP_NAMES
    return DependencyGroup.DEV if dev else DependencyGroup.PROD


def requirement_lines(text: str) -> Iterator[str]:
    """The requirements of a text that lists one to a line, the way pip reads the lines.

    A line that ends with a backslash goes on in the next one, unless it is a
    comment. Comments and blank lines are left out.
    """
    parts: list[str] = []
    for line in (*text.splitlines(), ""):
        comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not comment:
            parts.append(line.rstrip("\\"))
            continue
        # Set off by a space, a comment line stays a comment once it is joined.
        parts.append(f" {line}" if comment else line)
        logical = _COMMENT_RE.sub("", "".join(parts)).strip()
        parts = []
        if logical:
            yield logical


def parse_requirement(text: str) -> Requirement | None:
    """``text`` as a PEP 508 requirement, or ``None`` when it is not one."""
    with _WARNING_FILTERS_LOCK, warnings.catch_warnings():
        # A marker value is evaluated as a Python string literal, and one with
        # an unknown escape makes Python print a warning that quotes it.
        warnings.simplefilter("ignore")
        try:
            return Requirement(text)
        except _REQUIREMENT_PARSE_ERRORS:
            return None


def _location_name(location: str) -> str:
    """Name for a requirement that is given only as a URL or a path.

    The ``#egg=`` fragment names it when there is one. Otherwise the name is
    read off the last path segment: the distribution name of a wheel or
    sdist file name, the repository name of a VCS URL, the directory name of
    a path. A segment that leaves no letter or digit (``..``, ``*.whl``, a
    bare ``.whl``, the root) names nothing: the location as written is the
    name then, so the requirement is neither dropped nor called ``*``.
    """
    main, _, fragment = strip_url_credentials(location).partition("#")
    egg = _EGG_RE.search(fragment)
    if egg:
        return egg.group("name")
    place = main.partition("?")[0]
    if _VCS_URL_RE.match(place):
        # ``git+git@host:repo.git`` has no slash before the repository.
        repository = _split_revision(place)[0].replace(":", "/")
        place = repository.rstrip("/").removesuffix(".git")
    name = place.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    for suffix in _ARCHIVE_SUFFIXES:
        if name.lower().endswith(suffix):
            stem = name[: -len(suffix)]
            archive = _ARCHIVE_NAME_RE.match(stem)
            name = archive.group("name") if archive else stem
            break
    return name if any(char.isalnum() for char in name) else main.strip()


def _split_revision(url: str) -> tuple[str, str]:
    """The repository and the revision of a VCS URL (``git+https://…/repo.git@rev``).

    The revision follows the last ``@`` of the path, and can hold a slash; an
    ``@`` before the path belongs to the host part.
    """
    path_start = url.find("/", url.find("://") + 3)
    repository, at, revision = url[path_start:].rpartition("@")
    return (url[:path_start] + repository, revision) if path_start != -1 and at else (url, "")


def _remote_or_path(location: str, digest: str = "") -> tuple[str, str]:
    """The origin of a direct reference to a repository or a URL, or else the path it is.

    ``location`` is what follows ``@`` in a PEP 508 direct reference, or a
    requirement given as a bare URL or path. A VCS URL (``git+https://…@rev``)
    is a repository at that revision. Any other URL is a direct download,
    with ``digest`` (or the hash in its fragment) when one is recorded. A
    ``file:`` URL and a bare path are a path. One of the two is empty.
    """
    main, _, fragment = location.strip().partition("#")
    if _VCS_URL_RE.match(main):
        return git_origin(*_split_revision(main)), ""
    if "://" in main and not main.startswith("file:"):
        recorded = _HASH_FRAGMENT_RE.search(fragment)
        return url_origin(main, digest or (recorded.group("hash") if recorded else "")), ""
    return "", main


def direct_reference_origin(
    location: str, base_dir: Path, scan_root: Path, digest: str = ""
) -> str | None:
    """Origin of a requirement's direct reference; ``None`` for the project's own code.

    A path is relative to ``base_dir``. See :func:`_remote_or_path` for the rest.
    """
    remote, path = _remote_or_path(location, digest)
    return remote or path_origin(path, base_dir, scan_root)


def published_reference_origin(location: str) -> str:
    """Origin of a direct reference in the metadata of a published package.

    A path in it is one on the machine that built the package, never one of
    the scanned project: it is kept as written, and nothing on this machine
    is looked up.
    """
    remote, path = _remote_or_path(location)
    return remote or written_path(path)


def _unparsed_reference(text: str) -> tuple[str, str, frozenset[str]] | None:
    """``(name, location, extras)`` of a URL or path requirement PEP 508 does not parse.

    ``name @ <location>`` with a location that holds a space, or a location
    alone: a URL, which ends at the first space, or a path or archive file,
    which ends at a ``;`` marker.
    """
    is_url = _URL_TOKEN_RE.match(text) is not None
    if is_url:
        location = text.split(maxsplit=1)[0].rstrip(";")
    else:
        location = text.partition(";")[0].strip()
        name, _, named_location = location.partition("@")
        named = parse_requirement(name)
        if named is not None and named_location.strip():
            return named.name, named_location.strip(), frozenset(named.extras)
    if location.endswith("]"):
        # Extras requested of a path or URL: ``./dir[test]``.
        location = location.rpartition("[")[0].strip()
    if (
        is_url
        or _PATH_TOKEN_RE.match(location)
        or location in (".", "..")
        or location.lower().endswith(_ARCHIVE_SUFFIXES)
    ):
        return _location_name(location), location, frozenset()
    return None


# How much of a requirement that cannot be read a diagnostic shows.
_SHOWN_CHARACTERS = 40


def requirement_dependency(
    text: str,
    group: DependencyGroup,
    source: str,
    manifest: Path,
    scan_root: Path,
    *,
    digest: str = "",
) -> Dependency | None:
    """Turn one requirement string into a Dependency, or ``None`` when it declares none.

    A requirement on a registry release is returned with its version
    specifier and extras. A direct reference (``name @ <url>``), a bare URL
    or VCS URL, and a path are not registry releases: the dependency carries
    an origin instead of a specifier and is never looked up. A path inside
    ``scan_root`` is the project's own code and yields ``None``.

    Text that is none of these is a gap on ``manifest``, the file that holds
    it, and yields ``None``: a name or version guessed from part of it would
    be another requirement. A relative path is taken from the directory of
    ``manifest``, and ``digest`` is a hash recorded beside the requirement.
    """
    text = text.strip()
    if not text:
        return None
    # Markers are not evaluated, so one that cannot be read hides nothing.
    req = parse_requirement(text) or parse_requirement(text.partition(";")[0])
    if req is None:
        reference = _unparsed_reference(text)
        if reference is None:
            # What follows ``://`` can hold credentials.
            start = text.partition("://")[0][:_SHOWN_CHARACTERS]
            record_unread_declaration(manifest, f"the requirement that starts {start!r}")
            return None
        name, location, extras = reference
        spec = ""
    else:
        name, location, extras = req.name, req.url or "", frozenset(req.extras)
        spec = str(req.specifier)
        if not location and name.lower().endswith(_ARCHIVE_SUFFIXES):
            # A bare archive file name is a file in the working directory.
            name, location, spec = _location_name(name), name, ""
    origin = (
        direct_reference_origin(location, manifest.parent, scan_root, digest) if location else ""
    )
    if origin is None:
        return None
    return Dependency(
        name=name,
        version_constraint=spec,
        ecosystem=Ecosystem.PYTHON,
        group=group,
        source=source,
        origin=origin,
        extras=extras,
    )


def with_own_extras(
    dependencies: Iterable[list[Dependency]],
    lists: Iterable[list[Dependency]],
    owners: set[str],
    extras: dict[str, list[list[Dependency]]],
    manifest: Path,
) -> list[Dependency]:
    """The requirements of ``dependencies`` and ``lists``, the project's own extras read into them.

    A project requires its own extras by its own name (``all =
    ["app[test,docs]"]`` in ``app``). That is no dependency. In
    ``dependencies``, what the project itself requires, it makes the
    requirements of those extras production. In ``lists``, its extras and
    dependency groups, it adds nothing: each extra is a list of its own, and
    what it requires is in the group its own name gives it.

    ``owners`` are the identities of the project's name and ``extras`` the
    lists of each of its extras, keyed by identity. An extra that is not
    among them is a gap on ``manifest``. Any number of extras can hold one
    list, by its name or the name of its file: a list object is gone through
    once.
    """
    out: list[Dependency] = []
    seen: set[tuple[int, bool]] = set()
    added: set[str] = set()
    pending = deque([(listed, True) for listed in dependencies])
    pending.extend((listed, False) for listed in lists)
    while pending:
        listed, required = pending.popleft()
        if (id(listed), required) in seen:
            continue
        seen.add((id(listed), required))
        for dep in listed:
            if dep.identity not in owners or not dep.extras or dep.origin:
                out.append(replace(dep, group=DependencyGroup.PROD) if required else dep)
                continue
            for extra in sorted({Ecosystem.PYTHON.identity(name) for name in dep.extras}):
                if extra not in extras:
                    record_unread_declaration(manifest, "an extra the project requires of itself")
                elif required and extra not in added:
                    added.add(extra)
                    pending.extend((listed, True) for listed in extras[extra])
    return out


# The two trove classifiers that name a category of licenses, not a license.
_LICENSE_CATEGORIES = ("License :: OSI Approved", "License :: DFSG approved")


def license_classifiers(classifiers: Iterable[str]) -> list[str]:
    """The distinct classifiers that name a license, in the order given.

    Every ``License ::`` classifier counts, the ones outside ``OSI Approved``
    (``License :: Other/Proprietary License``) included: skipping one would
    leave the classifiers beside it to speak for the package. The two that
    name a category of licenses are left out.
    """
    return [
        classifier
        for classifier in dict.fromkeys(classifiers)
        if classifier.startswith("License ::") and classifier not in _LICENSE_CATEGORIES
    ]


def project_license(field: str, classifiers: Iterable[str]) -> str:
    """The license a project declares, ``""`` when it names none.

    ``field`` is its license field, and the trove classifiers stand in for an
    empty one. A field that only names a license family (``GPL``) takes its
    version from the classifiers that state one.

    One classifier is its own last part. Several do not say whether they are
    a choice: they are read as one, which a project's license is judged on by
    the strictest of its arms.
    """
    named = license_classifiers(classifiers)
    if field:
        named = versions_stated_beside(field, named)
        if not named:
            return field
    if len(named) > 1:
        return read_license_array(named)[0]
    return named[0].rsplit("::", 1)[-1].strip() if named else ""


def source_table_origin(
    path: Path, table: dict[str, Any], what: str, base_dir: Path, scan_root: Path
) -> str | None:
    """Origin a Poetry, uv, Pipfile, or Pipfile.lock dependency table declares.

    Empty when the table names no source outside the registry (a version, an
    alternate index). ``None`` when it names the project's own code: a uv
    ``workspace = true`` member, or a path that the scan reads. A source key
    whose value is not a string is recorded as a gap on ``path``, named
    ``what``; the dependency is then off the registry with no recorded source.
    """
    if table.get("workspace") is True:
        return None
    for key in (*_VCS_KEYS, "url", "path", "file"):
        if key not in table:
            continue
        value = typed_field(path, table, key, str, what)
        if not value:
            return UNRECORDED
        if key in _VCS_KEYS:
            revision = next(
                (table[k] for k in _REVISION_KEYS if isinstance(table.get(k), str) and table[k]),
                "",
            )
            return git_origin(value, revision, vcs=key)
        if key == "url" or (key == "file" and "://" in value and not value.startswith("file:")):
            return url_origin(value)
        return path_origin(value, base_dir, scan_root)
    return ""
