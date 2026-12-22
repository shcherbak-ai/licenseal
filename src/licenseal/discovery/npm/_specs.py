"""Classify npm dependency specs that do not name a registry release.

A ``package.json`` dependency is normally ``name: <semver range or tag>``. It
can also point at a git repository (``git+https://…``, ``github:user/repo``,
the bare ``user/repo`` shorthand), at a tarball URL, or at a path
(``file:../dir``, ``../dir``). A lockfile records where each package was
fetched from in the same vocabulary. A dependency from a repository, a
tarball URL, or a path is not the registry package of its name: it gets an
origin (see :mod:`licenseal.discovery._origin`) and is never looked up.
"""

from __future__ import annotations

import re
from pathlib import Path

from licenseal.discovery._origin import (
    git_origin,
    hosted_git_origin,
    path_origin,
    url_origin,
    written_path,
)
from licenseal.models import strip_url_credentials

# The hosting shorthands npm expands, and the host each one names.
_HOSTED_PREFIXES = {
    "github:": "github.com",
    "gitlab:": "gitlab.com",
    "bitbucket:": "bitbucket.org",
    "gist:": "gist.github.com",
}

_GIT_URL_PREFIXES = ("git+", "git://", "ssh://")

# ``user@host:path``, the scp-like form of a git remote.
_SCP_GIT_RE = re.compile(r"[^/@:\s]+@[^/:\s]+:\S+")

# ``user/repo``, optionally with ``#<commit-ish>``: npm reads it as a GitHub
# repository. A path (``./dir``, ``../dir``, ``~/dir``, ``/dir``) and a scoped
# name (``@scope/name``) are not this form.
_GITHUB_SHORTHAND_RE = re.compile(r"[^\s/@:#.~][^\s/@:#]*/[^\s/@:#]+(?:#.*)?")

# Specs that name a directory or an archive on disk, by protocol or as a
# bare path. npm (``npm-package-arg``) reads a spec as a file or a directory
# when it starts like a path: a dot, ``~/``, a slash or a backslash, a drive
# letter. So it does a spec that is no URL and no repository and that holds
# a slash, or ends like an archive: no version range and no dist-tag does.
_PATH_PROTOCOLS = ("file:", "link:", "portal:")
_PATH_START_RE = re.compile(r"[.]|~/|[/\\]|[A-Za-z]:")
_ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".tar")
# ``scheme:`` starts a URL, an alias (``npm:``), or a protocol of another
# package manager (``workspace:``, ``catalog:``).
_SCHEME_RE = re.compile(r"(?:git\+)?[a-z]+:", re.IGNORECASE)

# What a version range starts with. No package name does: in ``7zip`` and
# ``2-way`` the digits are followed by neither a dot nor the end.
_RANGE_START_RE = re.compile(r"[\^~<>=*\s]|v?\d+(?:$|[.\s|])")

# Dist-tags in common use, for a spec that can be a tag or a package name.
_COMMON_DIST_TAGS = frozenset({"latest", "next", "alpha", "beta", "rc", "canary"})

# A tarball in the layout every npm registry serves:
# ``<registry>/<name>/-/<file>.tgz``.
_REGISTRY_TARBALL_RE = re.compile(r"/-/[^/]+\.tgz$")
# A registry that serves its tarballs under another path.
_REGISTRY_DOWNLOAD_PREFIXES = ("https://npm.pkg.github.com/download/",)


def _with_plain_scheme(spec: str) -> str:
    """``spec`` without the space around it, and its scheme in lower case.

    npm reads a scheme in any case (``GITHUB:user/repo``, ``File:../dir``). A
    single letter is a drive and stays as it is. ``git:host/path`` is another
    spelling of ``git://host/path``.
    """
    spec = spec.strip()
    scheme = _SCHEME_RE.match(spec)
    if scheme is None or scheme.end() == len("C:"):
        return spec
    plain, rest = scheme.group().lower(), spec[scheme.end() :]
    if plain == "git:" and not rest.startswith("//"):
        plain = "git://"
    return plain + rest


def path_spec(spec: str) -> str | None:
    """The path a spec names, or ``None`` when it does not name one.

    ``file:``, ``link:``, and ``portal:`` specs name a path. So does a spec
    written as a bare path: relative, rooted, home-relative, drive-qualified
    or UNC, a directory several segments deep (``libs/pkg/dist``), and a
    bare archive name (``pkg-1.0.0.tgz``). A version range, a dist-tag, a
    URL, an alias, a git remote, and a hosting shorthand (``user/repo``)
    name none.
    """
    spec = _with_plain_scheme(spec)
    for protocol in _PATH_PROTOCOLS:
        if spec.startswith(protocol):
            return spec[len(protocol) :]
    if _PATH_START_RE.match(spec):
        return spec
    if _SCHEME_RE.match(spec) or npm_spec_origin(spec):
        return None
    bare_path = "/" in spec or "\\" in spec or spec.lower().endswith(_ARCHIVE_SUFFIXES)
    return spec if bare_path else None


def git_spec_origin(spec: str) -> str:
    """Origin of a spec that names a git repository by URL or hosting prefix.

    Empty for any other spec. The ``#<commit-ish>`` (or ``#semver:<range>``)
    fragment is the revision. A ``.git`` URL without the ``git+`` prefix is
    still a repository.
    """
    spec = _with_plain_scheme(spec)
    location, _, fragment = spec.partition("#")
    for prefix, host in _HOSTED_PREFIXES.items():
        if spec.startswith(prefix):
            return hosted_git_origin(host, location[len(prefix) :], fragment)
    if (
        spec.startswith(_GIT_URL_PREFIXES)
        or _SCP_GIT_RE.fullmatch(location)
        or (spec.startswith(("http://", "https://")) and location.endswith(".git"))
    ):
        return git_origin(location, fragment)
    return ""


def npm_spec_origin(spec: str) -> str:
    """Origin an npm dependency spec declares; empty for a registry spec.

    A git URL, a hosting shorthand (``github:user/repo`` or a bare
    ``user/repo``), and a tarball URL are origins. A path spec is not
    handled here: see :func:`path_spec`.
    """
    spec = _with_plain_scheme(spec)
    git = git_spec_origin(spec)
    if git:
        return git
    if spec.startswith(("http://", "https://")):
        return url_origin(spec)
    if _GITHUB_SHORTHAND_RE.fullmatch(spec):
        location, _, fragment = spec.partition("#")
        return hosted_git_origin("github.com", location, fragment)
    return ""


def unpack_alias(spec: str) -> tuple[str, str] | None:
    """The package and the range an npm alias names, ``None`` for any other spec.

    ``npm:real@^1`` and ``npm:@scope/real@^1`` are aliases. So is
    ``npm:real``, which names no range: its range is empty. ``npm:^1``, the
    way Yarn Berry spells a plain range, is not.
    """
    spec = _with_plain_scheme(spec)
    if not spec.startswith("npm:"):
        return None
    target = strip_url_credentials(spec[len("npm:") :])
    if not target or _RANGE_START_RE.match(target):
        return None
    # The ``@`` that starts a scoped name separates nothing.
    sep = target.find("@", 1)
    return (target, "") if sep < 0 else (target[:sep], target[sep + 1 :])


def declared_package(name: str, spec: str) -> tuple[str, str]:
    """The package and the range that an entry ``name: spec`` of a manifest asks for.

    An alias (:func:`unpack_alias`) asks for the package it names: the name
    beside it is the local one, which the registry does not know or gives to
    another package. Any other spec asks for ``name``.

    ``npm:latest`` stays as it is written, which selects no version. npm reads
    it as an alias of the package ``latest``, and Yarn Berry as the tag of
    ``name``: neither reading may be reported for the other.
    """
    alias = unpack_alias(spec)
    if alias is None or (not alias[1] and alias[0] in _COMMON_DIST_TAGS):
        return name, spec
    return alias


def published_spec_origin(spec: str) -> str:
    """Origin a spec in the metadata of a published package declares.

    Empty for a registry spec. A path is a place in the published package or
    on its author's machine, never one of the scanned project: it is kept as
    written, and nothing on this machine is looked up.
    """
    path = path_spec(spec)
    return npm_spec_origin(spec) if path is None else written_path(path)


def npm_resolved_origin(
    resolved: str, integrity: str, lock_dir: Path, scan_root: Path
) -> str | None:
    """Origin of the location a lockfile records for a package (its ``resolved``).

    Empty when there is none, and for a registry tarball: on
    registry.npmjs.org, or on any other registry, recognised by the tarball
    layout registries share. A git URL is a repository at the commit in its
    fragment. Any other ``http(s)`` URL is a direct tarball, with
    ``integrity`` as its hash. Anything else is a path, relative to
    ``lock_dir``: ``None`` when the scan reads it.
    """
    resolved = _with_plain_scheme(resolved)
    if not resolved:
        return ""
    git = git_spec_origin(resolved)
    if git:
        return git
    if resolved.startswith(("http://", "https://")):
        location = resolved.partition("#")[0].partition("?")[0]
        if _REGISTRY_TARBALL_RE.search(location) or location.startswith(
            _REGISTRY_DOWNLOAD_PREFIXES
        ):
            return ""
        return url_origin(resolved, integrity)
    path = path_spec(resolved)
    return path_origin(resolved if path is None else path, lock_dir, scan_root)
