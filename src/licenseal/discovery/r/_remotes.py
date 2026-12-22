"""The ``Remotes`` field of an R ``DESCRIPTION``.

The field says where a dependency is installed from when that is not CRAN. Its
entries are separated by commas, each ``[<package>=][<type>[@<host>]::]<spec>``:
``user/repo[/subdir][@ref][#pull]``, ``gitlab@git.example.org::user/repo``,
``git::<url>[@ref]``, ``url::<url>``, ``local::<path>``, ``bioc::<package>``.
Without a type the spec is a GitHub ``user/repo`` or the address of a
repository.

R reads the name of the package an entry provides from the DESCRIPTION at that
place. licenseal fetches nothing from there: it takes the name written before
``=``, and otherwise matches the names in the spec (the repository, archive, or
directory) to the declared dependencies, and to the packages of the lockfiles,
which hold the name and the source of each.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from pathlib import Path
from typing import NamedTuple

from licenseal.discovery._origin import (
    BIOCONDUCTOR,
    UNRECORDED,
    git_origin,
    hosted_git_origin,
    path_origin,
    same_source,
    url_origin,
)
from licenseal.models import Ecosystem, strip_url_credentials

_key = Ecosystem.R.identity

_ENTRY_NAME_RE = re.compile(r"([A-Za-z][A-Za-z0-9.]*)=")

# The types that take the package from CRAN.
_REGISTRY_TYPES = frozenset({"cran", "standard", "any"})

# The git hosting sites a type names, and their hosts.
_HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}

# The address of a repository or a file: a URL, or git's ``user@host:path``.
_ADDRESS_RE = re.compile(
    r"(?:[a-z][a-z0-9+.-]*://(?:[^/]*@)?(?P<host>[^/:@]+)(?::[0-9]*)?/"
    r"|[^/:@]+@(?P<scp_host>[^/:@]+):)(?P<path>.*)",
    re.IGNORECASE,
)

# What follows the repository in the address of one of its pages or archives.
_PAGE_RE = re.compile(
    r"/(?:-/)?(?:tree|commit|releases|archive|tarball|zipball|tar\.gz|zip)/(?:tag/)?"
)

_ARCHIVE_RE = re.compile(r"\.(?:tar\.(?:gz|bz2|xz)|tgz|zip)$", re.IGNORECASE)

# The parts of a repository name that say it holds an R package (``r-pkg``,
# ``pkg-r``, ``R-package``), and not which one.
_AFFIXES = frozenset({"r", "rpkg", "rpackage", "pkg", "package"})


class _Remote(NamedTuple):
    # What the package can be named after, the most specific first.
    names: list[str]
    # Empty for a package from CRAN, None for a path that the scan reads.
    origin: str | None
    # Whether the entry states the name of its package.
    is_named: bool = False


class Remotes(NamedTuple):
    """What a ``Remotes`` field says about the declared dependencies."""

    # The origin of each dependency an entry provides, by identity key. Empty
    # for a package from CRAN, None for a path that the scan reads.
    origins: dict[str, str | None]
    # The name and the origin of each entry that matches no dependency and no
    # package of a lockfile, while there is a dependency that it could be for.
    unmatched: list[tuple[str, str]]
    # Whether each entry has the form of one.
    is_readable: bool


def _names(location: str) -> list[str]:
    """The segments of a path or an address as package names, the last one first."""
    location = re.split(r"[?#]", location, maxsplit=1)[0]
    if "://" in location:
        # The host, and a user before it, name no package.
        location = location.partition("://")[2].partition("/")[2]
    names = []
    for segment in reversed(re.split(r"[/\\:@]", location)):
        archive = _ARCHIVE_RE.search(segment)
        # An archive is named ``<package>_<version>``.
        stem = segment[: archive.start()].partition("_")[0] if archive else segment
        names.append(stem.removesuffix(".git"))
    return [name for name in names if name.strip(".-~")]


def _hosted(kind: str, host: str, spec: str) -> _Remote:
    """Read ``user/repo[/subdir][@ref][#pull]``, or the address of a repository on such a site."""
    address = _ADDRESS_RE.fullmatch(spec)
    if address:
        host = address["host"] or address["scp_host"]
        page = _PAGE_RE.search(spec, address.start("path"))
        spec = f"{spec[: page.start()]}@{spec[page.end() :]}" if page else spec
        spec = spec[address.start("path") :]
    elif "://" in spec:
        return _Remote(_names(spec)[:1], UNRECORDED)
    path, _, revision = re.split(r"[?#]", spec, maxsplit=1)[0].partition("@")
    segments = path.strip("/").split("/")
    if len(segments) < 2:
        return _Remote(_names(path), UNRECORDED)
    names = _names("/".join(segments[1:]))
    if "-" in segments:
        # ``/-/`` ends the path of a GitLab project.
        segments = segments[: segments.index("-")]
    elif kind != "gitlab":
        # Only a GitLab project can be in nested groups.
        segments = segments[:2]
    repository = "/".join(segments).removesuffix(".git")
    return _Remote(names, hosted_git_origin(host, repository, revision))


def _untyped_kind(spec: str) -> str:
    """The type of an entry that states none."""
    if spec.startswith((".", "/", "\\", "~")):
        return "local"
    address = _ADDRESS_RE.fullmatch(spec)
    if address is None:
        return "github" if "/" in spec else "cran"
    if _ARCHIVE_RE.search(re.split(r"[?#]", spec, maxsplit=1)[0]):
        return "url"
    host = (address["host"] or address["scp_host"]).lower()
    return next((kind for kind, site in _HOSTS.items() if site == host), "git")


def _read_entry(entry: str, desc_dir: Path, scan_root: Path) -> _Remote:
    """Read one entry."""
    named = _ENTRY_NAME_RE.match(entry)
    entry = entry[named.end() :] if named else entry
    head, typed, spec = entry.partition("::")
    if typed:
        kind, _, host = head.partition("@")
        kind = kind.lower()
    else:
        kind, host, spec = _untyped_kind(entry), "", entry
    # Before the spec is taken apart at an ``@``.
    spec = strip_url_credentials(spec)
    if kind in _REGISTRY_TYPES:
        remote = _Remote(_names(spec.partition("@")[0])[:1], "", is_named=True)
    elif kind in _HOSTS:
        # The host can be that of the site's API (``github.example.org/api/v3``).
        host = host.rpartition("://")[2].partition("/")[0].removeprefix("api.")
        remote = _hosted(kind, host or _HOSTS[kind], spec)
    elif kind in ("git", "svn"):
        # The revision follows the first ``@`` of the path: one before the
        # path belongs to the user of the host.
        spec = spec.partition("?")[0]
        address = _ADDRESS_RE.fullmatch(spec)
        at = spec.find("@", address.start("path") if address else spec.rfind("/") + 1)
        url, revision = (spec, "") if at < 0 else (spec[:at], spec[at + 1 :])
        remote = _Remote(_names(url)[:1], git_origin(url, revision, vcs=kind))
    elif kind == "url":
        address = _ADDRESS_RE.fullmatch(spec)
        page = _PAGE_RE.search(spec, address.start("path")) if address else None
        repository = _names(spec[: page.start()])[:1] if page else []
        remote = _Remote(_names(spec)[:1] + repository, url_origin(spec))
    elif kind == "local":
        remote = _Remote(_names(spec)[:1], path_origin(spec, desc_dir, scan_root))
    elif kind == "bioc":
        # ``[user:password@][release/]package[#commit]``
        package = spec.rpartition("@")[2].partition("#")[0]
        remote = _Remote(_names(package)[:1], BIOCONDUCTOR, is_named=True)
    else:
        remote = _Remote(_names(spec)[:1], UNRECORDED)
    return remote._replace(names=[named[1]], is_named=True) if named else remote


def _bare(name: str) -> str:
    """A name without its separators and without the parts that only say it is an R package."""
    parts = re.split(r"[-_.]", _key(name))
    return "".join(part for part in parts if part not in _AFFIXES) or "".join(parts)


def read_remotes(
    value: str,
    declared: Collection[str],
    desc_dir: Path,
    scan_root: Path,
    locked: Collection[tuple[str, str]] = (),
) -> Remotes:
    """Read a ``Remotes`` field; ``declared`` holds the identity keys of the dependencies.

    ``locked`` holds the identity key and the origin of each package of the
    project's lockfiles.
    """
    locked_names = {key for key, _origin in locked}
    declared_dir = desc_dir.relative_to(scan_root).as_posix()
    # The dependency of each bare name; empty when two dependencies share it.
    bare: dict[str, str] = {}
    for key in declared:
        bare[_bare(key)] = "" if _bare(key) in bare else key

    origins: dict[str, str | None] = {}
    unmatched: list[tuple[str, str]] = []
    is_readable = True
    for written in value.split(","):
        entries = written.split()
        is_readable = is_readable and len(entries) < 2
        for entry in entries:
            remote = _read_entry(entry, desc_dir, scan_root)
            keys = [_key(name) for name in remote.names]
            match = next((key for key in keys if key in declared), "")
            if not match and not remote.is_named:
                match = next(filter(None, (bare.get(_bare(key)) for key in keys)), "")
            if match:
                origins[match] = remote.origin
            elif remote.origin is None:
                continue
            elif not keys:
                is_readable = False
            elif not remote.is_named:
                # What a lockfile takes from this place, under whatever names.
                taken = {
                    key
                    for key, origin in locked
                    if origin and same_source(origin, remote.origin, declared_dir)
                }
                for key in taken.intersection(declared):
                    origins.setdefault(key, remote.origin)
                if not taken and locked_names.isdisjoint(keys):
                    # The repository, after the directory in it.
                    unmatched.append((remote.names[-1], remote.origin))
    if origins.keys() >= set(declared):
        unmatched = []
    return Remotes(origins, unmatched, is_readable)
