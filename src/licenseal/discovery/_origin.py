"""Origin strings for dependencies that do not come from a package registry.

A dependency declared from a git repository, a direct URL, or a path outside
the scanned directory has no registry record. It is reported as one row whose
license is UNKNOWN, and no registry is asked about it under any name. Its
``Dependency.origin`` identifies the source in one normalized string, as
specific as the manifest or lockfile allows:

* a repository: ``git+<url>@<commit>`` when a lockfile records the commit,
  else ``git+<url>@<ref>`` for a declared tag, branch, or revision, else
  ``git+<url>``;
* a direct URL: ``<url>#<hash>`` when a hash is recorded, else ``<url>``;
* a path: the path as written.

Credentials never reach an origin: the user-info part of a URL and its query
string are removed.

A path the scan reads is the project's own code and gets no row at all;
:func:`path_origin` returns ``None`` for it. The scan reads a path when it
resolves to a directory of the scanned tree that the walk enters: the
manifests there are read like any other. A path the scan does not read is a
dependency wherever it is: a path outside the scanned directory, an archive
file, a directory the walk skips or the user excluded, a path that does not
exist.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Iterable
from dataclasses import replace
from pathlib import Path

from licenseal.discovery._read import followed_inside
from licenseal.discovery._walk import is_walked_directory
from licenseal.models import Dependency, DependencyGroup, strip_url_credentials

# What an origin reads when a lockfile marks a package as not coming from the
# registry and records nothing that locates it.
UNRECORDED = "unrecorded source"
# The origin of an R package from the Bioconductor repository.
BIOCONDUCTOR = "Bioconductor"

# ``user@host:path``, the scp-like form git accepts in place of a URL.
_SCP_USER_RE = re.compile(r"^[^/@:\s]+@(?=[^/:\s]+:)")
# ``user:secret@host`` before a path, in the address of a repository. The host
# needs no domain here: nothing but an address has this form.
_REPOSITORY_PASSWORD_RE = re.compile(r"^(?:[^/@:\s]+@)*[^/\\@:\s]+:[^/\\\s]*@(?=[^/\\@:\s]+[:/\\])")
_QUERY_RE = re.compile(r"\?[^#]*")
_VCS_PREFIX_RE = re.compile(r"^(?P<vcs>git|hg|svn|bzr)\+")
# The prefix of a repository origin, whatever version-control system it names.
_ANY_VCS_PREFIX_RE = re.compile(r"^[a-z][a-z0-9]*\+")
# A drive-qualified path (``C:\dir``, ``C:dir``).
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
# What a repository URL starts with besides its host and path.
_URL_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://")
_URL_USER_RE = re.compile(r"^[^/@]+@")


def strip_credentials(url: str) -> str:
    """Return ``url`` without user-info and without a query string.

    :func:`strip_url_credentials`, for a value that is known to be a location:
    the scp-like form and a location without a scheme lose them too.
    """
    url = _SCP_USER_RE.sub("", strip_url_credentials(url.strip()))
    return _QUERY_RE.sub("", url)


def git_origin(url: str, revision: str = "", *, vcs: str = "git") -> str:
    """Origin of a repository: ``<vcs>+<url>``, plus ``@<revision>`` when known.

    ``url`` may already carry a ``git+`` (or ``hg+`` / ``svn+`` / ``bzr+``)
    prefix; it is not doubled. ``revision`` is the commit a lockfile records,
    or the tag, branch, or revision a manifest declares.
    """
    prefixed = _VCS_PREFIX_RE.match(url.strip())
    if prefixed:
        vcs = prefixed.group("vcs")
        url = url.strip()[prefixed.end() :]
    origin = f"{vcs}+{strip_credentials(_REPOSITORY_PASSWORD_RE.sub('', url.strip()))}"
    revision = strip_url_credentials(revision.strip())
    return f"{origin}@{revision}" if revision else origin


def url_origin(url: str, digest: str = "") -> str:
    """Origin of a direct URL: the URL, plus ``#<digest>`` when a hash is recorded.

    A fragment already on ``url`` is replaced by ``digest`` when one is given
    and kept otherwise (a hash is written there in several formats).
    """
    cleaned = strip_credentials(url)
    digest = digest.strip()
    if digest:
        return f"{cleaned.split('#', 1)[0]}#{digest}"
    return cleaned


def hosted_git_origin(host: str, repository: str, revision: str = "") -> str:
    """Origin of a ``user/repo`` shorthand on a git hosting site."""
    return git_origin(f"https://{host}/{repository.strip().strip('/')}", revision)


def is_rooted(path: str) -> bool:
    """Whether a path, written with forward slashes, is taken from no directory."""
    return path.startswith(("/", "~")) or bool(_DRIVE_RE.match(path))


def repository_key(url: str) -> str:
    """A repository URL in a form two spellings of one repository share.

    Host and path, lowercased, without scheme, user, ``.git``, or a trailing
    slash; ``git@host:path`` reads as ``host/path``.
    """
    key = url.strip().lower()
    if "://" in key:
        key = _URL_USER_RE.sub("", _URL_SCHEME_RE.sub("", key))
    else:
        key = _URL_USER_RE.sub("", key).replace(":", "/", 1)
    return key.rstrip("/").removesuffix(".git")


def _location(origin: str, labels: bool) -> tuple[str, str] | None:
    """The kind of place an origin names and the place itself, or ``None``.

    A repository and a URL are returned as their :func:`repository_key`,
    without the revision or the hash; a path as written, with forward
    slashes. ``None`` for an origin that names no place: an unrecorded
    source, or a lockfile's source label (``Bioconductor``). A label looks
    like the path of a directory beside the manifest (``shared``), so
    ``labels`` says whether the origin can be one.
    """
    if origin == UNRECORDED or (labels and origin.isalpha()):
        return None
    repository = _ANY_VCS_PREFIX_RE.match(origin)
    if repository:
        # The revision follows the first ``@`` after the scheme: an origin
        # holds no user-info, and a tag can itself hold an ``@``.
        location = origin[repository.end() :]
        revision_at = location.find("@", location.find("://") + 1)
        return "repository", repository_key(location if revision_at < 0 else location[:revision_at])
    if "://" in origin:
        return "url", repository_key(origin.partition("#")[0])
    return "path", origin.replace("\\", "/")


def is_remote(origin: str) -> bool:
    """Whether an origin names a repository or a URL, as opposed to a path or no place."""
    location = _location(origin, labels=False)
    return location is not None and location[0] != "path"


def is_own_by_name(
    identity: str, origin: str, own_names: Collection[str], *, labels: bool = False
) -> bool:
    """Whether a dependency is one of the project's own packages, as far as can be known.

    ``own_names`` holds the identity keys of the packages in the scanned
    tree. A name in it decides only when the origin leaves the source open: a
    source that is not recorded, or a rooted path, which is never resolved. A
    package of a registry (no origin) or of Bioconductor, a repository, a URL,
    and a relative path that the scan does not read are somewhere else,
    whatever is in the tree. ``labels`` is set for an ecosystem whose
    lockfiles can record a source label in place of a location (R): a label
    locates nothing.
    """
    if origin in ("", BIOCONDUCTOR) or identity not in own_names:
        return False
    location = _location(origin, labels)
    return location is None or (location[0] == "path" and is_rooted(location[1]))


def without_own(
    deps: Iterable[Dependency], packages: Collection[str], own: Iterable[str]
) -> tuple[list[Dependency], int]:
    """Leave the project's own packages out of what one manifest declares.

    ``packages`` holds the identity keys of the packages in the scanned tree,
    and ``own`` those that the manifest is known to take from it: its own
    package, and the paths that the scan reads. A dependency that only its name
    shows to be one more (:func:`is_own_by_name`) is left out and counted. Each
    of the others gets the ``off_registry_names`` of the manifest.
    """
    kept: list[Dependency] = []
    left_out: list[Dependency] = []
    for dep in deps:
        by_name = is_own_by_name(dep.identity, dep.origin, packages)
        (left_out if by_name else kept).append(dep)
    names = off_registry_names({*own, *(dep.identity for dep in left_out)}, kept)
    return [replace(dep, off_registry_names=names) for dep in kept], len(left_out)


def off_registry_names(own: Collection[str], deps: Iterable[Dependency]) -> frozenset[str]:
    """The names that a project does not take from the registry, whoever requires them.

    ``own`` holds the identity keys of its own packages, and ``deps`` the other
    dependencies it declares. One of those that comes from a repository, a URL,
    or a path has a row of its own, and stands for the name in production when
    it is a production dependency. Any other declaration leaves the name to
    the registry, whatever ``own`` says of it.
    """
    declared: dict[str, bool] = {}
    for dep in deps:
        stands_in = dep.origin not in ("", UNRECORDED) and dep.group == DependencyGroup.PROD
        declared[dep.identity] = declared.get(dep.identity, True) and stands_in
    located = {name for name, stands_in in declared.items() if stands_in}
    return frozenset((set(own) - declared.keys()) | located)


def _is_archive_of(url: str, repository: str) -> bool:
    """Whether a URL is served by a repository's host from under that repository's path.

    Both are :func:`repository_key` forms. A lockfile can record a commit of
    ``host/user/repo`` as the archive the host builds for it
    (``codeload.host/user/repo/tar.gz/<commit>``).
    """
    url_host, _, url_path = url.partition("/")
    host, _, path = repository.partition("/")
    return (url_host == host or url_host.endswith(f".{host}")) and f"/{path}/" in f"/{url_path}/"


def _same_path(locked: str, declared: str, declared_dir: str, locked_dir: str | None) -> bool:
    """Whether a lockfile's path and a manifest's path name one place.

    Each is relative to the directory of the file that writes it. When
    ``locked_dir`` is not known, the lockfile is taken to sit beside the
    manifest it locks or in a directory above it (a workspace root): the two
    are one place when the lockfile's path, taken from the manifest's
    directory or from one above it, is the manifest's. A rooted,
    drive-qualified, or home-relative path is taken from no directory: it is
    one place only with itself.
    """
    if is_rooted(locked) or is_rooted(declared):
        return posixpath.normpath(locked) == posixpath.normpath(declared)
    target = posixpath.normpath(posixpath.join(declared_dir, declared))
    if locked_dir is not None:
        return posixpath.normpath(posixpath.join(locked_dir, locked)) == target
    directory = declared_dir
    while posixpath.normpath(posixpath.join(directory, locked)) != target:
        if not directory:
            return False
        directory = posixpath.dirname(directory)
    return True


def same_source(
    locked: str,
    declared: str,
    declared_dir: str = "",
    locked_dir: str | None = None,
    *,
    labels: bool = False,
) -> bool | None:
    """Whether the origin a lockfile records and the origin a manifest declares are one source.

    One source is one repository, whatever commit, tag, or branch each origin
    names; one URL, whatever hash; or one path. ``declared_dir`` is the
    directory of the declaring manifest, relative to the scanned directory,
    and ``locked_dir`` the directory the lockfile's path is written from,
    when that is known. ``labels`` is set for an ecosystem whose lockfiles
    can record a source label in place of a location (R). ``None`` when either
    origin names no place that can be compared.
    """
    first, second = _location(locked, labels), _location(declared, labels)
    if first is None or second is None:
        return None
    (locked_kind, locked_place), (declared_kind, declared_place) = first, second
    if locked_kind == declared_kind == "path":
        return _same_path(locked_place, declared_place, declared_dir, locked_dir)
    if locked_kind == declared_kind:
        return locked_place == declared_place
    places = {locked_kind: locked_place, declared_kind: declared_place}
    if places.keys() == {"repository", "url"}:
        return _is_archive_of(places["url"], places["repository"])
    # A path is never a repository or a URL.
    return False


def written_path(path: str) -> str:
    """A path as a file writes it, without a ``file:`` scheme and its host.

    Text only: nothing is looked up on disk. A URL that stands in the path's
    place loses its credentials.
    """
    written = strip_url_credentials(path.strip())
    if written.startswith("file:"):
        written = written[len("file:") :]
        if written.startswith("//"):
            # ``file://<host>/<path>``: the host, usually empty, is not part
            # of the path.
            written = "/" + written[2:].partition("/")[2]
    return written or "."


def path_origin(path: str, base_dir: Path, scan_root: Path) -> str | None:
    """Origin of a path dependency, or ``None`` when it is the project's own code.

    ``path`` is as written in a file that lives in ``base_dir`` (see
    :func:`written_path`). A relative path is resolved against ``base_dir``. It
    is part of the scanned project, and not a dependency row, only when it
    lands on a directory inside ``scan_root`` that the scan walks. Every
    other path is returned as written: one outside ``scan_root``, a file (an
    archive is not scanned), a directory the walk does not enter (a skipped
    name such as ``vendor``, a nested repository, an excluded directory), and
    a path that does not exist.

    A rooted, drive-qualified, UNC, or home-relative path is never resolved:
    on Windows the first filesystem call on such a path can reach a network
    share. It is reported as written.
    """
    written = written_path(path)
    normalized = written.replace("\\", "/")
    if is_rooted(normalized):
        return written
    try:
        root = scan_root.resolve()
        directory = followed_inside(base_dir.resolve() / normalized, root)
        own = directory is not None and is_walked_directory(directory, root)
    except (OSError, ValueError, RuntimeError):
        # Nothing there, or a name the filesystem rejects: not shown to be
        # the project's own code.
        return written
    return None if own else written
