"""Robust, encoding-aware, gap-surfacing file reads for discovery parsers.

Two jobs:

**1. Decode defensively.** Manifests in the wild aren't always UTF-8 — Windows
PowerShell 5.1 writes UTF-16 LE / UTF-8-with-BOM, and legacy single-byte
encodings show up inside comments. A naive ``read_text(encoding="utf-8")``
raises ``UnicodeDecodeError`` on the first bad byte, dropping the *whole* file
(every dependency it declares) over a stray byte in a discarded comment. The
loaders here BOM-detect, fall back to latin-1 for text, and hand XML raw bytes
to its encoding-aware parser. TOML is the exception to the fallback: its
specification requires UTF-8, so a TOML file that is not valid UTF-8 is not
valid TOML and is a gap. Nothing here raises on file content: bytes that
can't be decoded, documents nested too deeply to parse, and values the parser
can't convert are recorded as gaps like any other parse failure.

**2. Surface gaps, never silently.** For a license scanner a silent skip is the
worst error class: "0 problems" then means *either* "nothing wrong" *or* "I
couldn't look". So every read/parse failure is recorded on a context-scoped
sink, partitioned into:

* **gap** (``is_gap=True``) — a manifest that may declare dependencies was lost
  (unreadable, undecodable, unparseable, in a subtree we couldn't enter, or
  referenced through a path that is not followed), or part of one was (a
  value of a type its format does not allow, read as absent), or a lockfile
  that parsed could not be used (a version known not to be readable, no entry
  in a form the parser reads, merge-conflict markers), or a manifest was read
  but what its dependencies depend on is listed nowhere, or a registry walk
  that started from a manifest could not read the dependency list of a
  package it reached. Analysis is *incomplete*; ``--strict`` treats this
  like an UNKNOWN and fails.
* **recovered** (``is_gap=False``) — read with a caveat. A file decoded through
  the latin-1 fallback: the ASCII dependency lines survived, so analysis is
  complete but lossy for any non-ASCII content. A lockfile that declares a
  version the parser does not know, read on a best-effort basis. Worth a
  warning, not a failure.

One gap can be accepted by the user: a manifest whose dependencies no lockfile
covers (``missing_lockfile=True``). The analysis ran, on versions and a
dependency graph estimated from the registry, or without what an
off-registry dependency requires. It is a gap by default;
``check --no-require-lockfile`` reports it as an estimate instead.

The CLI drains the sink to stderr after a scan. Outside an active sink
``_record`` is a no-op, so unit tests that call parsers directly need no setup.
"""

from __future__ import annotations

import codecs
import contextlib
import contextvars
import json
import os
import re
import stat
import tomllib
from collections.abc import Generator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar, cast

import yaml

from licenseal.models import strip_url_credentials

__all__ = [
    "YAML_CONTENT_ERRORS",
    "ReadDiagnostic",
    "check_lockfile_version",
    "collect_read_diagnostics",
    "decode_lockfile_text",
    "decode_text",
    "followed_inside",
    "is_link",
    "links_inside",
    "load_json",
    "load_toml",
    "load_yaml",
    "read_bytes",
    "read_xml_bytes",
    "record_missing_lockfile",
    "record_parse_failure",
    "record_unexpected_type",
    "record_unfollowed_reference",
    "record_unlisted_dependencies",
    "record_unmapped_repositories",
    "record_unread_declaration",
    "record_unread_dependencies",
    "record_unread_entries",
    "record_walk_error",
    "rejected_path_reference",
    "root_table",
    "typed_field",
]

_T = TypeVar("_T")


# Largest manifest licenseal will read into memory. A real lockfile for a big
# monorepo runs to tens of megabytes; anything past this ceiling is either a
# mistake or a hand-crafted out-of-memory payload in a scanned repo, so it is
# recorded as a gap (incomplete analysis — surfaced, never silent) and skipped
# rather than buffered whole.
_MAX_MANIFEST_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class ReadDiagnostic:
    """A single non-fatal read/parse anomaly worth surfacing to the user.

    ``reason`` completes "``<path>``: ``<reason>``". ``is_gap`` marks whether a
    dependency-bearing file was *lost* (incomplete analysis → ``--strict``
    fails) versus merely *recovered with a caveat* (latin-1 fallback).
    ``missing_lockfile`` marks the gap :func:`record_missing_lockfile`
    records, the only one a flag can accept. ``hides_dependencies`` marks a
    gap that can keep a dependency the file declares out of the report.
    """

    path: Path
    reason: str
    is_gap: bool
    missing_lockfile: bool = False
    hides_dependencies: bool = False


_DIAGNOSTICS: contextvars.ContextVar[list[ReadDiagnostic] | None] = contextvars.ContextVar(
    "_READ_DIAGNOSTICS", default=None
)


@contextlib.contextmanager
def collect_read_diagnostics() -> Generator[list[ReadDiagnostic]]:
    """Activate the read-diagnostics sink for the enclosed block.

    Re-entrant like :func:`licenseal.discovery._walk.shared_walk_cache`: a
    nested call reuses the outer sink, so the CLI can wrap license detection,
    dependency discovery and the transitive walk and drain one combined list.
    The same ``(path, reason)`` may be appended more than once (a ``pom.xml`` is
    read by several passes) — de-duplicate at drain time.
    """
    existing = _DIAGNOSTICS.get()
    if existing is not None:
        yield existing
        return
    sink: list[ReadDiagnostic] = []
    token = _DIAGNOSTICS.set(sink)
    try:
        yield sink
    finally:
        _DIAGNOSTICS.reset(token)


def _record(
    path: Path,
    reason: str,
    *,
    is_gap: bool,
    missing_lockfile: bool = False,
    all_named: bool = False,
) -> None:
    """Record a diagnostic; ``all_named`` for a gap in a file whose dependencies are all known."""
    sink = _DIAGNOSTICS.get()
    if sink is not None:
        sink.append(
            ReadDiagnostic(
                path=path,
                reason=reason,
                is_gap=is_gap,
                missing_lockfile=missing_lockfile,
                hides_dependencies=is_gap and not all_named,
            )
        )


def partly_read_files(name: str) -> list[Path]:
    """The files called ``name`` with a gap that can hide a dependency they declare.

    None outside :func:`collect_read_diagnostics`, where nothing is recorded.
    """
    recorded = _DIAGNOSTICS.get() or []
    return [diag.path for diag in recorded if diag.hides_dependencies and diag.path.name == name]


def record_parse_failure(path: Path, fmt: str) -> None:
    """Record that ``path`` was read but couldn't be parsed as ``fmt`` (a gap).

    Used by callers whose parse step is separate from the read (e.g. the XML
    parsers, which decode bytes themselves). The structured loaders below
    (:func:`load_json` / :func:`load_toml` / :func:`load_yaml`) call this
    internally, so their callers only check for ``None``.
    """
    _record(path, f"is not valid {fmt}; skipped", is_gap=True)


def record_unexpected_type(path: Path, what: str) -> None:
    """Record that ``what`` in ``path`` has a type its format does not allow (a gap).

    A manifest that parses can still put a string where the format wants a
    table, or a number where it wants a version string. The parser reads such
    a value as absent and carries on with the rest of the file; this records
    it, so whatever the value was meant to declare is not lost silently.

    ``what`` comes from the parser's own vocabulary (``project.dependencies``,
    ``an entry of "packages"``), never from the manifest: one reason per
    section keeps a file with many bad entries to one line.
    """
    _record(path, f"{what} has an unexpected type; ignored", is_gap=True)


def typed_field(
    path: Path, table: dict[str, Any], key: str, kind: type[_T], what: str = ""
) -> _T | None:
    """Return ``table[key]`` when it is a ``kind``, else ``None``.

    A missing key and a null value both read as absent: neither can hold a
    dependency. A value of any other type is recorded as a gap named ``what``
    (the key itself when omitted).
    """
    value = table.get(key)
    if value is None or isinstance(value, kind):
        return value
    record_unexpected_type(path, what or key)
    return None


def root_table(path: Path, data: object) -> dict[str, Any] | None:
    """Return a parsed document's top level when it is a table, else ``None``.

    ``data`` is what :func:`load_json` or :func:`load_yaml` returned. ``None``
    is a file that failed to load (already recorded) or an empty document;
    any other non-table top level is recorded as a gap.
    """
    if isinstance(data, dict):
        return cast("dict[str, Any]", data)
    if data is not None:
        record_unexpected_type(path, "the top level")
    return None


# The bit of a Windows reparse tag that marks a reparse point as standing for
# another path: a symbolic link, a directory junction, a mount point. Without
# it the reparse point is the file or directory itself, kept elsewhere by a
# filesystem driver (a cloud-storage placeholder, a deduplicated file).
_NAME_SURROGATE = 0x20000000


def is_link(path: Path) -> bool:
    """True when ``path`` is a symbolic link, or on Windows a directory junction.

    What the link points at is not touched. Raises ``OSError`` when ``path``
    does not exist or cannot be examined. (``Path.is_junction`` exists from
    Python 3.12 on only.)
    """
    status = path.stat(follow_symlinks=False)
    reparse_tag = getattr(status, "st_reparse_tag", 0)
    return stat.S_ISLNK(status.st_mode) or bool(reparse_tag & _NAME_SURROGATE)


# The leading integer of a declared version: ``3``, ``"9.0"``, ``5.4``. Bounded,
# so a run of digits no interpreter will convert is simply not a version.
_VERSION_MAJOR_RE = re.compile(r"(\d{1,9})(?!\d)")


def check_lockfile_version(
    path: Path, declared: object, known: frozenset[int], *, unreadable_below: int = 0
) -> bool:
    """Record what a lockfile's declared version means; return whether to read it.

    ``declared`` is the version exactly as the lockfile gives it (``3``,
    ``"9.0"``, ``5.4``), compared by its major. ``known`` holds the majors
    the parser was written for. ``unreadable_below`` is passed only where an
    older format is known to be laid out in a way the parser does not read;
    without it the result is always True.

    * Not declared, or a known major: read, nothing recorded.
    * Older than ``unreadable_below``: recorded as a gap, and False is
      returned so the caller skips the file. The direct dependencies are
      then left to the registry walk.
    * Anything else (a newer major, or a value that is not on the list):
      read on a best-effort basis, with a diagnostic that is not a gap.
      Lockfile formats mostly stay readable across version bumps, and "not
      on the list" is not evidence that one does not. When a newer format
      really cannot be read, :func:`record_unread_entries` records that.
    """
    if declared is None:
        return True
    try:
        written = str(declared)
    except (ValueError, RecursionError):
        # An integer with more digits than the interpreter will write out (a
        # hexadecimal one is read whatever its length), or a nested value.
        written = ""
    match = _VERSION_MAJOR_RE.match(written)
    major = int(match.group(1)) if match else None
    if major in known:
        return True
    if major is not None and major < unreadable_below:
        _record(path, "declares a lockfile version that is not supported; skipped", is_gap=True)
        return False
    newer = major is not None and major > max(known)
    which = "newer than the parser knows" if newer else "the parser does not know"
    _record(
        path,
        f"declares a lockfile version {which}; read on a best-effort basis",
        is_gap=False,
    )
    return True


def record_unread_entries(path: Path, entries: int, read: int, what: str = "") -> None:
    """Record a gap when a lockfile has entries and the parser could read none.

    ``entries`` counts what the file holds where its packages go; ``read``
    counts those the parser recognised, including the ones it leaves out on
    purpose (the project's own packages, non-registry sources). Callers count
    before any dev, workspace, or orphan filtering: a lockfile that is read
    in full and then filters down to nothing is not a gap, and neither is
    one with no entries at all.

    A parser whose two counts are exact passes ``what``, its own words for an
    entry that is not read: a single one is then a gap, and the rest is read.
    """
    if entries and not read:
        _record(path, "holds no entry in a form that can be read; skipped", is_gap=True)
    elif what and read < entries:
        record_unread_declaration(path, what)


# A line git writes around the two sides of an unresolved merge.
_CONFLICT_MARKER_RE = re.compile(r"^(?:<{7}|>{7})(?: |$)", re.MULTILINE)


def decode_lockfile_text(path: Path) -> str | None:
    """:func:`decode_text` for a line-oriented lockfile.

    A file with merge-conflict markers holds both sides of an unresolved
    merge. A line parser would read past the markers, or read them as
    entries, and report a mixture of the two sides; the file is recorded as
    a gap and skipped instead. (A JSON, TOML, or YAML lockfile in that state
    does not parse, which is already a gap.)
    """
    text = decode_text(path)
    if text is not None and _CONFLICT_MARKER_RE.search(text):
        _record(path, "contains merge-conflict markers; skipped", is_gap=True)
        return None
    return text


# Manifests of tools that have no lockfile format licenseal reads. A project
# that uses one cannot supply a lockfile, so none is asked of it.
MANIFESTS_WITHOUT_LOCKFILE_FORMAT = frozenset({"pom.xml", "packages.config", "Makefile"})


def record_missing_lockfile(manifest: Path, *, off_registry: bool = False) -> None:
    """Record that ``manifest`` declares dependencies no lockfile covers.

    Those dependencies were resolved through the registry: the version of
    each one that is not pinned exactly, and every transitive dependency, is
    what the registry offers today, not what the project installs.

    With ``off_registry`` the dependencies come from a git repository, a
    URL, or a path, and no lockfile holds a row for them. Nothing is fetched
    for such a dependency, so what it depends on is listed nowhere.

    The manifest itself was read in full either way, so this is the one gap
    the user can accept (``check --no-require-lockfile``).
    """
    reason = (
        "declares off-registry dependencies that no lockfile records; "
        "what they depend on is not in this report"
        if off_registry
        else "declares dependencies that no lockfile covers; their versions and "
        "transitive dependencies are estimated from the registry"
    )
    _record(manifest, reason, is_gap=True, missing_lockfile=True, all_named=True)


def record_unread_dependencies(manifest: Path, name: str, version: str) -> None:
    """Record that the dependency list of a package could not be read (a gap).

    ``name`` at ``version`` is a package a registry walk reached from a
    direct dependency that ``manifest`` declares. The registry did not give
    its dependencies (a failed request, a response of another shape, a
    package with no version to ask about), so whatever it requires is
    missing from the scan. ``version`` is empty for a package without one.
    """
    package = f"{name} {version}" if version else name
    _record(
        manifest,
        f"the dependencies of {package} could not be read from the registry; "
        "its transitive dependencies may be missing",
        is_gap=True,
        all_named=True,
    )


def record_walk_error(directory: Path, exc: OSError) -> None:
    """Record that ``directory`` couldn't be traversed (a gap).

    A permission-denied / unreadable subtree is otherwise skipped silently,
    hiding any manifests it contains.
    """
    _record(
        directory,
        f"directory could not be traversed ({type(exc).__name__}); "
        "manifests under it were not scanned",
        is_gap=True,
    )


def record_unfollowed_reference(manifest: Path, value: str, why: str) -> None:
    """Record that ``manifest`` names a file that was not read (a gap).

    ``value`` is the reference as written, shown without the credentials of a
    URL, and ``why`` completes "which …": whatever that file declares is missing
    from the scan, and the gap is on the manifest that points at it.
    """
    shown = strip_url_credentials(value)
    _record(manifest, f"references {shown!r}, which {why}; not followed", is_gap=True)


def record_unlisted_dependencies(manifest: Path, why: str, remedy: str) -> None:
    """Record that what ``manifest``'s dependencies depend on is unknown (a gap).

    The manifest itself was read and its dependencies are in the report. What
    is missing is what some of them depend on, named neither by the manifest
    nor by a lockfile. ``why`` says which ones and why they cannot be listed;
    ``remedy`` says what makes the scan complete.
    """
    _record(
        manifest,
        f"{why}; what they depend on is not in this report ({remedy})",
        is_gap=True,
        all_named=True,
    )


def record_unmapped_repositories(
    manifest: Path, kinds: list[str], lockfile: str, registry: str
) -> None:
    """Record that ``manifest`` takes packages from repositories it does not name them for (a gap).

    ``kinds`` are the repository types as the manifest writes them. Which
    packages such a repository provides is learned by reading the repository,
    or from ``lockfile``. With neither, a requirement the repository
    satisfies looks like any other: it is looked up on ``registry``, and what
    comes back is the license of the registry package of that name, if there
    is one. The scan cannot say which rows those are, so the whole file is a
    gap.
    """
    listed = ", ".join(f"`{kind}`" for kind in kinds)
    _record(
        manifest,
        f"declares repositories ({listed}) without naming their packages, and no {lockfile} "
        "was read for it: those packages cannot be told from registry packages and may have "
        f"been resolved from {registry}",
        is_gap=True,
        all_named=True,
    )


def record_unread_declaration(
    manifest: Path, what: str, *, hidden: str = "dependencies", all_named: bool = False
) -> None:
    """Record that ``manifest`` declares dependencies in a form that is not read (a gap).

    The parser recognised a declaration, or code that produces some, and
    cannot read it: a value known only when the code of a Gemfile, a
    ``mix.exs``, a ``setup.py`` or a Makefile runs, a requirement line that
    is not a requirement. What could be read is in the report. ``what`` names
    the construct in the parser's own words; of the manifest's text it holds
    at most a coordinate or the start of a requirement line. ``hidden`` says
    which dependencies it can hide, when a lockfile lists the others, and
    ``all_named`` that it hides none: the report has the one it is about.
    """
    _record(
        manifest,
        f"holds {what}, which is not read; {hidden} may be missing or incomplete",
        is_gap=True,
        all_named=all_named,
    )


def rejected_path_reference(manifest: Path, value: str) -> bool:
    """Record a gap and return True when ``value`` is not a relative path.

    ``value`` is a path written inside ``manifest`` that a parser is about to
    follow (an MSBuild ``<Import>``, a Go workspace ``use`` directory, a
    requirements ``-r`` include). Only relative values are followed, ``..``
    segments included. A rooted, drive-qualified, UNC (``\\\\host\\share``,
    ``//host/share``) or device (``\\\\?\\``, ``\\\\.\\``) value is rejected: on
    Windows the first filesystem call on such a path — ``Path.resolve()``
    included — can reach a network share or a device.

    The check is lexical, so callers run it before joining ``value`` to
    anything. Backslashes are normalised first: the verdict is the same on
    Windows and POSIX.
    """
    normalized = value.replace("\\", "/")
    if normalized.startswith("/") or normalized[1:2] == ":":
        record_unfollowed_reference(manifest, value, "is not a relative path")
        return True
    return False


# The scanned directory of the scan in progress, the only one a symbolic link
# may lead into.
_SCAN_ROOT: contextvars.ContextVar[Path | None] = contextvars.ContextVar("_SCAN_ROOT", default=None)


@contextlib.contextmanager
def links_inside(scan_root: Path) -> Generator[None]:
    """Let :func:`read_bytes` follow a symbolic link that stays inside ``scan_root``.

    Outside this context no link is followed.
    """
    token = _SCAN_ROOT.set(scan_root)
    try:
        yield
    finally:
        _SCAN_ROOT.reset(token)


# Links followed on the way to one file. Linux gives up after as many.
_MAX_LINKS = 40


def _link_target(link: Path) -> Path | None:
    """Where the symbolic link ``link`` leads, or ``None`` when that is not in the scan."""
    scan_root = _SCAN_ROOT.get()
    if scan_root is None:
        return None
    return followed_inside(link.parent.resolve() / link.name, scan_root.resolve())


def followed_inside(path: Path, root: Path) -> Path | None:
    """Where ``path`` leads once its links are followed, or ``None`` when that is not in ``root``.

    ``Path.resolve`` would do, but it looks at every path on the way, and one
    outside the scanned directory can be a network share or a device. So the
    links are followed here, a path component at a time, and nothing outside
    ``root`` is looked at. ``path`` is absolute and ``root`` resolved. The
    result is spelled as it is on disk. Raises ``OSError`` when there is
    nothing at ``path``.
    """
    for _ in range(_MAX_LINKS):
        current = Path(path.anchor)
        parts = path.parts[1:]
        for index, part in enumerate(parts, 1):
            current = current.parent if part == ".." else current / part
            if root.is_relative_to(current):
                continue
            if not current.is_relative_to(root):
                return None
            if is_link(current):
                # Windows writes an absolute target as ``\\?\C:\...``. The
                # same prefix before anything else is a device or a share.
                target = re.sub(r"^\\\\\?\\(?=[A-Za-z]:)", "", os.readlink(current))
                path = current.parent.joinpath(target, *parts[index:])
                break
        else:
            return current.resolve() if current.is_relative_to(root) else None
    return None


# Bytes asked for at a time.
_CHUNK_BYTES = 1024 * 1024


def read_bytes(path: Path) -> bytes | None:
    """Read raw bytes; whatever keeps the file from being read is recorded as a gap.

    The byte-level primitive behind every loader here. What is in the scanned
    directory is not trusted, down to the kind of file. A symbolic link is
    followed only to a file inside the scanned directory. A file that is not
    a regular one is not opened: a pipe can keep the reader waiting for ever,
    a device can go on for ever. And the size cap counts the bytes read,
    since a file need not hold as many as it reports.
    """
    try:
        file = _link_target(path) if is_link(path) else path
        if file is None:
            _record(
                path,
                "is a symbolic link that does not lead to a file inside the scanned directory; "
                "skipped",
                is_gap=True,
            )
            return None
        if not stat.S_ISREG(file.stat(follow_symlinks=False).st_mode):
            _record(path, "is not a regular file; skipped", is_gap=True)
            return None
        data = bytearray()
        with file.open("rb") as stream:
            while chunk := stream.read(_CHUNK_BYTES):
                data += chunk
                if len(data) > _MAX_MANIFEST_BYTES:
                    _record(
                        path,
                        f"exceeds the {_MAX_MANIFEST_BYTES // (1024 * 1024)} MiB "
                        "manifest size cap; skipped",
                        is_gap=True,
                    )
                    return None
        return bytes(data)
    except OSError as exc:
        _record(path, f"could not be read ({type(exc).__name__}); skipped", is_gap=True)
        return None


# Byte-order marks that name a codec other than UTF-8. UTF-32 comes first
# because the UTF-32 LE BOM (``ff fe 00 00``) starts with the UTF-16 LE BOM
# (``ff fe``). The endianness-agnostic codecs (``utf-16`` / ``utf-32``) consume
# the BOM; the explicit ``-le`` / ``-be`` codecs would leave it in the decoded
# text as a leading U+FEFF.
_BOM_CODECS = (
    ((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE), "utf-32"),
    ((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE), "utf-16"),
)


def _holds_nul(path: Path, holds_nul: bool) -> bool:
    """Record a gap and return True when the text of ``path`` holds a NUL character."""
    if holds_nul:
        _record(
            path,
            "contains NUL characters and is not read as text "
            "(UTF-16 needs a byte-order mark); skipped",
            is_gap=True,
        )
    return holds_nul


def decode_text(path: Path, *, requires_utf8: str = "") -> str | None:
    """Decode a text manifest to ``str``, or ``None`` if it can't be read or decoded.

    Strategy — deterministic, so a file decodes identically on every machine
    (no locale lookup, no charset sniffing):

    1. **UTF-16 / UTF-32 BOM** → exact codec (Windows redirection). Bytes that
       aren't valid in the codec the BOM names (a truncated file, an unpaired
       surrogate) have no fallback: single-byte decoding of a two- or four-byte
       encoding recovers nothing, so the file is recorded as a gap.
    2. **UTF-8** (strict), stripping a UTF-8 BOM — the overwhelmingly common case.
    3. **latin-1** fallback — never raises, maps every byte 1:1, so ASCII-only
       dependency lines survive a stray non-UTF-8 byte in a comment. Recorded as
       a *recovered* (non-gap) diagnostic. A UTF-8 BOM doesn't change this: the
       same bytes recover the same way with or without one.

    ``requires_utf8`` names a format whose specification mandates UTF-8
    (``"TOML"``). Step 3 does not apply to it: bytes that are not valid UTF-8
    are not a document in that format, so the file is recorded as a gap. Steps
    1 and 2 are unchanged, so a file with a byte-order mark is still read in
    the encoding the mark names.

    A file whose text holds a NUL character is not text: it is recorded as a
    gap and skipped, wherever the character is. UTF-16 and UTF-32 without a
    byte-order mark are the common case (each ASCII character decodes with
    NUL characters beside it), and a line-oriented parser would otherwise
    match no line of such a file and read it as an empty one.

    We deliberately do *not* replicate pip's ``locale.getpreferredencoding()``
    fallback: it would make the same bytes decode differently across machines,
    breaking scan reproducibility.
    """
    data = read_bytes(path)
    if data is None:
        return None
    for boms, codec in _BOM_CODECS:
        if data.startswith(boms):
            try:
                text = data.decode(codec)
            except UnicodeDecodeError:
                label = codec.upper()
                _record(
                    path,
                    f"has a {label} byte-order mark but is not valid {label}; skipped",
                    is_gap=True,
                )
                return None
            return None if _holds_nul(path, "\x00" in text) else text
    # Without one of those marks a NUL character is a NUL byte, in UTF-8 and
    # in latin-1 alike. Checked first, so that a binary file is one gap and
    # is not also noted as recovered through latin-1.
    if _holds_nul(path, b"\x00" in data):
        return None
    try:
        # ``utf-8-sig`` strips a leading UTF-8 BOM and is plain UTF-8 without one.
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        if requires_utf8:
            _record(
                path, f"is not valid UTF-8, which {requires_utf8} requires; skipped", is_gap=True
            )
            return None
        _record(
            path,
            "decoded as latin-1 (not valid UTF-8); non-ASCII content may be wrong",
            is_gap=False,
        )
        return data.removeprefix(codecs.BOM_UTF8).decode("latin-1")


def read_xml_bytes(path: Path) -> bytes | None:
    """Read an XML manifest as raw bytes for an encoding-aware parser.

    XML is self-describing: ``ElementTree.fromstring`` honors the
    ``<?xml … encoding="…"?>`` prolog (or a BOM) when handed *bytes*, and
    defaults to UTF-8 when neither is present. Reading as UTF-8 text first would
    raise ``UnicodeDecodeError`` on a validly-encoded non-UTF-8 document and
    silently drop it. A read failure is recorded as a gap; the caller records
    any *parse* failure via :func:`record_parse_failure`.
    """
    return read_bytes(path)


# What ``yaml.safe_load`` raises on file content. Its constructors convert a
# scalar with ``int``, ``float``, ``chr``, ``datetime``, or a table lookup, and
# let what those raise on a value they cannot convert (a date in month 99, an
# integer past the interpreter's digit limit, ``!!bool x``) through as it is.
YAML_CONTENT_ERRORS = (
    yaml.YAMLError,
    ValueError,
    OverflowError,
    LookupError,
    AttributeError,
    RecursionError,
)


def load_json(path: Path) -> Any | None:
    """Read + parse a JSON manifest, recording a read or parse failure as a gap.

    Decoding goes through :func:`decode_text` (BOM-aware, latin-1 safety net),
    so a stray byte can't drop an otherwise-valid lockfile. A document nested
    past the interpreter's recursion limit, and one with an integer past its
    digit limit, are parse failures like any other.
    """
    raw = decode_text(path)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):  # JSONDecodeError is a ValueError subclass
        record_parse_failure(path, "JSON")
        return None


def load_toml(path: Path) -> dict[str, Any] | None:
    """Read + parse a TOML manifest, recording a read or parse failure as a gap.

    Decoding goes through :func:`decode_text` for its byte-order-mark
    handling: a manifest written through a Windows shell redirect arrives as
    UTF-16 or with a UTF-8 BOM, and ``tomllib`` accepts neither on its own.
    TOML mandates UTF-8, so there is no latin-1 recovery: a file without a
    UTF-16 / UTF-32 BOM that is not valid UTF-8 is recorded as a gap.
    """
    raw = decode_text(path, requires_utf8="TOML")
    if raw is None:
        return None
    try:
        return tomllib.loads(raw)
    except (ValueError, RecursionError):  # TOMLDecodeError is a ValueError subclass
        record_parse_failure(path, "TOML")
        return None


def load_yaml(path: Path) -> Any | None:
    """Read + parse a YAML manifest, recording a read or parse failure as a gap."""
    raw = decode_text(path)
    if raw is None:
        return None
    try:
        return yaml.safe_load(raw)
    except YAML_CONTENT_ERRORS:
        record_parse_failure(path, "YAML")
        return None
