"""CLI entry point for licenseal."""

from __future__ import annotations

import contextvars
import hashlib
import io
import os
import sys
import time
import urllib.request
from collections.abc import Generator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version
from importlib.resources import files
from pathlib import Path

import click
import httpx
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.text import Text

from licenseal.analysis.compatibility import _VERDICT_STRICTNESS, analyze, check_compatibility
from licenseal.discovery import ProjectLicense, detect_project_license, discover_all_dependencies
from licenseal.discovery._read import ReadDiagnostic, collect_read_diagnostics, followed_inside
from licenseal.discovery._walk import shared_walk_cache
from licenseal.discovery.php.lockfiles import read_composer_lock_licenses
from licenseal.models import (
    AnalysisReport,
    CompatibilityResult,
    CompatibilityVerdict,
    Dependency,
    DependencyGroup,
    Ecosystem,
    LicenseInfo,
    ReportDiagnostic,
)
from licenseal.report import (
    _printable,  # noqa: PLC2701
    render_check_failure,
    render_json,
    render_markdown,
    render_table,
)
from licenseal.resolvers.cran import fetch_cran_index, resolve_r_license
from licenseal.resolvers.crates_io import (
    _extract_pinned_version as _extract_rust_pinned_version,  # noqa: PLC2701
)
from licenseal.resolvers.crates_io import resolve_rust_license
from licenseal.resolvers.deps_dev import (
    _extract_pinned_version as _extract_go_pinned_version,  # noqa: PLC2701
)
from licenseal.resolvers.deps_dev import bulk_resolve_licenses, resolve_go_license
from licenseal.resolvers.hex import resolve_hex_license
from licenseal.resolvers.http import RegistryCache
from licenseal.resolvers.maven_central import resolve_maven_central_license
from licenseal.resolvers.npm_registry import (
    _extract_pinned_version as _extract_npm_pinned_version,  # noqa: PLC2701
)
from licenseal.resolvers.npm_registry import resolve_npm_license
from licenseal.resolvers.nuget import (
    _extract_pinned_version_nuget,  # noqa: PLC2701
    resolve_nuget_license,
)
from licenseal.resolvers.packagist import resolve_php_license
from licenseal.resolvers.pypi import (
    _extract_pinned_version as _extract_python_pinned_version,  # noqa: PLC2701
)
from licenseal.resolvers.pypi import resolve_python_license
from licenseal.resolvers.rubygems import (
    _extract_pinned_version as _extract_ruby_pinned_version,  # noqa: PLC2701
)
from licenseal.resolvers.rubygems import resolve_ruby_license
from licenseal.resolvers.version_selection import concrete_maven_version
from licenseal.review import (
    REVIEW_FILE_NAME,
    apply_reviewed_licenses,
    flagged_entries_from_json_report,
    flagged_entries_from_results,
    info_review_keys,
    load_review_file,
    merge_review_template,
    render_review_template,
    writable_entries,
)
from licenseal.transitive import (
    flag_version_estimate,
    resolve_declared_versions,
    resolve_transitive,
)

_STDERR_CONSOLE = Console(stderr=True)

_DEFAULT_MAX_WORKERS = 16
_DEFAULT_MAX_DEPTH = 50
_REGISTRY_HOSTS = [
    "pypi.org:443",
    "files.pythonhosted.org:443",
    "registry.npmjs.org:443",
    "crates.io:443",
    "api.deps.dev:443",
    "proxy.golang.org:443",
    "repo.maven.apache.org:443",
    # Fallback Maven registries — queried after Maven Central, for any POM
    # and for an artifact's ``maven-metadata.xml``, whenever Central gives
    # no usable body for it. See :data:`maven_central._FALLBACK_POM_REGISTRIES`
    # and docs/security/network.md for the inclusion criterion. The host check is
    # host:port-granular, so ``dl.google.com:443`` permits the whole host even
    # though licenseal only ever requests its ``/dl/android/maven2`` path — it
    # is the broadest entry here, included solely for that Maven mirror.
    "dl.google.com:443",
    "repo.jenkins-ci.org:443",
    # NuGet flatcontainer — canonical .NET package registry. Serves the
    # raw .nuspec XML at the v3-flatcontainer endpoint; see
    # :mod:`resolvers.nuget` and docs/security/network.md.
    "api.nuget.org:443",
    # Packagist v2 metadata — canonical Composer / PHP package registry.
    # Serves per-package version-history JSON at /p2/{vendor}/{package}.json.
    # Donation-funded; the PHP resolver is lockfile-first to minimise load.
    "repo.packagist.org:443",
    # RubyGems v2/v1 metadata — canonical Ruby package registry. Serves
    # per-version JSON at /api/v2/rubygems/{name}/versions/{version}.json
    # and latest-version JSON at /api/v1/gems/{name}.json. See
    # docs/security/network.md.
    "rubygems.org:443",
    # hex.pm — canonical Hex (Elixir / Erlang) package registry. Serves
    # package metadata at /api/packages/{name} (license + links + latest
    # version) and release edges at /api/packages/{name}/releases/{version}.
    # deps.dev does not index Hex, so this is the only source. See
    # docs/security/network.md.
    "hex.pm:443",
    # cran.r-project.org — official CRAN. licenseal fetches the PACKAGES index
    # (License + dependency edges for every current package) once per scan and
    # resolves all R packages locally from it — no per-package requests, no
    # community mirror. deps.dev does not index CRAN. See
    # docs/security/network.md.
    "cran.r-project.org:443",
]
_REQUEST_TIMEOUT_SECONDS = 10.0
_PROJECT_URL = "https://github.com/shcherbak-ai/licenseal"
_REGISTRY_HOSTS_HINT = (
    f"licenseal requires pypi.org:443, files.pythonhosted.org:443, "
    f"registry.npmjs.org:443, crates.io:443, api.deps.dev:443, "
    f"proxy.golang.org:443, repo.maven.apache.org:443, "
    f"dl.google.com:443, repo.jenkins-ci.org:443, api.nuget.org:443, "
    f"repo.packagist.org:443, rubygems.org:443, hex.pm:443, and "
    f"cran.r-project.org:443. "
    f"See {_PROJECT_URL}/blob/main/SECURITY.md#network-egress"
)


@click.group()
@click.version_option(package_name="licenseal")
def main() -> None:
    """licenseal - License compatibility checker for your project's dependencies."""
    # Ahead of every command: whatever one writes to stdout goes through it.
    _replace_unencodable_on_stdout()


@contextmanager
def _file_errors(attempted: str, path: Path) -> Generator[None]:
    """Turn a file-system error in the enclosed block into an error that names ``path``.

    ``attempted`` says in the infinitive what the block does with the path.
    """
    try:
        yield
    except OSError as exc:
        raise click.ClickException(
            f"Failed to {attempted} {_printable(str(path))}: {_printable(str(exc))}"
        ) from exc


def _package_version() -> str:
    """Return the installed package version for request identification."""
    try:
        return version("licenseal")
    except PackageNotFoundError:
        return "0.0.0"


def _http_headers(command_name: str) -> dict[str, str]:
    """Build polite HTTP headers for registry requests."""
    return {
        "Accept": "application/json",
        "User-Agent": f"licenseal/{_package_version()} ({_PROJECT_URL}; {command_name})",
    }


class _UnlistedHostError(RuntimeError):
    """A request to a scheme, host, or port outside ``_REGISTRY_HOSTS``; it stops the scan.

    Not an ``httpx.RequestError``, which the fetch helpers turn into a failed
    lookup: a refused request must abort the scan, never read as UNKNOWN.
    """


def _refuse_unlisted_host(request: httpx.Request) -> None:
    """Refuse a request that is not HTTPS to a host and port of ``_REGISTRY_HOSTS``.

    A request hook of the registry client: httpx runs it before each request is
    sent, a redirect's included, and it reads the host the request names, not a
    proxy that carries it. The host is read in the ASCII form that is sent
    (``raw_host``), so the error shows an international name for what it is.
    """
    url = request.url
    host = url.raw_host.decode("ascii")
    port = (443 if url.scheme == "https" else 80) if url.port is None else url.port
    if url.scheme != "https" or f"{host}:{port}" not in _REGISTRY_HOSTS:
        raise _UnlistedHostError(f"{url.scheme}://{host}:{port}")


def _proxy_setting() -> tuple[str, str]:
    """The proxy set for registry requests and where it is set, or two empty strings.

    ``HTTPS_PROXY``, else ``ALL_PROXY``, else the system's proxy settings on
    Windows and macOS. Not ``urllib.request.getproxies``, which skips the
    system's settings as soon as the environment holds any proxy variable, so
    that ``NO_PROXY`` alone would turn the system's proxy off.
    """
    environment = urllib.request.getproxies_environment()
    for scheme, variable in (("https", "HTTPS_PROXY"), ("all", "ALL_PROXY")):
        if scheme in environment:
            return environment[scheme], variable
    # Each exists on its own system only.
    for reader in ("getproxies_registry", "getproxies_macosx_sysconf"):
        if hasattr(urllib.request, reader):
            system = getattr(urllib.request, reader)()
            return system.get("https", ""), "the system's proxy settings"
    return "", ""


def _proxy_url(proxy: str, source: str) -> httpx.URL:
    """The URL of ``proxy``, or an error that names ``source``, where it is set.

    A proxy can hold a password, and what httpx says about a URL it cannot read
    can quote a part of one, so neither is in the message.

    httpx takes a host that no name lookup does, one with an empty label or a
    label of more than 63 characters. Python encodes the host with the ``idna``
    codec to look it up, and the error it raises then is not one of a failed
    request.
    """
    reason = "it is not a valid URL"
    try:
        url = httpx.URL(proxy if "://" in proxy else f"http://{proxy}")
        url.raw_host.decode("ascii").encode("idna")
    except (httpx.InvalidURL, UnicodeError):
        url = httpx.URL()
    if url.raw_host and (url.port is None or 0 < url.port <= 65535):
        if url.scheme in ("http", "https"):
            return url
        reason = "only HTTP and HTTPS proxies are supported"
    raise click.ClickException(f"Cannot use the proxy from {source}: {reason}.")


def _is_exempt(rule: str, no_proxy: str) -> bool:
    """Whether ``no_proxy``, a ``NO_PROXY`` value, lists ``rule``, a ``host:port``.

    Read as curl and Python's urllib read it: the entries are separated by
    commas or spaces, a name covers itself and its subdomains, ``*`` covers
    every host, and an entry with a port covers that port only. ``*.name``
    covers the subdomains alone. Not ``urllib.request.proxy_bypass``, which on
    Windows and macOS reads the system's exception list and looks each host up
    in DNS to match it.
    """
    host, _, port = rule.rpartition(":")
    for entry in no_proxy.lower().replace(",", " ").split():
        name, _, only_port = entry.partition(":")
        if only_port not in ("", port):
            continue
        if name == "*":
            return True
        name = name.strip(".")
        if host.endswith(name[1:]) if name.startswith("*.") else f".{host}".endswith(f".{name}"):
            return True
    return False


def _registry_client(command_name: str) -> httpx.Client:
    """Build the registry client, which sends requests to ``_REGISTRY_HOSTS`` only.

    licenseal picks the proxy itself (:func:`_proxy_setting`). A registry host
    that ``NO_PROXY`` lists is reached directly. The client is handed its
    transports, so it reads no proxy setting of its own.

    The transports keep httpx's ``trust_env`` default, which honors
    ``SSL_CERT_FILE`` and ``SSL_CERT_DIR``, as a proxy that inspects TLS needs.
    No credentials are read: httpx (>=0.28) reads ``~/.netrc`` only through an
    explicit ``NetRCAuth``, which licenseal does not use, and licenseal sets no
    ``Authorization`` header. A proxy sees only the package-coordinate requests
    every registry sees.
    """
    proxy, source = _proxy_setting()
    no_proxy = urllib.request.getproxies_environment().get("no", "")
    bypassed = [rule for rule in _REGISTRY_HOSTS if _is_exempt(rule, no_proxy)]
    try:
        direct = httpx.HTTPTransport()
    except OSError as exc:  # a file that is missing, or that holds no certificate
        raise click.ClickException(
            f"Failed to load the certificates of SSL_CERT_FILE or SSL_CERT_DIR: {exc}"
        ) from exc
    transport = direct
    if proxy and len(bypassed) < len(_REGISTRY_HOSTS):
        transport = httpx.HTTPTransport(proxy=_proxy_url(proxy, source))
    return httpx.Client(
        timeout=_REQUEST_TIMEOUT_SECONDS,
        headers=_http_headers(command_name),
        transport=transport,
        mounts={f"all://{rule.rpartition(':')[0]}": direct for rule in bypassed},
        event_hooks={"request": [_refuse_unlisted_host]},
    )


def _worker_count(dep_count: int, max_workers: int) -> int:
    """Cap concurrency to the number of dependencies being resolved.

    Floored at 1 because ``ThreadPoolExecutor(max_workers=0)`` raises
    ``ValueError``. Callers normally short-circuit before this is reached
    on empty deps, but this guard keeps a future caller from tripping it.
    """
    return max(1, min(dep_count, max_workers))


class _PhaseTimings:
    """Wall-clock per scan phase, for the end-of-scan timing summary.

    Companion to the per-host traffic summary: the host counts say *where*
    the requests went, this says *which phase* the wall-clock went to
    (discovery vs. transitive walk vs. batch pre-pass vs. per-dep
    resolution), so a slow scan explains itself without profiling.
    """

    def __init__(self) -> None:
        self.entries: list[tuple[str, float]] = []

    def record(self, name: str, seconds: float) -> None:
        """Record one completed phase's duration."""
        self.entries.append((name, seconds))

    @contextmanager
    def phase(self, name: str) -> Generator[None]:
        """Time the enclosed block and record it under ``name``."""
        started = time.perf_counter()
        try:
            yield
        finally:
            self.record(name, time.perf_counter() - started)

    def summary_line(self) -> str:
        """Render the recorded phases as a single stderr summary line."""
        joined = ", ".join(f"{name} {seconds:.1f}s" for name, seconds in self.entries)
        return f"Phase timings: {joined}"


def _should_fail(report: AnalysisReport, strict: bool, *, had_analysis_gaps: bool = False) -> bool:
    """Return whether the command should exit non-zero.

    Reviewed deps are excluded from the failure check. A reviewed entry
    (``licenseal.review.toml`` stanza applied) is the user's explicit
    accept-and-document mechanism — the rationale lives in the ``note``
    field. Without this filter, a reviewed warning would force the user
    into one of three bad options: un-review (lose the audit trail),
    override ``license`` to something it isn't (audit fraud), or
    ``--no-strict`` (lose the CI gate entirely). Filtering reviewed
    entries lets all three properties coexist.

    ``had_analysis_gaps`` is set when a manifest couldn't be read or parsed
    (a dependency-bearing file lost to the scan), or has no lockfile while
    one is required. That's an *incomplete analysis* — morally an UNKNOWN,
    since the scan can't vouch for what it never saw — so ``--strict`` fails
    on it just like an unknown license.
    """
    return bool(_failing_results(report, strict)) or (strict and had_analysis_gaps)


def _failing_results(report: AnalysisReport, strict: bool) -> list[CompatibilityResult]:
    """The unreviewed findings that fail the check.

    Violations always; warnings and unknowns only under ``--strict``. Shared
    by ``_should_fail`` and the failure message, so the two can't disagree.
    """
    buckets = [report.violations]
    if strict:
        buckets += [report.warnings, report.unknown]
    return [r for bucket in buckets for r in bucket if not r.license_info.reviewed]


def _registries_unreachable(
    license_infos: list[LicenseInfo], *, attempted: int, answered: bool
) -> bool:
    """Return whether no registry answered the scan and nothing resolved.

    True only when the scan issued at least one registry request, *not one*
    got an answer, and *not one* dependency resolved from any source.
    That is a tooling failure ("the scan couldn't run") — no network, a proxy /
    firewall blocking egress, or a registry-wide outage — not a license finding,
    so it is handled as a hard error regardless of ``--strict``. Otherwise the
    whole dependency set would render as UNKNOWN and pass silently under
    ``--no-strict``: a green CI that audited nothing.

    What the registries answered, not ``from_registry`` alone, is what makes this
    safe: a project whose only deps are unresolvable in principle (git / path /
    workspace specs, a private package, or a metadata fetch that returned 200 but
    matched no version) also has every ``from_registry`` False, yet the registry
    answered. ``answered`` is that reached-but-unresolved case: a usable body, or
    a 404, which says that the registry has no such package
    (``RegistryCache.fetches_answered``). ``attempted == 0`` catches the
    issued-no-request case (deps short-circuited, or resolved from a lockfile /
    batch / index with no per-dep fetch); and the ``from_registry`` guard keeps a
    partial outage — some deps resolved via the batch, the tail's per-package
    fetches failed — on the normal per-dep UNKNOWN / strict path instead of
    failing the whole scan.

    Any other failed fetch is no answer: a connection error, a timeout, a server
    error after the retries, a body that cannot be read, and a refusal such as
    403, which a filtering proxy gives in the registry's place.
    """
    if not license_infos:
        return False
    if attempted == 0 or answered:
        return False
    return not any(li.from_registry for li in license_infos)


def _resolve_excludes(project_path: Path, exclude_dirs: tuple[str, ...]) -> frozenset[Path]:
    """Resolve each ``--exclude-dirs`` value against ``project_path`` to an absolute path.

    Each value is comma-split first so the user can pass either form:
    ``--exclude-dirs a,b`` (one invocation, multiple paths) or
    ``--exclude-dirs a --exclude-dirs b`` (Click multiple=True repetition).
    Non-existent paths are kept as-is (resolved with ``strict=False``) so a
    user-supplied path that doesn't match anything just no-ops, matching
    gitignore semantics.
    """
    resolved: set[Path] = set()
    for value in exclude_dirs:
        for raw in value.split(","):
            piece = raw.strip()
            if not piece:
                continue
            candidate = Path(piece)
            if not candidate.is_absolute():
                candidate = project_path / candidate
            # Not ``Path.resolve``, which before Python 3.13 raises on a loop of links.
            with _file_errors("find the --exclude-dirs path", candidate):
                resolved.add(Path(os.path.realpath(candidate)))
    return frozenset(resolved)


# Longest declared license value echoed in full; a manifest can hold a whole
# license text where an identifier belongs.
_MAX_SHOWN_LICENSE_CHARS = 80


def _shown_license(declared: str) -> str:
    """A declared license value for a one-line message: one line, capped, quoted."""
    text = " ".join(_printable(declared).split())
    if len(text) > _MAX_SHOWN_LICENSE_CHARS:
        text = text[: _MAX_SHOWN_LICENSE_CHARS - 3] + "..."
    return f"'{text}'"


def _project_license_assumption(detected: ProjectLicense) -> str:
    """Say why ``Proprietary`` is assumed, or return ``""`` when a manifest decides.

    One phrase for the stderr line and for the table and Markdown reports, so
    that a saved report says what the scan said.
    """
    if detected.source:
        return ""
    if detected.declared:
        return f"{detected.declared[0][0]} declares no recognised license"
    return "no manifest in the scanned directory declares a license"


def _detect_project_license(project_path: Path, exclude_paths: frozenset[Path]) -> ProjectLicense:
    """Detect the project's own license and say on stderr where it came from.

    Every verdict depends on this value, so the scan names the file that
    supplied it, or says that ``Proprietary`` is assumed. A declared value
    that is not a recognised license, and manifests that disagree, are warned
    about: either one means the license the scan judges against may not be
    the one the project has.
    """
    detected = detect_project_license(project_path, exclude_paths=exclude_paths)
    declared = [
        (_printable(manifest), _shown_license(value)) for manifest, value in detected.declared
    ]
    if declared and not detected.source:
        manifest, value = declared[0]
        click.echo(
            f"Warning: {manifest} declares the license {value}, which is not a recognised "
            "license; dependencies are checked against Proprietary.",
            err=True,
        )
    if len(declared) > 1:
        each = ", ".join(f"{manifest} declares {value}" for manifest, value in declared)
        click.echo(
            f"Warning: manifests in the scanned directory declare different licenses: {each}; "
            f"the first, {declared[0][0]}, decides.",
            err=True,
        )
    if detected.source:
        click.echo(
            f"Project license: {_printable(detected.license)} "
            f"(from {_printable(detected.source)}).",
            err=True,
        )
    else:
        assumption = _printable(_project_license_assumption(detected))
        assumed = f"Project license: Proprietary (assumed: {assumption})."
        if not declared:
            assumed += " Scanning a subproject with --path uses that subproject's license."
        click.echo(assumed, err=True)
    return detected


def _read_diagnostics_view(
    diagnostics: list[ReadDiagnostic], project_path: Path, *, require_lockfile: bool = True
) -> list[ReportDiagnostic]:
    """Dedup + relativize raw read diagnostics into report-facing values.

    De-duplicates ``(path, reason)`` — a single ``pom.xml`` is read by several
    passes, so the same anomaly can be recorded more than once — and shows paths
    relative to the scan root when possible. Shared by the stderr drain and the
    JSON report's ``diagnostics`` array so both see exactly the same set.

    A manifest that lacks a lockfile is a gap while ``require_lockfile``
    holds; without it the same diagnostic is reported as an ``"estimate"``.
    """
    seen: set[tuple[str, str]] = set()
    view: list[ReportDiagnostic] = []
    for diag in diagnostics:
        try:
            shown = diag.path.relative_to(project_path).as_posix()
        except ValueError:
            shown = str(diag.path)
        if (shown, diag.reason) in seen:
            continue
        seen.add((shown, diag.reason))
        if diag.missing_lockfile and not require_lockfile:
            severity = "estimate"
        else:
            severity = "gap" if diag.is_gap else "recovered"
        view.append(ReportDiagnostic(path=shown, reason=diag.reason, severity=severity))
    return view


def _echo_read_diagnostics(view: list[ReportDiagnostic]) -> int:
    """Echo a deduped diagnostics view to stderr; return the distinct-gap count.

    A *silent* skip is a silent false-negative (a dropped dependency reads as
    "no problem"), so every anomaly is echoed. Returns the number of distinct
    manifests lost to *gaps* (unreadable / unparseable / blind subtree, or
    no lockfile when one is required), excluding *recoveries* (a latin-1
    fallback, a lockfile in an unknown version read on a best-effort basis)
    and accepted *estimates* — the caller folds this into the ``--strict``
    exit decision and a one-line summary.

    A path is a name on disk and a reason quotes names from manifests and
    registries, so both are printed escaped, as the reports print them.
    """
    gap_paths: set[str] = set()
    for diag in view:
        click.echo(f"Warning: {_printable(diag.path)}: {_printable(diag.reason)}", err=True)
        if diag.severity == "gap":
            gap_paths.add(diag.path)
    return len(gap_paths)


def _echo_rate_limit_pause(host: str, seconds: float) -> None:
    """Say on stderr that requests to ``host`` wait for its rate limit to reset.

    Called from a worker thread, possibly while a progress display is live.
    The line goes through the console that draws those displays, which prints
    it above a live one and redraws the display below it; a direct write to
    stderr would land inside the display. Off a terminal no display is drawn
    and the line is printed as it is.
    """
    _STDERR_CONSOLE.print(
        Text(
            f"{host} rate limit reached: pausing {host} requests for "
            f"{max(1, round(seconds))}s until it resets."
        ),
        soft_wrap=True,
    )


def _off_registry_license_info(dep: Dependency) -> LicenseInfo:
    """UNKNOWN for a dependency that does not come from a registry.

    A dependency with an ``origin`` (a git repository, a direct URL, a path
    that the scan does not read) has no registry record, and a registry
    package of the same name is a different package. Nothing is requested
    for it. ``resolved_version`` is the version a lockfile records for it,
    empty otherwise.
    """
    pinned = dep.version_constraint.startswith("==")
    return LicenseInfo(
        dependency=dep,
        license_id="UNKNOWN",
        license_raw="",
        resolved_version=dep.version_constraint[2:].strip() if pinned else "",
        from_registry=False,
    )


def _license_preference(info: LicenseInfo, project_license: str) -> tuple[bool, int, bool, str]:
    """Sort key among the results of one row: the first one's license is reported.

    Two lookups of one version can differ: a range is answered by the package's
    registry, a pin by the deps.dev batch. The lookup of a declaration that pins
    the version goes first, then the stricter verdict, so the row does not
    depend on the order in which the manifests are read.
    """
    verdict = check_compatibility(project_license, info).verdict
    return (
        info.dependency.version_estimated,
        -_VERDICT_STRICTNESS[verdict],
        info.license_estimated,
        info.license_id,
    )


def _merge_duplicate_rows(
    license_infos: list[LicenseInfo], project_license: str
) -> list[LicenseInfo]:
    """Report one row per package, resolved version, and origin.

    Every declared constraint is resolved, and walked, on its own. What two
    of them resolve to can be the same thing: two ranges that select one
    version, in a scan without the transitive stage and its dedupe, or two
    requirements that select none. Results that agree on ecosystem, package
    identity, resolved version (an empty one included), and origin are one
    row, which a reader of the table could not tell apart anyway: the row
    of the first declaration among them (the first result at the lowest
    depth, a PROD one before a DEV one, with its ``source``), PROD when any
    of them is, with the extras of all. A merged transitive lists the direct
    ancestors of all; a direct dep has none. Its version is an estimate only
    when every one is. Its license is that of :func:`_license_preference`.

    The first result of each row keeps its place in the list.
    """
    rows: dict[tuple[Ecosystem, str, str, str], list[LicenseInfo]] = {}
    for info in license_infos:
        dep = info.dependency
        rows.setdefault(
            (dep.ecosystem, dep.registry_identity, info.resolved_version, dep.origin), []
        ).append(info)
    out: list[LicenseInfo] = []
    for same in rows.values():
        deps = [info.dependency for info in same]
        first = min(
            same,
            key=lambda info: (
                info.dependency.depth,
                info.dependency.group == DependencyGroup.DEV,
            ),
        )
        if len(same) == 1:
            out.append(first)
            continue
        ancestors = first.dependency.direct_ancestors
        if first.dependency.depth:
            ancestors = tuple(sorted({name for dep in deps for name in dep.direct_ancestors}))
        merged = replace(
            first.dependency,
            group=(
                DependencyGroup.PROD
                if any(dep.group == DependencyGroup.PROD for dep in deps)
                else DependencyGroup.DEV
            ),
            direct_ancestors=ancestors,
            extras=frozenset().union(*(dep.extras for dep in deps)),
            version_estimated=all(dep.version_estimated for dep in deps),
        )
        # Judged in the group of the row, which decides the verdict with the license.
        found = min(
            same,
            key=lambda info: _license_preference(
                replace(info, dependency=replace(info.dependency, group=merged.group)),
                project_license,
            ),
        )
        out.append(replace(found, dependency=merged))
    return out


def _echo_missing_lockfiles(diagnostics: list[ReadDiagnostic], *, require_lockfile: bool) -> None:
    """Say what a scan without a lockfile means and how to settle it.

    One stderr line for all the manifests recorded as lacking a lockfile,
    after the per-file warnings: the report is estimated or incomplete for
    them (each file's own warning says which), and the user either commits a
    lockfile or accepts that.
    """
    count = len({diag.path for diag in diagnostics if diag.missing_lockfile})
    if not count:
        return
    estimated = (
        f"Warning: {count} manifest(s) declare dependencies that no lockfile covers, so the "
        "report is estimated or incomplete for them"
    )
    if require_lockfile:
        click.echo(
            f"{estimated}. Commit a lockfile, or pass --no-require-lockfile to accept that.",
            err=True,
        )
    else:
        click.echo(
            f"{estimated} (accepted by --no-require-lockfile). Commit a lockfile for an "
            "exact report.",
            err=True,
        )


def _resolve_license_infos(
    deps: list[Dependency],
    max_workers: int,
    command_name: str,
    *,
    transitive: bool,
    project_path: Path,
    include_dev: bool,
    max_depth: int,
    all_direct_deps: list[Dependency],
    exclude_paths: frozenset[Path],
    timings: _PhaseTimings,
) -> list[LicenseInfo]:
    """Resolve dependency licenses from registries.

    With `transitive=True`, the dep list is first expanded via lockfile-first
    transitive resolution (`licenseal.transitive.resolve_transitive`) before
    license resolution. Without it, `deps` are resolved as declared, and each
    one whose constraint is not an exact pin is marked `version_estimated`.
    `all_direct_deps` is the unfiltered direct-dep list
    (both prod and dev) — the lockfile path needs it to attribute group by
    reachability and to drop dev-only chains when `include_dev=False`. The
    transitive walk shares the registry client, so its requests pass the same
    host check.

    ``timings`` collects per-phase wall-clock for the caller's end-of-scan
    summary.
    """
    # licenseal must work behind a corporate egress proxy, common in the
    # compliance-focused orgs that run it.
    try:
        with _registry_client(command_name) as client:
            # One URL cache for the whole scan. The walker hammers a
            # narrow set of URLs (popular transitives are referenced by
            # many parents at different specs), and the license-resolution
            # pass then hits the same URLs again.
            # Sharing one cache between the two phases turns the second
            # wave of fetches into in-memory dict lookups. See
            # `licenseal.resolvers.http.RegistryCache`.
            registry_cache = RegistryCache(on_rate_limit_pause=_echo_rate_limit_pause)
            if transitive:
                # Indeterminate progress: BFS frontier is open-ended, total
                # only known once the walk terminates. Single in-place line.
                with (
                    timings.phase("transitive walk"),
                    Progress(
                        SpinnerColumn(),
                        TextColumn("[progress.description]{task.description}"),
                        TimeElapsedColumn(),
                        console=_STDERR_CONSOLE,
                        transient=True,
                    ) as walk_progress,
                ):
                    walk_task = walk_progress.add_task("Walking dep tree...", total=None)

                    def _on_wave(count: int) -> None:
                        walk_progress.update(
                            walk_task,
                            description=f"Walking dep tree: {count} deps resolved",
                        )

                    # Every per-ecosystem ``find_*_lockfiles`` probe inside
                    # resolve_transitive walks the project tree; share a single
                    # walk across them so the transitive layer doesn't re-walk
                    # once per ecosystem (same regression the discovery phase had).
                    with shared_walk_cache():
                        deps = resolve_transitive(
                            all_direct_deps,
                            project_path,
                            include_dev=include_dev,
                            max_depth=max_depth,
                            client=client,
                            max_workers=max_workers,
                            fetcher=registry_cache.fetch,
                            pom_fetcher=registry_cache.fetch_text,
                            on_wave=_on_wave,
                            exclude_paths=exclude_paths,
                        )
            else:
                # What a ``pom.xml`` inherits from its parents, versions
                # and dependencies, is read as in a transitive scan; only
                # the parent and BOM POMs are fetched for it.
                deps = resolve_declared_versions(
                    deps,
                    project_path,
                    include_dev=include_dev,
                    client=client,
                    pom_fetcher=registry_cache.fetch_text,
                    exclude_paths=exclude_paths,
                )
                if not deps and not registry_cache.fetches_attempted:
                    return []
                # No lockfile is consulted here: a direct dep declared with a
                # range, or with no constraint, is reported at the version
                # its registry lookup picks.
                deps = [flag_version_estimate(dep) for dep in deps]

            # Cross-ecosystem batch pre-pass against ``api.deps.dev``'s
            # ``/v3alpha/versionbatch`` endpoint. Each POST returns at
            # most 100 entries (server-side cap, verified empirically —
            # see ``resolvers.deps_dev._BATCH_CHUNK_SIZE``), so a scan of
            # N batchable deps takes ⌈N/100⌉ POSTs; every ecosystem's
            # chunks fan out through one shared threadpool (capped at
            # ``_BATCH_MAX_WORKERS``) so polyglot scans overlap their batch
            # POSTs instead of paying one sequential pool round per
            # ecosystem. The result is one ``(name, version)``-keyed cache
            # per ecosystem; per-dep resolution checks it first and falls
            # back to the per-package official-registry resolver when the
            # batch entry is absent or came back without licenses
            # ("non-standard" included).
            #
            # For Go, ``None`` cache entries are authoritative (deps.dev
            # IS the canonical source for Go licenses): "version doesn't
            # exist on deps.dev" → return UNKNOWN without further fetch.
            # For Python/npm/Rust/Java/NuGet/Ruby, ``None`` is only
            # advisory: the official registries remain authoritative and
            # the per-package fallback runs. (.NET follows the same order:
            # the batch cache is checked first, and on a miss
            # ``resolve_nuget_license`` reads the NuGet flatcontainer
            # ``.nuspec``, then the deps.dev single-version GET.)
            #
            # A dependency with an origin (a git repository, a direct URL, a
            # path) is not a registry package: it is left out of every
            # request, here and below.
            batch_pre_pass_started = time.perf_counter()
            registry_deps = [d for d in deps if not d.origin]
            batch_caches = bulk_resolve_licenses(
                {
                    "GO": [d for d in registry_deps if d.ecosystem == Ecosystem.GO],
                    "PYPI": [d for d in registry_deps if d.ecosystem == Ecosystem.PYTHON],
                    "NPM": [d for d in registry_deps if d.ecosystem == Ecosystem.NPM],
                    "CARGO": [d for d in registry_deps if d.ecosystem == Ecosystem.RUST],
                    "MAVEN": [d for d in registry_deps if d.ecosystem == Ecosystem.JAVA],
                    "NUGET": [d for d in registry_deps if d.ecosystem == Ecosystem.DOTNET],
                    "RUBYGEMS": [d for d in registry_deps if d.ecosystem == Ecosystem.RUBY],
                },
                client,
                max_workers=max_workers,
            )
            go_batch_cache = batch_caches["GO"]
            python_batch_cache = batch_caches["PYPI"]
            npm_batch_cache = batch_caches["NPM"]
            rust_batch_cache = batch_caches["CARGO"]
            java_batch_cache = batch_caches["MAVEN"]
            dotnet_batch_cache = batch_caches["NUGET"]
            ruby_batch_cache = batch_caches["RUBYGEMS"]

            # PHP lockfile-license pre-pass. composer.lock is unique among
            # supported lockfiles in embedding a structured SPDX ``license``
            # field per package, so this map lets the Packagist resolver
            # answer most queries without any HTTP fetch. deps.dev does NOT
            # index Packagist (only Cargo / Go / Maven / npm / NuGet / PyPI /
            # RubyGems), and Packagist has no batch endpoint — the lockfile
            # map is the equivalent batch-style pre-pass for PHP.
            php_lockfile_licenses = read_composer_lock_licenses(
                project_path, exclude_paths=exclude_paths
            )

            # R / CRAN license pre-pass. CRAN publishes the official PACKAGES
            # index (License + dependency edges for every current package);
            # fetch + parse it once here so the per-dep resolver is a local map
            # lookup with no per-package requests. deps.dev doesn't index CRAN,
            # so this index is the official equivalent of a batch pre-pass.
            r_deps = [d for d in registry_deps if d.ecosystem == Ecosystem.R]
            cran_index = (
                fetch_cran_index(client, fetcher=registry_cache.fetch_text) if r_deps else {}
            )
            # The PHP lockfile map and CRAN index above are the batch-style
            # pre-passes for ecosystems deps.dev doesn't cover, so they share
            # the phase with the deps.dev versionbatch POSTs.
            timings.record("batch pre-pass", time.perf_counter() - batch_pre_pass_started)

            def _from_advisory_cache(
                cache: dict[tuple[str, str], LicenseInfo | None],
                dep: Dependency,
                pinned: str | None,
            ) -> LicenseInfo | None:
                """Look up the deps.dev batch result for non-authoritative ecosystems.

                Returns the rebound ``LicenseInfo`` when the batch produced a
                real SPDX answer; returns ``None`` so the caller can fall
                back to the per-package official-registry resolver when the
                batch entry is missing, explicitly ``None`` (deps.dev says
                "version doesn't exist" — not authoritative for these
                ecosystems), or carries ``license_id == "UNKNOWN"`` (deps.dev
                had the version but no license data, or an array with a
                ``"non-standard"`` entry).
                """
                if pinned is None:
                    return None
                cached = cache.get((dep.name, pinned))
                if cached is None or cached.license_id == "UNKNOWN":
                    return None
                return replace(cached, dependency=dep)

            def _resolve(dep: Dependency) -> LicenseInfo:
                if dep.origin:
                    return _off_registry_license_info(dep)
                if dep.ecosystem == Ecosystem.PYTHON:
                    cached = _from_advisory_cache(
                        python_batch_cache,
                        dep,
                        _extract_python_pinned_version(dep.version_constraint),
                    )
                    if cached is not None:
                        return cached
                    # A pinned release PyPI answers 404 for is read from a
                    # stand-in release; one whose lookup failed is not. A
                    # wheel with no metadata sidecar and a sidecar lookup that
                    # failed are told apart the same way.
                    return resolve_python_license(
                        dep,
                        client,
                        fetcher=registry_cache.fetch,
                        pep658_fetcher=registry_cache.fetch_pep658,
                        not_found=registry_cache.not_found,
                    )
                if dep.ecosystem == Ecosystem.RUST:
                    cached = _from_advisory_cache(
                        rust_batch_cache,
                        dep,
                        _extract_rust_pinned_version(dep.version_constraint),
                    )
                    if cached is not None:
                        return cached
                    return resolve_rust_license(dep, client, fetcher=registry_cache.fetch)
                if dep.ecosystem == Ecosystem.GO:
                    pinned = _extract_go_pinned_version(dep.version_constraint)
                    if pinned is not None:
                        key = (dep.name, pinned)
                        if key in go_batch_cache:
                            cached = go_batch_cache[key]
                            if cached is None:
                                # Batch confirmed (name, version) doesn't
                                # exist on deps.dev. No further fetch —
                                # return UNKNOWN, at the required version.
                                return LicenseInfo(
                                    dependency=dep,
                                    license_id="UNKNOWN",
                                    license_raw="",
                                    resolved_version=pinned,
                                    from_registry=False,
                                )
                            return replace(cached, dependency=dep)
                    # Either the dep's version is unparseable (resolve_go_license
                    # will return UNKNOWN without a fetch), or it wasn't in the
                    # batch cache (the whole batch failed or this dep was
                    # somehow filtered out). Single-version GET handles both.
                    return resolve_go_license(dep, client, fetcher=registry_cache.fetch)
                if dep.ecosystem == Ecosystem.JAVA:
                    cached = _from_advisory_cache(
                        java_batch_cache,
                        dep,
                        concrete_maven_version(dep.version_constraint),
                    )
                    if cached is not None:
                        return cached
                    # Maven Central serves raw POM XML; deps.dev's MAVEN
                    # endpoint serves JSON. Different cache trims, so the
                    # resolver takes both fetchers separately. Same
                    # ``RegistryCache`` instance backs both — URLs are
                    # distinct, so the cache dict is shared cleanly.
                    return resolve_maven_central_license(
                        dep,
                        client,
                        fetcher=registry_cache.fetch_text,
                        json_fetcher=registry_cache.fetch,
                    )
                if dep.ecosystem == Ecosystem.RUBY:
                    cached = _from_advisory_cache(
                        ruby_batch_cache,
                        dep,
                        _extract_ruby_pinned_version(dep.version_constraint),
                    )
                    if cached is not None:
                        return cached
                    return resolve_ruby_license(
                        dep,
                        client,
                        fetcher=registry_cache.fetch,
                        text_fetcher=registry_cache.fetch_text,
                        not_found=registry_cache.not_found,
                    )
                if dep.ecosystem == Ecosystem.PHP:
                    # Lockfile-first PHP path: when composer.lock carried
                    # an SPDX license for this (name, version) pin, the
                    # resolver returns it without any HTTP fetch. Falls
                    # back to Packagist for manifest-only deps or empty
                    # lockfile license fields. No deps.dev pre-pass —
                    # Packagist isn't indexed by deps.dev.
                    return resolve_php_license(
                        dep,
                        client,
                        lockfile_license_map=php_lockfile_licenses,
                        fetcher=registry_cache.fetch,
                    )
                if dep.ecosystem == Ecosystem.HEX:
                    # Hex / Elixir: hex.pm only (deps.dev doesn't index Hex,
                    # so no batch pre-pass).
                    return resolve_hex_license(dep, client, fetcher=registry_cache.fetch)
                if dep.ecosystem == Ecosystem.R:
                    # R / CRAN: resolve from the official PACKAGES index fetched
                    # once above (a local map lookup). Archived / off-CRAN
                    # packages resolve to UNKNOWN.
                    return resolve_r_license(dep, cran_index)
                if dep.ecosystem == Ecosystem.DOTNET:
                    # Mode-C: deps.dev batch (pre-populated) → NuGet
                    # flatcontainer nuspec → deps.dev v3 single-version GET.
                    # The batch cache check is hoisted here so all the
                    # ecosystems share the same dispatch shape; the
                    # remaining two tiers live in ``resolve_nuget_license``.
                    cached = _from_advisory_cache(
                        dotnet_batch_cache,
                        dep,
                        _extract_pinned_version_nuget(dep.version_constraint),
                    )
                    if cached is not None:
                        return cached
                    return resolve_nuget_license(
                        dep,
                        client,
                        fetcher=registry_cache.fetch_text,
                        json_fetcher=registry_cache.fetch,
                    )
                cached = _from_advisory_cache(
                    npm_batch_cache,
                    dep,
                    _extract_npm_pinned_version(dep.version_constraint),
                )
                if cached is not None:
                    return cached
                # A version whose own endpoint answers 404 is read from the
                # package document's entry for it; one whose lookup failed
                # is not.
                return resolve_npm_license(
                    dep,
                    client,
                    fetcher=registry_cache.fetch,
                    not_found=registry_cache.not_found,
                )

            # Per PEP 567 a worker thread starts in an empty context, outside a
            # tethered.scope() that an application embedding licenseal entered
            # around the scan. Snapshot the active context once per task on
            # the main thread so each worker enters an independent copy of it
            # (a single shared Context cannot be entered concurrently by
            # multiple threads).
            snapshots = [contextvars.copy_context() for _ in deps]
            with (
                timings.phase("license resolution"),
                Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]Resolving licenses"),
                    BarColumn(),
                    MofNCompleteColumn(),
                    TimeElapsedColumn(),
                    console=_STDERR_CONSOLE,
                    transient=True,
                ) as resolve_progress,
                ThreadPoolExecutor(max_workers=_worker_count(len(deps), max_workers)) as pool,
            ):
                task = resolve_progress.add_task("Resolving licenses", total=len(deps))
                results: list[LicenseInfo] = []
                for info in pool.map(lambda c, dep: c.run(_resolve, dep), snapshots, deps):
                    results.append(info)
                    resolve_progress.advance(task)
            # Lookups that ended rate limited after the bounded waiting came
            # back empty; say so, or their rows read as plain UNKNOWNs. Ahead
            # of the unreachability gate, so its error is explained as well.
            for host, count in sorted(registry_cache.rate_limits.abandoned.items()):
                click.echo(
                    f"Warning: {count} {host} lookup(s) were abandoned: {host} was still rate "
                    "limiting requests after the bounded waiting. A package whose license "
                    "lookup was abandoned is reported as UNKNOWN, and one whose dependency "
                    "lookup was abandoned is reported without its own dependencies. Re-run "
                    "the scan later.",
                    err=True,
                )
            # Wholesale-unreachability gate. The pool has joined, so the cache
            # counters are final. If no registry answered, the deps.dev batch
            # included, and nothing resolved, the scan didn't *run* — abort with
            # a hard error (same tier as a refused request) rather than emit a
            # report of all-UNKNOWN that would pass under --no-strict.
            if _registries_unreachable(
                results,
                attempted=registry_cache.fetches_attempted,
                answered=registry_cache.fetches_answered > 0 or any(batch_caches.values()),
            ):
                raise click.ClickException(
                    f"Could not resolve any of the {len(results)} dependencies: all "
                    f"{registry_cache.fetches_attempted} registry request(s) failed. The "
                    "package registries are unreachable or not responding: typically no "
                    "network connectivity, a proxy or firewall blocking egress, or a "
                    "registry outage. Refusing to report every dependency as UNKNOWN from "
                    f"a scan that resolved nothing.\n{_REGISTRY_HOSTS_HINT}"
                )
            # Traffic summary so a slow scan explains itself: a large
            # crates.io share means the 1 req/s fallback tail dominated
            # wall-clock; a large PyPI/npm share means a no-lockfile
            # transitive walk. Covers every per-URL fetch this scan issued
            # (transitive walk + per-package resolution); deps.dev batch
            # POSTs are excluded — bounded at ~⌈deps/100⌉, never dominant.
            if registry_cache.fetches_attempted:
                by_host = ", ".join(
                    f"{host}: {count}"
                    for host, count in registry_cache.fetches_by_host.most_common()
                )
                click.echo(
                    f"Per-package registry requests: "
                    f"{registry_cache.fetches_attempted} ({by_host})",
                    err=True,
                )
            return results
    except _UnlistedHostError as exc:
        raise click.ClickException(
            f"licenseal refused a request to {_printable(str(exc))}, which is not one of "
            f"the registry hosts it contacts.\n{_REGISTRY_HOSTS_HINT}"
        ) from exc


def _scan_licenses(
    project_path: Path,
    command_name: str,
    *,
    include_dev: bool,
    max_workers: int,
    exclude_paths: frozenset[Path],
    transitive: bool = True,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    timings: _PhaseTimings | None = None,
) -> tuple[ProjectLicense, list[LicenseInfo]]:
    """Detect the project license, discover the dependencies, and resolve their licenses.

    The scan behind ``check``, and behind a live ``init-review-file``, which
    runs it with the defaults ``check`` has for ``transitive`` and
    ``max_depth``. Both commands therefore see the same rows under the same
    review keys: versions and origins as the lockfiles record them, the
    transitive graph, the same dev filter and exclusions.

    Says on stderr what it found. Call it inside
    :func:`collect_read_diagnostics`: discovery and the transitive walk both
    record on that sink. ``shared_walk_cache`` wraps only discovery (the
    transitive layer manages its own walk cache internally).
    """
    if timings is None:
        timings = _PhaseTimings()
    with timings.phase("discovery"), shared_walk_cache():
        project_license = _detect_project_license(project_path, exclude_paths)
        # A direct-only scan reads no lockfile.
        all_deps, local_filter_counts = discover_all_dependencies(
            project_path, exclude_paths=exclude_paths, lockfiles_read=transitive
        )
    deps = all_deps if include_dev else [d for d in all_deps if d.group != DependencyGroup.DEV]

    # Data-driven over the full Ecosystem enum (not a hardcoded subset):
    # every ecosystem with a workspace-local filter count surfaces here, so
    # the echo can't silently drop one when a new ecosystem is added.
    # ``.label`` is the human-readable name; ``local_filter_counts`` is
    # keyed by enum value.
    for ecosystem in Ecosystem:
        filtered = local_filter_counts.get(ecosystem.value, 0)
        if filtered:
            click.echo(
                f"Excluded {filtered} local {ecosystem.label} workspace package "
                "reference(s) from resolution (not published to the registry).",
                err=True,
            )

    if deps:
        if transitive:
            click.echo(
                f"Found {len(deps)} direct dependencies. Resolving transitive graph...",
                err=True,
            )
        else:
            click.echo(f"Found {len(deps)} dependencies. Resolving licenses...", err=True)
    license_infos = _resolve_license_infos(
        deps,
        max_workers,
        command_name,
        transitive=transitive,
        project_path=project_path,
        include_dev=include_dev,
        max_depth=max_depth,
        all_direct_deps=all_deps,
        exclude_paths=exclude_paths,
        timings=timings,
    )
    # Only now is it known which declarations resolved to the same thing, in a
    # transitive scan and in a direct-only one alike.
    license_infos = _merge_duplicate_rows(license_infos, project_license.license)
    if not license_infos:
        # Nothing declared in a manifest and nothing in a lockfile —
        # common for stdlib-only libraries or `--no-dev` against a project
        # with only dev-group deps. The caller still gets the project license,
        # so `check -f json` renders a valid (empty-but-well-formed) document
        # and the detected project license isn't silently dropped. Said
        # after resolution: zero direct deps is not yet zero deps, since a
        # lockfile is read even when no manifest declares anything.
        click.echo("No dependencies to resolve.", err=True)
    return project_license, license_infos


@main.command()
@click.option(
    "--path",
    "-p",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".",
    show_default=True,
    help="Project directory to scan.",
)
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["table", "json", "markdown"]),
    default="table",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    type=click.Path(path_type=Path),
    default=None,
    metavar="FILE",
    help=(
        "Write the report to FILE instead of stdout. UTF-8 encoded; the table "
        "format is written without ANSI escapes."
    ),
)
@click.option(
    "--dev/--no-dev",
    "include_dev",
    default=False,
    show_default=True,
    help="Include dev dependencies in analysis.",
)
@click.option(
    "--max-workers",
    type=click.IntRange(1, 32),
    default=_DEFAULT_MAX_WORKERS,
    show_default=True,
    help="Maximum concurrent registry requests.",
)
@click.option(
    "--strict/--no-strict",
    default=True,
    show_default=True,
    help=(
        "Whether warnings, unknowns, and analysis gaps (a manifest or lockfile "
        "that could not be read or parsed, a manifest without a lockfile, a "
        "dependency list a registry did not return) fail the check in addition "
        "to violations. Violations always fail."
    ),
)
@click.option(
    "--require-lockfile/--no-require-lockfile",
    default=True,
    show_default=True,
    help=(
        "Whether a manifest that declares dependencies no lockfile covers is an "
        "analysis gap. Their versions and transitive dependencies are estimated "
        "from the registry, and what an off-registry dependency requires is "
        "missing; --no-require-lockfile accepts the estimated or incomplete "
        "result and reports it without failing."
    ),
)
@click.option(
    "--transitive/--no-transitive",
    default=True,
    show_default=True,
    help=(
        "Resolve and check transitive dependencies in addition to direct ones. "
        "Pass --no-transitive for direct-only (e.g. when publishing a library "
        "where you only ship your own deps)."
    ),
)
@click.option(
    "--max-depth",
    type=click.IntRange(1, 100),
    default=_DEFAULT_MAX_DEPTH,
    show_default=True,
    help=(
        "Maximum depth of the registry walk that resolves dependencies no "
        "lockfile covers. Not allowed with --no-transitive."
    ),
)
@click.option(
    "--exclude-dirs",
    "exclude_dirs",
    multiple=True,
    type=click.UNPROCESSED,
    metavar="PATH[,PATH...]",
    help=(
        "Skip these subdirectories during discovery. Accepts one or more paths "
        "(comma-separated) relative to --path or absolute; may also be repeated. "
        "Skipped automatically: dependency trees and build outputs (node_modules, "
        "build, dist, ...), the tool caches .pytest_cache, .mypy_cache, .ruff_cache, "
        ".hypothesis, .pytype, and .ipynb_checkpoints, virtualenvs, and "
        "subdirectories that contain their own .git."
    ),
)
def check(
    path: Path,
    output_format: str,
    output_file: Path | None,
    include_dev: bool,
    max_workers: int,
    strict: bool,
    require_lockfile: bool,
    transitive: bool,
    max_depth: int,
    exclude_dirs: tuple[str, ...],
) -> None:
    """Scan dependencies and check license compatibility."""
    if not transitive:
        ctx = click.get_current_context()
        if ctx.get_parameter_source("max_depth") is not click.core.ParameterSource.DEFAULT:
            raise click.UsageError(
                "--max-depth has no effect with --no-transitive; remove one or the other."
            )

    started_at = time.perf_counter()
    timings = _PhaseTimings()
    project_path = path.resolve()
    exclude_paths = _resolve_excludes(project_path, exclude_dirs)

    # The read-diagnostics sink spans BOTH discovery and the transitive walk —
    # a manifest or lockfile skipped/decoded-via-fallback in either phase is
    # surfaced rather than silently dropped.
    with collect_read_diagnostics() as read_diags:
        project_license, license_infos = _scan_licenses(
            project_path,
            "check",
            include_dev=include_dev,
            max_workers=max_workers,
            exclude_paths=exclude_paths,
            transitive=transitive,
            max_depth=max_depth,
            timings=timings,
        )
    detected_license = project_license.license

    # Companion line to the per-host traffic summary above it: phases, not
    # hosts. Always at least the discovery entry, so never an empty line.
    click.echo(timings.summary_line(), err=True)

    diag_view = _read_diagnostics_view(read_diags, project_path, require_lockfile=require_lockfile)
    gap_count = _echo_read_diagnostics(diag_view)
    if gap_count:
        click.echo(
            f"Warning: {gap_count} manifest(s) could not be fully analyzed; their "
            "dependencies may be missing from this report"
            + (" (fails --strict)." if strict else "."),
            err=True,
        )
    _echo_missing_lockfiles(read_diags, require_lockfile=require_lockfile)

    # A dependency with an origin was never looked up: it is counted on a
    # line of its own, not among the lookups that failed.
    off_registry = sum(1 for li in license_infos if li.dependency.origin)
    failed = sum(1 for li in license_infos if not li.from_registry and not li.dependency.origin)
    if failed:
        click.echo(f"Warning: {failed} package(s) could not be resolved from registries.", err=True)
    if off_registry:
        click.echo(
            f"Warning: {off_registry} package(s) come from an off-registry source and were not "
            "looked up.",
            err=True,
        )

    contents = load_review_file(project_path)
    if contents.incomplete:
        click.echo(
            "Warning: incomplete review entries were not applied: "
            + ", ".join(_printable(str(key)) for key in contents.incomplete),
            err=True,
        )

    report = analyze(detected_license, license_infos)

    if contents.licenses or contents.notes:
        flagged_keys = {
            key
            for r in report.results
            if r.verdict != CompatibilityVerdict.COMPATIBLE
            for key in info_review_keys(r.license_info)
        }
        apply_reviewed_licenses(license_infos, contents, flagged_keys)
        # Re-classify only the overridden infos in place; the rest is unchanged.
        for index, info in enumerate(license_infos):
            if info.reviewed:
                report.results[index] = check_compatibility(detected_license, info)

    report.elapsed_seconds = time.perf_counter() - started_at
    report.read_diagnostics = diag_view
    report.project_license_source = project_license.source
    report.project_license_assumption = _project_license_assumption(project_license)

    if output_file is not None:
        rendered = _render_report_to_string(report, output_format, project_path)
        with _file_errors("write report to", output_file):
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.write_text(rendered, encoding="utf-8", newline="\n")
        click.echo(f"Wrote {output_format} report to {output_file}", err=True)
    elif output_format == "table":
        render_table(report, Console(), project_path=project_path)
    elif output_format == "json":
        click.echo(render_json(report))
    elif output_format == "markdown":
        click.echo(render_markdown(report, encoding=sys.stdout.encoding or "utf-8"))

    skill_hint = _project_skill_staleness_hint(project_path)
    if skill_hint is not None:
        click.echo(skill_hint, err=True)

    if _should_fail(report, strict, had_analysis_gaps=gap_count > 0):
        if output_file is not None:
            # The report went to a file, so say on the terminal why the check
            # failed; CI logs and pre-commit output would only show the exit code.
            failing = _failing_results(report, strict)
            click.echo(
                render_check_failure(
                    report,
                    failing,
                    gap_count=gap_count,
                    output_file=output_file,
                    encoding=sys.stderr.encoding or "utf-8",
                ),
                err=True,
            )
        sys.exit(1)


def _replace_unencodable_on_stdout() -> None:
    """Make stdout replace, not raise on, characters its encoding lacks.

    A redirected stdout takes the locale's code page (cp1252 on a
    Western-locale Windows), which cannot represent every character a package
    name, a license string, a review note, or the path of the project may
    hold. The report's own glyphs fall back to ASCII in ``report.py``; anything
    else the stream cannot encode becomes ``?`` instead of an exception after
    the whole command has run. Stderr needs none of it: Python writes what its
    encoding lacks as a ``\\uNNNN`` escape.
    """
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="replace")


def _render_report_to_string(report: AnalysisReport, output_format: str, project_path: Path) -> str:
    """Render the report to a string for file output.

    Table format goes through a non-terminal Rich Console so ANSI escapes
    aren't written to disk, and into its own buffer rather than a capture of
    stdout: the file is UTF-8 whatever the terminal's code page is, so the
    table keeps its box-drawing characters and glyphs. JSON / markdown are
    already string renderers.
    """
    if output_format == "json":
        return render_json(report) + "\n"
    if output_format == "markdown":
        return render_markdown(report) + "\n"
    buffer = io.StringIO()
    render_table(
        report,
        Console(file=buffer, force_terminal=False, color_system=None, width=120),
        project_path=project_path,
    )
    return buffer.getvalue()


@main.command("init-review-file")
@click.option(
    "--path",
    "-p",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".",
    show_default=True,
    help=(
        "Project directory: where licenseal.review.toml is written, and what "
        "is scanned without --from-report."
    ),
)
@click.option(
    "--dev/--no-dev",
    "include_dev",
    default=False,
    show_default=True,
    help="Include dev dependencies in analysis.",
)
@click.option(
    "--max-workers",
    type=click.IntRange(1, 32),
    default=_DEFAULT_MAX_WORKERS,
    show_default=True,
    help="Maximum concurrent registry requests.",
)
@click.option(
    "--from-report",
    "from_report",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help=(
        "Read flagged dependencies from a saved JSON report instead of scanning. "
        "Not allowed with --dev/--no-dev, --max-workers, or --exclude-dirs."
    ),
)
@click.option(
    "--merge",
    "merge",
    is_flag=True,
    help=(
        "Add new flagged entries to an existing review file; existing entries are "
        "kept. Without it, the command stops with an error rather than change an "
        "existing file."
    ),
)
@click.option(
    "--exclude-dirs",
    "exclude_dirs",
    multiple=True,
    type=click.UNPROCESSED,
    metavar="PATH[,PATH...]",
    help=(
        "Skip these subdirectories during discovery. Accepts one or more paths "
        "(comma-separated) relative to --path or absolute; may also be repeated. "
        "Skipped automatically: dependency trees and build outputs (node_modules, "
        "build, dist, ...), the tool caches .pytest_cache, .mypy_cache, .ruff_cache, "
        ".hypothesis, .pytype, and .ipynb_checkpoints, virtualenvs, and "
        "subdirectories that contain their own .git."
    ),
)
def init_review_file(
    path: Path,
    include_dev: bool,
    max_workers: int,
    from_report: Path | None,
    merge: bool,
    exclude_dirs: tuple[str, ...],
) -> None:
    """Scaffold review entries for flagged dependencies.

    Writes licenseal.review.toml, or adds to it with --merge. Without
    --from-report the project is scanned as the check command scans it with
    its default options: lockfiles first, transitive dependencies included.
    """
    if from_report is not None:
        ctx = click.get_current_context()
        inert = [
            flag
            for flag, param in (
                ("--dev/--no-dev", "include_dev"),
                ("--max-workers", "max_workers"),
                ("--exclude-dirs", "exclude_dirs"),
            )
            if ctx.get_parameter_source(param) is not click.core.ParameterSource.DEFAULT
        ]
        if inert:
            verb = "has" if len(inert) == 1 else "have"
            raise click.UsageError(
                f"{', '.join(inert)} {verb} no effect with --from-report "
                "(the report is already resolved)."
            )

    project_path = path.resolve()
    review_file = project_path / REVIEW_FILE_NAME
    exclude_paths = _resolve_excludes(project_path, exclude_dirs)

    unread: list[str] = []
    if from_report is not None:
        flagged, unscaffoldable, unread = flagged_entries_from_json_report(from_report)
    else:
        # The scan `check` runs with its default options, so that each stanza
        # is keyed as `check` reports the row it is for.
        with collect_read_diagnostics() as read_diags:
            project_license, license_infos = _scan_licenses(
                project_path,
                "init-review-file",
                include_dev=include_dev,
                max_workers=max_workers,
                exclude_paths=exclude_paths,
            )
            report = analyze(project_license.license, license_infos)
            flagged, unscaffoldable = flagged_entries_from_results(report.results)
        _echo_read_diagnostics(_read_diagnostics_view(read_diags, project_path))

    # A stanza the file cannot hold would make all of it unloadable: it is
    # left out, here for a live scan and for a saved report alike.
    flagged, unwritable = writable_entries(flagged)

    if not flagged:
        click.echo("No reviewable flagged dependencies found.", err=True)
        _warn_unscaffoldable(unscaffoldable, unwritable, unread)
        return

    # ``lexists``: a link that leads nowhere is a file that is there, too.
    review_file_exists = os.path.lexists(review_file)
    if review_file_exists and not merge:
        raise click.ClickException(
            f"{REVIEW_FILE_NAME} already exists. Use --merge to add new flagged entries, "
            "or delete the file to start fresh."
        )

    if review_file_exists:
        existing_contents = load_review_file(project_path)
        # As bytes, in and out: what the file holds, its line endings included, is kept.
        with _file_errors("read", review_file):
            existing_text = review_file.read_bytes().decode("utf-8")
        merged_text, appended = merge_review_template(
            existing_text, flagged, existing_contents.all_keys
        )
        if appended == 0:
            click.echo("No new flagged dependencies to add.", err=True)
            _warn_unscaffoldable(unscaffoldable, unwritable, unread)
            return
        with _file_errors("write", review_file):
            review_file.write_bytes(merged_text.encode("utf-8"))
        suffix = "y" if appended == 1 else "ies"
        click.echo(f"Appended {appended} review entr{suffix} to {REVIEW_FILE_NAME}.")
    else:
        with _file_errors("write", review_file):
            review_file.write_text(render_review_template(flagged), encoding="utf-8", newline="\n")
        suffix = "y" if len(flagged) == 1 else "ies"
        click.echo(f"Wrote {REVIEW_FILE_NAME} with {len(flagged)} review entr{suffix}.")
    _warn_unscaffoldable(unscaffoldable, unwritable, unread)


_SKILL_NAME = "licenseal-review"
_SKILL_FILENAME = "SKILL.md"
_SKILL_VERSION_MARKER = "<!-- licenseal-skill-version:"
_SKILL_HASH_MARKER = "<!-- licenseal-skill-body-sha256:"


def _bundled_skill_body() -> str:
    """Return the skill text bundled with this licenseal release."""
    return (files("licenseal.data") / "claude_skill.md").read_text(encoding="utf-8")


def _project_skill_file(project_path: Path) -> Path:
    """Path to the project-local installed skill.

    licenseal installs the skill **only inside the project** (``.claude/skills``),
    never globally, so the skill can be committed alongside the code it audits.
    """
    return project_path / ".claude" / "skills" / _SKILL_NAME / _SKILL_FILENAME


def _leads_outside(path: Path, project_path: Path) -> bool:
    """Whether ``path``, a place in the project, is outside it once its links are followed.

    A ``.claude`` folder, or any folder below it, can be a link, or a
    junction on Windows. Nothing outside the project is looked at.
    """
    root = project_path.resolve()
    try:
        return followed_inside(root / path.relative_to(project_path), root) is None
    except FileNotFoundError:
        # As far as there is anything on the way, it is inside.
        return False


def _render_installed_skill(body: str, skill_version: str) -> str:
    """Append provenance markers so a later install can tell a pristine prior
    install (safe to refresh in place) from a hand-edited one.

    The markers are HTML comments at the end of the file, so the YAML
    frontmatter stays at line 1 and Claude Code renders nothing extra.
    """
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return (
        f"{body}\n"
        f"{_SKILL_VERSION_MARKER} {skill_version} -->\n"
        f"{_SKILL_HASH_MARKER} {body_hash} -->\n"
    )


def _marker_value(text: str, marker: str) -> str | None:
    """Extract VALUE from an ``<!-- marker: VALUE -->`` comment, or None."""
    start = text.find(marker)
    if start == -1:
        return None
    start += len(marker)
    end = text.find("-->", start)
    if end == -1:
        return None
    return text[start:end].strip()


def _parse_installed_skill(text: str) -> tuple[str | None, str | None, bool]:
    """Return ``(stamped_version, body, is_pristine)`` for an installed skill.

    All three come from the trailing provenance markers:

    - ``stamped_version`` — the licenseal version recorded at install time, or
      ``None`` when the file carries no markers (hand-written, or predates
      stamping). It is provenance only; freshness is judged by ``body``.
    - ``body`` — the skill content with the marker block stripped, or ``None``
      when there are no markers. Compare it to ``_bundled_skill_body()`` to
      decide whether a refresh is warranted.
    - ``is_pristine`` — True only when ``body`` still hashes to the value
      recorded at install (nobody edited it), so a refresh can overwrite it
      in place without ``--force``.
    """
    sep = "\n" + _SKILL_VERSION_MARKER
    idx = text.find(sep)
    if idx == -1:
        return None, None, False
    body, trailer = text[:idx], text[idx:]
    stamped_version = _marker_value(trailer, _SKILL_VERSION_MARKER)
    recorded_hash = _marker_value(trailer, _SKILL_HASH_MARKER)
    if stamped_version is None or recorded_hash is None:
        return None, None, False
    pristine = hashlib.sha256(body.encode("utf-8")).hexdigest() == recorded_hash
    return stamped_version, body, pristine


def _project_skill_staleness_hint(project_path: Path) -> str | None:
    """Return a refresh hint if the project's installed skill is out of date,
    else ``None``.

    Only the project-local ``.claude/skills`` copy is considered — the same
    directory ``check`` already reads — so this never reaches outside the
    scanned project. Freshness is judged by **content**, not version number,
    so a licenseal release that doesn't change the skill never nags. Read-only
    and best-effort: it never writes and never raises. A project with no
    installed skill (the common case) sees nothing, as do hand-written or
    hand-edited skills.
    """
    path = _project_skill_file(project_path)
    try:
        if _leads_outside(path, project_path) or not path.is_file():
            return None
        stamped_version, installed_body, _ = _parse_installed_skill(
            path.read_text(encoding="utf-8")
        )
        if stamped_version is None or installed_body is None:
            return None  # unstamped / hand-written: not ours to manage
        if installed_body == _bundled_skill_body():
            return None  # content already current
    except (OSError, UnicodeDecodeError):
        # Unreadable, or not UTF-8: not a file licenseal wrote.
        return None
    # The version is read back from a file of the scanned project.
    return (
        f"Installed Claude skill (from licenseal {_printable(stamped_version)}) is out of date; "
        f"run `licenseal install-skill` to refresh it for licenseal {_package_version()}."
    )


@main.command("install-skill")
@click.option(
    "--path",
    "-p",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".",
    show_default=True,
    help="Project directory to install into (.claude/skills/).",
)
@click.option(
    "--force",
    is_flag=True,
    help="Overwrite a hand-edited skill (an unedited prior install refreshes without it).",
)
def install_skill(path: Path, force: bool) -> None:
    """Install the Claude Code review skill.

    Writes <project>/.claude/skills/licenseal-review/SKILL.md, inside the
    project only. Re-running after an upgrade refreshes an unedited install;
    --force overwrites an edited one.
    """
    body = _bundled_skill_body()
    current_version = _package_version()
    rendered = _render_installed_skill(body, current_version)

    target_file = _project_skill_file(path)
    existing: str | None = None
    with _file_errors("read", target_file):
        if _leads_outside(target_file, path):
            raise click.ClickException(
                f"{target_file} leads outside the project through a link, and the skill is "
                "installed only inside the project. Nothing was written."
            )
        try:
            existing = target_file.read_text(encoding="utf-8")
        except FileNotFoundError:
            pass
        except UnicodeDecodeError:
            # Not UTF-8, so not a file licenseal wrote: treated like any other
            # hand-modified skill and replaced only with --force.
            existing = ""

    done = f"Installed licenseal skill {current_version} at {target_file}"
    if existing is not None:
        stamped_version, installed_body, pristine = _parse_installed_skill(existing)
        if installed_body == body and stamped_version == current_version:
            click.echo(f"licenseal skill already up to date ({current_version}).")
            return
        if not pristine and not force:
            raise click.ClickException(
                f"{target_file} already exists and looks hand-modified "
                "(or predates version stamping). Use --force to overwrite."
            )
        done = f"Updated licenseal skill at {target_file}"
        if stamped_version and stamped_version != current_version:
            done = (
                f"Refreshed licenseal skill {_printable(stamped_version)} to "
                f"{current_version} at {target_file}"
            )

    with _file_errors("write", target_file):
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text(rendered, encoding="utf-8", newline="\n")
    click.echo(done)


# A pinned or locked dependency always has a version, whatever the registry says.
_NO_VERSION_REASON = (
    "no resolved version: the registry has none that the declaration admits, or did not answer"
)
_UNWRITABLE_REASON = (
    "a name, version, or source that is blank or holds a lone surrogate, which a review file "
    "cannot hold, so no review can be recorded for it"
)
_UNREAD_REASON = "the report names no package, or an ecosystem licenseal does not know"


def _warn_unscaffoldable(
    unscaffoldable: list[str], unwritable: Sequence[str] = (), unread: Sequence[str] = ()
) -> None:
    """Emit a stderr note for flagged deps that couldn't be scaffolded.

    One note per reason, each only when it has dependencies to name.

    ``unscaffoldable``: the review-file format keys overrides by
    ``(ecosystem, name, resolved_version)``, so a flagged dep with no
    resolved version cannot be reviewed away: a mistyped name, a range that
    no published version satisfies, or a registry that did not answer.

    ``unwritable``: a dep whose name, version, or source a review file cannot
    hold. Its stanza was left out so that the rest of the file loads.

    ``unread``: a row of a saved report that does not say which package it is.

    The names come from manifests and reports, so they are printed escaped,
    as the reports print them: a lone surrogate as ``\\uNNNN``, a control
    character as ``\\xNN``.
    """
    for labels, reason in (
        (unscaffoldable, _NO_VERSION_REASON),
        (unwritable, _UNWRITABLE_REASON),
        (unread, _UNREAD_REASON),
    ):
        if not labels:
            continue
        sample = ", ".join(sorted(_printable(label) for label in labels)[:5])
        if len(labels) > 5:
            sample += f", ... (+{len(labels) - 5} more)"
        suffix = "y" if len(labels) == 1 else "ies"
        click.echo(
            f"Note: {len(labels)} flagged dependenc{suffix} could not be scaffolded "
            f"({reason}): {sample}.",
            err=True,
        )
