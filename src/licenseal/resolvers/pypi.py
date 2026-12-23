"""Resolve license information from PyPI."""

from __future__ import annotations

import itertools
import re
import reprlib
from collections.abc import Callable, Collection
from typing import NamedTuple

import httpx
from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.version import InvalidVersion, Version

from licenseal.analysis.spdx import (
    all_apply_reading,
    conjoin_licenses,
    declares_unlisted_license,
    is_family_without_version,
    is_license_file_pointer,
    names_only_listed_licenses,
    normalize_license,
    read_license_array,
    versions_stated_beside,
)
from licenseal.discovery.python import (
    license_classifiers,
    parse_requirement,
    published_reference_origin,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem, LicenseInfo
from licenseal.resolvers.deps_dev import resolve_via_deps_dev_stable_get
from licenseal.resolvers.http import (
    NO_KNOWN_404,
    Fetcher,
    fetch_pep658_metadata,
    fetch_registry_json,
    installable_releases,
    object_field,
    quote_coordinate,
)
from licenseal.resolvers.version_selection import select_python_version

_PYPI_URL = "https://pypi.org/pypi"
# The legacy ``license`` field holds anything from an identifier to a whole
# license text. A value past the first length is a text, and so is one past the
# second that is spread over more lines than a statement is.
_LICENSE_TEXT_LENGTH = 1000
_LICENSE_EXCERPT_LENGTH = 300
_LICENSE_EXCERPT_LINES = 5
_PROJECT_URL_KEYS = (
    "source",
    "sources",
    "source code",
    "repository",
    "homepage",
    "code",
    "github",
    "gitlab",
    "bitbucket",
)
# One version that PEP 440 does not read, such as ``1.0-custom``: ``===`` takes
# it in a manifest, and the row of a pin or of a lockfile entry is ``==`` it.
_UNREADABLE_PIN_RE = re.compile(r"={2,3}\d[0-9A-Za-z.!+_-]*")


def _project_url(name: str) -> str:
    """Project-level endpoint: the latest release's metadata and the list of releases."""
    return f"{_PYPI_URL}/{quote_coordinate(name)}/json"


def _release_url(name: str, version: str) -> str:
    """Per-release endpoint.

    A PEP 440 version holds ``!`` after an epoch and ``+`` before a local
    segment; both are sent as written.
    """
    return f"{_PYPI_URL}/{quote_coordinate(name)}/{quote_coordinate(version, safe='!+')}/json"


def _is_license_text(value: str) -> bool:
    """True when a legacy license field holds the text of a license.

    Nothing is read from such a text (the no-prose-extraction rule), so it
    declares no license and the next source answers. Anything shorter is the
    publisher's statement, on several lines or with a copyright notice in it
    as well: one that names no license licenseal knows stays UNKNOWN.
    """
    value = value.strip()
    return len(value) > _LICENSE_TEXT_LENGTH or (
        len(value) > _LICENSE_EXCERPT_LENGTH and len(value.splitlines()) > _LICENSE_EXCERPT_LINES
    )


def _extract_pinned_version(version_constraint: str) -> str | None:
    """Return the exact requested version when the constraint is pinned."""
    spec = version_constraint.strip()
    if not spec or "," in spec or ";" in spec or " " in spec:
        return None
    if spec[0] in "^~<>!*":
        return None

    if spec.startswith("==="):
        version = spec[3:]
    elif spec.startswith("=="):
        version = spec[2:]
    elif spec.startswith("="):
        # Poetry's spelling of ``==``.
        version = spec[1:]
    else:
        version = spec

    stripped = version[1:] if version.startswith("v") else version
    if not stripped or not stripped[0].isdigit():
        return None
    try:
        Version(version)
    except InvalidVersion:
        return version if _UNREADABLE_PIN_RE.fullmatch(spec) else None
    except ValueError:
        # A release segment with more digits than the interpreter converts to
        # an integer.
        return None
    return stripped


def _normalize_repository_url(url: str) -> str:
    """Normalize repository URLs into browser-friendly HTTPS links."""
    normalized = url.strip()
    if not normalized:
        return ""
    if normalized.startswith("git+"):
        normalized = normalized[4:]
    if normalized.startswith("git://"):
        normalized = "https://" + normalized[6:]
    if "#" in normalized:
        normalized = normalized.split("#", 1)[0]
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    return normalized


def _extract_repository_url(info: dict) -> str:
    """Best-effort extraction of the package repository URL from PyPI metadata."""
    project_urls = info.get("project_urls", {})
    if isinstance(project_urls, dict):
        lowered = {
            str(key).strip().lower(): str(value).strip()
            for key, value in project_urls.items()
            if isinstance(key, str) and isinstance(value, str)
        }
        for key in _PROJECT_URL_KEYS:
            url = lowered.get(key, "")
            if url:
                return _normalize_repository_url(url)

    home_page = info.get("home_page", "")
    if isinstance(home_page, str) and any(
        host in home_page for host in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
    ):
        return _normalize_repository_url(home_page)

    return ""


def _extract_homepage_url(info: dict) -> str:
    """Best-effort extraction of the package homepage URL from PyPI metadata.

    Separate from ``_extract_repository_url`` so consumers can distinguish a
    package-author-supplied homepage (untrusted, may point anywhere) from a
    structured VCS URL declared in ``project_urls``. The legacy ``home_page``
    field and a ``project_urls.homepage`` entry both feed this — first
    non-empty wins.
    """
    home_page = info.get("home_page", "")
    if isinstance(home_page, str) and home_page.strip():
        return _normalize_repository_url(home_page)

    project_urls = info.get("project_urls", {})
    if isinstance(project_urls, dict):
        for key, value in project_urls.items():
            if (
                isinstance(key, str)
                and isinstance(value, str)
                and key.strip().lower() == "homepage"
                and value.strip()
            ):
                return _normalize_repository_url(value)

    return ""


class _Source(NamedTuple):
    """What one license field of a release's metadata holds, or its trove classifiers.

    A field of a type its format does not allow (a list for an expression) is
    a declaration all the same, but one that cannot be read. ``readable`` is
    False for it, and ``entries`` holds the value for the report only.
    """

    entries: list[str]
    readable: bool = True


class _Declared(NamedTuple):
    """The license a release's metadata declares, as published.

    ``source`` is what declares it. ``beside`` holds each source after it when
    the license is none licenseal knows. Those are never read in its place:
    they are handed on as second readings.
    """

    source: _Source
    beside: list[_Source]


def _states_license(value: str) -> bool:
    """Whether a license field says something about the license of its release."""
    return declares_unlisted_license(value) or (
        normalize_license(value) != "UNKNOWN" and not is_license_file_pointer(value)
    )


def _license_sources(info: dict) -> tuple[list[_Source], str]:
    """The sources of a PyPI info dict that declare a license, the first to answer first.

    PEP 639's ``license_expression``, the legacy ``license`` field and the
    license classifiers. A field that declares nothing is left out: one that is
    absent, ``null``, or empty, a vague marker like ``Dual License``, for which
    only the classifiers say something, and a pasted license text in the
    legacy field. An expression is never such a text, however long it is.
    A pointer to a bundled file (``LICENSE``) is left out as well unless it is
    all there is: it reads as Proprietary, which routes to manual review.

    The second value is what a field says that declares nothing, for the report.

    Does *not* attempt to extract a license name from free-form license-text
    bodies: that's a soft signal that can be spoofed ("Apache 2.0 license
    DOES NOT APPLY. Commercial license takes precedence."), and license
    extraction can only safely move classification toward more scrutiny,
    never less. Bodies that don't surface a structured license identifier
    fall through to UNKNOWN and route to manual review.
    """
    sources: list[_Source] = []
    values: list[str] = []
    for field in ("license_expression", "license"):
        value = info.get(field)
        if value is None:
            continue
        if not isinstance(value, str):
            sources.append(_unreadable(value))
        elif field == "license_expression" or not _is_license_text(value):
            values.append(value)
            if _states_license(value):
                sources.append(_Source([value]))
    listed = info.get("classifiers")
    if listed is None:
        listed = []
    if not isinstance(listed, list) or not all(isinstance(entry, str) for entry in listed):
        sources.append(_unreadable(listed))
    elif classifiers := license_classifiers(listed):
        sources.append(_Source(classifiers))
    if not sources:
        sources = [_Source([value]) for value in values if is_license_file_pointer(value)]
    return sources, next((value for value in values if value), "")


def _unreadable(value: object) -> _Source:
    """The source for a field of a type its format does not allow."""
    # Bounded in depth and in length, whatever the response holds.
    return _Source([reprlib.repr(value)], readable=False)


def _read_declared(sources: list[_Source]) -> _Declared:
    """The license the first of ``sources`` declares, with what the others hold.

    A value that is only the name of a license family (``GPL``) takes its
    version from the entries of the others that state one. A value that does
    declare a license, in words no license is known by (``MIT (non-commercial
    use only)``), stays as it is: another source names the license without
    the condition.
    """
    if not sources:
        return _Declared(_Source([]), [])
    declared, *beside = sources
    if declared.readable:
        others = itertools.chain.from_iterable(source.entries for source in beside)
        versions = versions_stated_beside(", ".join(declared.entries), others)
        if versions:
            return _Declared(_Source(versions), [])
    read = names_only_listed_licenses(_license_readings(declared)[0])
    return _Declared(declared, [] if read else beside)


def _license_readings(source: _Source) -> tuple[str, str]:
    """``(license_id, all_apply_license_id)`` for one source.

    PyPI does not define what several license classifiers on one release
    mean — publishers list them for a choice, for bundled components and
    across a license change alike — and it does not define ``,`` or ``/``
    between licenses in a license string either. Both are lists that keep
    two readings.
    """
    if not source.readable:
        return "UNKNOWN", ""
    if len(source.entries) == 1:
        return normalize_license(source.entries[0]), all_apply_reading(source.entries[0])
    return read_license_array(source.entries)


def _second_readings(beside: list[_Source]) -> tuple[str, str]:
    """``LicenseInfo.second_readings`` for the sources beside a declared license.

    Each source speaks for itself, so what they name binds together: one that
    names a permissive license takes nothing from the next one's copyleft.
    """
    readings = [reading for reading in map(_license_readings, beside) if reading[0] != "UNKNOWN"]
    if not readings:
        return "", ""
    return (
        conjoin_licenses(license_id for license_id, _ in readings),
        conjoin_licenses(all_apply or license_id for license_id, all_apply in readings)
        if any(all_apply for _, all_apply in readings)
        else "",
    )


def _extract_wheel_url(data: dict) -> str:
    """Return the bdist_wheel URL from a PyPI per-version JSON response.

    The cached path (``RegistryCache.fetch``) flattens this into a top-level
    ``wheel_url`` string via ``_trim_pypi``; the uncached path leaves the
    raw ``urls`` list. Handle both shapes.
    """
    flattened = data.get("wheel_url", "")
    if isinstance(flattened, str) and flattened:
        return flattened
    urls = data.get("urls", [])
    if not isinstance(urls, list):
        return ""
    for entry in urls:
        if not isinstance(entry, dict):
            continue
        if entry.get("packagetype") != "bdist_wheel":
            continue
        candidate = entry.get("url", "")
        if isinstance(candidate, str) and candidate:
            return candidate
    return ""


def _same_release(described: object, reported: str) -> bool:
    """Whether metadata naming the version ``described`` is about the ``reported`` release.

    Compared as PEP 440 versions, so two spellings of one release agree
    (``1.0`` and ``1.0.0``) and a ``+local`` build is not the public release
    of the same number. A value that is not a PEP 440 version matches only an
    identical string, and a ``described`` that is not a string names no
    release at all.
    """
    if not isinstance(described, str):
        return False
    try:
        return Version(described) == Version(reported)
    except ValueError:
        return described == reported


def _license_from_pep658(
    data: dict,
    client: httpx.Client,
    fetcher_text: Callable[[str, httpx.Client], dict[str, list[str]] | None],
    not_found: Callable[[str], bool],
) -> tuple[list[_Source], str] | None:
    """The license sources of a wheel's PEP 658 ``.metadata`` sidecar.

    Used when the PyPI JSON API leaves ``license`` / ``license_expression``
    / classifiers all empty. The JSON does generally surface these fields,
    but for a minority of packages (~3% of Python deps in measured corpora)
    they come back null even when the wheel's own ``METADATA`` file (PEP 643)
    carries clean license data — likely an indexer-side gap, not a deliberate
    PyPA design choice. PEP 658 is the officially-standardized HTTPS
    mechanism for reading the canonical ``METADATA`` directly.

    The headers are read as the JSON fields of the same names are, and
    returned the same way (:func:`_license_sources`). A folded
    ``License-Expression`` is unfolded so the complete expression is what gets
    validated. The legacy value is judged whole, with every continuation
    line, so the first line of a license text never becomes the identifier.
    Each of the two is allowed once: one that is there twice, with different
    values, is a list where a string belongs, and cannot be read.

    There are none when the release declares nothing there: it has no wheel,
    the wheel has no sidecar (``not_found`` says the lookup ended on a 404),
    or the sidecar holds none. Returns ``None`` when the sidecar lookup
    failed or its answer is not core metadata, so what the release declares
    is not known.
    """
    wheel_url = _extract_wheel_url(data)
    if not wheel_url:
        return [], ""
    sidecar_url = wheel_url + ".metadata"
    headers = fetcher_text(sidecar_url, client)
    if headers is None:
        return ([], "") if not_found(sidecar_url) else None
    # RFC 5322 unfolding: the continuation lines are part of one value.
    expressions = [value.replace("\n", " ") for value in headers.get("license-expression", [])]
    return _license_sources(
        {
            "license_expression": _single_value(expressions),
            "license": _single_value([value.strip() for value in headers.get("license", [])]),
            "classifiers": [entry.replace("\n", " ") for entry in headers.get("classifier", [])],
        }
    )


def _single_value(values: list[str]) -> str | list[str] | None:
    """The value of a header that is allowed once, or every one it has when they differ."""
    distinct = list(dict.fromkeys(values))
    return distinct if len(distinct) > 1 else next(iter(distinct), None)


def _resolve_version(
    name: str, spec: str, client: httpx.Client, fetcher: Fetcher
) -> tuple[str, dict | None]:
    """Resolve ``spec`` to a version of ``name``: ``(version, project-level response)``.

    A pinned spec is returned as written, with no request: pip installs a
    release that is pinned, yanked or not. Anything else is read from the
    project-level response, which is returned beside the version for the
    caller to go on reading. A range is the highest release satisfying it
    among those that can be installed (:func:`installable_releases`). No spec
    at all is the release that response describes, PyPI's latest, or the
    highest one that can be installed when the latest cannot. A response
    that lists no releases leaves the latest.

    The version is ``""`` when there is none to report: the lookup failed or
    its answer names no release, the requirement cannot be read, or no listed
    release satisfies it. It is
    never the latest release in place of one the range excludes. The walker
    and the license resolver both resolve through here.
    """
    pinned = _extract_pinned_version(spec)
    if pinned:
        return pinned, None
    project_data = fetcher(_project_url(name), client)
    if project_data is None:
        return "", None
    releases = installable_releases(project_data.get("releases"))
    if not spec.strip():
        latest = object_field(project_data, "info").get("version")
        if releases is None or latest in releases:
            return (latest if isinstance(latest, str) else ""), project_data
        spec = ">=0"
    return select_python_version(spec, releases or []) or "", project_data


def resolve_python_license(
    dep: Dependency,
    client: httpx.Client,
    *,
    fetcher: Fetcher = fetch_registry_json,
    pep658_fetcher: Callable[
        [str, httpx.Client], dict[str, list[str]] | None
    ] = fetch_pep658_metadata,
    not_found: Callable[[str], bool] = NO_KNOWN_404,
) -> LicenseInfo:
    """Resolve license for a Python package from PyPI.

    ``fetcher`` defaults to a direct HTTP fetch but can be the ``fetch``
    method of a :class:`~licenseal.resolvers.http.RegistryCache` to dedupe
    URLs that the transitive walker has already pulled. Same URLs are
    hit either way; the cache just short-circuits the second visit.

    ``not_found`` tells whether PyPI answered a URL that ``fetcher`` or
    ``pep658_fetcher`` returned nothing for with HTTP 404
    (``RegistryCache.not_found`` beside that cache's ``fetch`` and
    ``fetch_pep658``). It decides when another release answers for this one.
    A 404 for the release the declaration resolves to, pinned or selected by
    a range, means PyPI does not have it: another release then stands in for
    its license, reported as an estimate under that version. A 404 for a
    wheel's metadata sidecar means the wheel has none: a release that
    declares no license in its JSON either takes the license of the latest
    release, as an estimate. Any other miss is a lookup that failed, and
    nothing is borrowed for it. The default knows of no 404, so with it every
    miss is a failed lookup.
    """
    name = dep.name
    spec = dep.version_constraint.strip()

    version, project_data = _resolve_version(name, spec, client, fetcher)
    data: dict | None = None
    latest = object_field(project_data or {}, "info").get("version")
    if version and not spec and version == latest:
        # No constraint is the latest release, which the project-level
        # response describes, unless that release cannot be installed.
        data = project_data
    elif version:
        url = _release_url(name, version)
        data = fetcher(url, client)
        # A release PyPI does not have is a build published on another index
        # (an internal mirror, an accelerator-specific wheel index, a PEP 440
        # ``+local`` version) that the project's lockfile pins, or a release
        # a range selected from the project's list whose own endpoint is
        # gone. The project itself is on PyPI, so the closest release PyPI
        # does have stands in for the license rather than leaving the dep
        # UNKNOWN: the public release a ``+local`` build was made from, then
        # the latest release. A lookup that failed is not a missing release
        # and gets neither.
        public, local, _ = version.partition("+")
        if data is None and not_found(url) and local:
            url = _release_url(name, public)
            data = fetcher(url, client)
        if data is None and not_found(url):
            if project_data is None:
                project_data = fetcher(_project_url(name), client)
            data = project_data
    if data is None:
        # Resilience fallback: PyPI's HTTP retries exhausted (5xx storm,
        # partial outage). deps.dev runs on independent infrastructure
        # (Google API gateway vs PyPI's Fastly + PSF infra), so a
        # correlated outage is unlikely. Only fires when we know a
        # concrete version to query — a declaration that resolved to no
        # version has none to look up. Its answer is for that exact
        # version: nothing is borrowed from another release.
        if version:
            return resolve_via_deps_dev_stable_get(
                dep,
                version,
                system="PYPI",
                client=client,
                fetcher=fetcher,
            )
        return LicenseInfo(
            dependency=dep,
            license_id="UNKNOWN",
            license_raw="",
            from_registry=False,
        )
    info = object_field(data, "info")
    described = info.get("version")
    # The release the license is read for: the one ``data`` describes, until
    # another answers below.
    license_version: object = described if isinstance(described, str) else ""
    # The version is reported as the response spells it. One that names none or
    # another, as that of a stand-in does, does not change it.
    resolved_version = str(described) if _same_release(described, version) else version
    repository_url = _extract_repository_url(info)
    homepage_url = _extract_homepage_url(info)

    sources, undeclared = _license_sources(info)
    declared = _read_declared(sources)

    # PEP 658 fallback. The PyPI JSON API does generally surface PEP 639's
    # ``License-Expression``, the legacy ``license`` field, and classifiers
    # (warehouse PEP 639 implementation landed late 2024) — most Python deps
    # (~97% in measured stress-test corpora) resolve cleanly through one of
    # them. But for a minority (~3%), all of those JSON fields come back null
    # even though the wheel's own ``METADATA`` file (PEP 643) carries clean
    # license data. The trigger isn't well-documented externally; likely
    # indexer-side gap for specific uploads, not a deliberate PyPA design
    # choice. PEP 658's ``.metadata`` sidecar is the officially standardized
    # HTTPS mechanism for reading the wheel's canonical ``METADATA`` directly
    # — fetch and parse it only when the JSON-side fields yielded nothing
    # usable. It answers in the place of fields that declare nothing. Beside a
    # declaration licenseal cannot read it is one more second source, as the
    # classifiers are: it may state the version of a license family the JSON
    # names without one, and it never replaces the declaration.
    #
    # The sidecar is this release's own metadata, so it is read before the
    # project-level endpoint below, which describes the latest release.
    reading = _license_readings(declared.source)[0]
    if reading == "UNKNOWN" or is_family_without_version(reading):
        sidecar = _license_from_pep658(data, client, pep658_fetcher, not_found)
        if sidecar is None and not sources:
            # The sidecar could not be read, so what this release declares is
            # not known. That is a failed lookup of the release: deps.dev
            # answers for the exact version or nothing does, and no other
            # release is read in its place.
            return resolve_via_deps_dev_stable_get(
                dep,
                version,
                system="PYPI",
                client=client,
                fetcher=fetcher,
            )
        if sidecar is not None:
            # A field that says in both what it says is one source.
            sources += [source for source in sidecar[0] if source not in sources]
            undeclared = undeclared or sidecar[1]

    # Older releases publish sparse per-version metadata (no license_expression,
    # no classifiers); the project-level endpoint reflects current metadata for
    # the same package, so consult it as a last resort — only when neither the
    # release's JSON nor its sidecar declared anything. That endpoint describes
    # the latest release.
    if not sources:
        if project_data is None:
            project_data = fetcher(_project_url(name), client)
        if project_data is not None and project_data is not data:
            project_info = object_field(project_data, "info")
            sources, borrowed = _license_sources(project_info)
            if sources or not undeclared:
                undeclared = borrowed
                license_version = project_info.get("version")
            if not repository_url:
                repository_url = _extract_repository_url(project_info)
            if not homepage_url:
                homepage_url = _extract_homepage_url(project_info)

    declared = _read_declared(sources)
    license_id, all_apply_license_id = _license_readings(declared.source)

    return LicenseInfo(
        dependency=dep,
        license_id=license_id,
        license_raw=", ".join(declared.source.entries) or undeclared,
        repository_url=repository_url,
        homepage_url=homepage_url,
        resolved_version=resolved_version,
        from_registry=True,
        all_apply_license_id=all_apply_license_id,
        second_readings=_second_readings(declared.beside),
        # An estimate unless the release the license was read for is the one
        # reported: a stand-in release, or the latest release answering for a
        # release that declares nothing.
        license_estimated=not _same_release(license_version, resolved_version),
    )


class _Extras(NamedTuple):
    """A set of values of ``extra``: the names held, or every value but those.

    ``""`` is the value of an install that asks for no extra.
    """

    names: set[str]
    all_but: bool = False


def _both(left: _Extras, right: _Extras) -> _Extras:
    """The values in both sets. Uses up its arguments: neither is copied whole."""
    if left.all_but and right.all_but:
        fewer, more = sorted((left.names, right.names), key=len)
        more |= fewer
        return _Extras(more, all_but=True)
    if left.all_but:
        left, right = right, left
    if right.all_but:
        left.names.difference_update(right.names)
        return left
    return _Extras(left.names & right.names)


def _either(left: _Extras, right: _Extras) -> _Extras:
    """The values in one of the two sets or in both. Uses up its arguments."""
    names, any_but = _both(
        _Extras(left.names, not left.all_but), _Extras(right.names, not right.all_but)
    )
    return _Extras(names, not any_but)


def _met_by(nodes: list, known: Collection[str]) -> _Extras:
    """The values of ``extra`` that meet a marker, one value at a time.

    Policy:

    * A term on anything but ``extra`` (``python_version``, ``sys_platform``)
      counts as met. License obligations don't depend on where the package
      runs, so a copyleft dep behind a platform gate still needs reporting on
      every platform.
    * A term on ``extra`` is met by the values it says.

    ``nodes`` are the marker's terms as ``packaging`` parses them, a list
    where the marker has parentheses. As in ``packaging``, ``and`` binds
    tighter than ``or``. ``known`` are the values there are to tell for a
    comparison no set of names stands for (:func:`_term_met_by`).

    Computed as a set and not by evaluating the marker for each extra: a
    package can publish thousands of extras, and as many requirements.
    """
    met = _Extras(set())
    group = _Extras(set(), all_but=True)
    for node in nodes:
        if node == "or":
            met = _either(met, group)
            group = _Extras(set(), all_but=True)
        elif node != "and":
            term = _met_by(node, known) if isinstance(node, list) else _term_met_by(node, known)
            group = _both(group, term)
    return _either(met, group)


def _term_met_by(term: tuple, known: Collection[str]) -> _Extras:
    """The values of ``extra`` that meet a single ``(lhs, op, rhs)`` comparison.

    The names of extras are compared in their normalized form (PEP 685):
    metadata may spell one ``Test_Utils`` where a requirement asks for
    ``test-utils``. ``packaging`` normalizes the first comparison of a marker
    only.
    """
    lhs, op, rhs = term
    # One side is a Variable, the other a Value. Both expose `.value`, so
    # distinguish by the type name (Variable / Value are not in packaging's
    # public re-exports).
    extra_first, extra_last = (
        type(side).__name__ == "Variable" and side.value == "extra" for side in (lhs, rhs)
    )
    if not (extra_first or extra_last):
        return _Extras(set(), all_but=True)
    name = Ecosystem.PYTHON.identity((rhs if extra_first else lhs).value)
    if op.value in ("==", "!="):
        return _Extras({name}, all_but=op.value == "!=")
    if op.value in ("in", "not in"):
        # A comparison of strings, as PEP 508 defines it.
        within = {value for value in known if (value in name if extra_first else name in value)}
        return _Extras(within, all_but=op.value == "not in")
    # PEP 440 ordering ops (<, <=, >, >=) aren't meaningful for extra strings.
    # Be conservative: met, so the dep isn't silently dropped on a marker
    # shape we don't model.
    return _Extras(set(), all_but=True)


def _marker_met(marker: Marker | None, extras: frozenset[str]) -> bool:
    """Whether to follow a ``requires_dist`` entry when ``extras`` are asked for.

    ``extras`` are names in normalized form, with ``""`` among them for the
    default install.

    This is what fixes the historical bug where the walker massively
    over-reported on Python projects whose dep tree included extras-heavy
    transitives (packages that list hundreds or thousands of optional
    integrations under ``extra ==`` markers).
    """
    if marker is None:
        return True
    # Stable across packaging releases.
    met = _met_by(marker._markers, extras)  # type: ignore[attr-defined]  # noqa: SLF001
    if met.all_but:
        return any(extra not in met.names for extra in extras)
    return not met.names.isdisjoint(extras)


def _with_required_extras(requested: frozenset[str], own: list[Requirement]) -> frozenset[str]:
    """The requested extras of a package, and those they make it require of itself.

    ``own`` are its requirements on itself (``all = ["pkg[a,b]"]`` publishes
    ``pkg[a,b]; extra == "all"``). One that applies adds the extras it names
    to the release at hand, and these can add more. It is never a requirement
    on another release. ``""``, the default install, is among the result.

    Each requirement is looked at once, and again only for an extra that its
    marker names.
    """
    pending = ["", *map(Ecosystem.PYTHON.identity, requested)]
    added = [[Ecosystem.PYTHON.identity(extra) for extra in req.extras] for req in own]
    known = {*pending, *itertools.chain.from_iterable(added)}
    # What each requirement adds, by the extras that meet its marker, or
    # beside those that do not when any other does.
    met_by: dict[str, list[list[str]]] = {}
    met_by_others: list[tuple[set[str], list[str]]] = []
    for req, adds in zip(own, added, strict=True):
        # Stable across packaging releases.
        nodes = req.marker._markers if req.marker else []  # type: ignore[attr-defined]  # noqa: SLF001
        names, all_but = _met_by(nodes, known)
        if all_but:
            met_by_others.append((names, adds))
        else:
            for name in names:
                met_by.setdefault(name, []).append(adds)
    extras: set[str] = set()
    while pending:
        extra = pending.pop()
        if extra in extras:
            continue
        extras.add(extra)
        applying = met_by.get(extra, [])
        applying += [adds for names, adds in met_by_others if extra not in names]
        met_by_others = [(names, adds) for names, adds in met_by_others if extra in names]
        for adds in applying:
            pending += adds
            adds.clear()
    return frozenset(extras)


def fetch_python_dependencies(
    name: str,
    version: str,
    client: httpx.Client,
    *,
    parent_depth: int,
    parent_group: DependencyGroup = DependencyGroup.PROD,
    fetcher: Fetcher = fetch_registry_json,
    requested_extras: frozenset[str] = frozenset(),
) -> tuple[list[Dependency], bool]:
    """Fetch the package's declared dependencies from PyPI.

    Returns ``(children, complete)``. The children are the package's own
    ``requires_dist`` filtered by extras semantics (see
    :func:`_met_by`). Each returned ``Dependency`` carries
    the extras the *parent's* requirement specified for it (e.g.
    ``"requests[socks]"`` → child has ``extras={"socks"}``) so the walker can
    evaluate the child's own ``extra ==`` markers correctly when it recurses.

    A requirement of the package on itself is no child: it requests more of
    the package's own extras (see :func:`_with_required_extras`). A direct
    reference (``name @ git+https://…``) is a child with that origin and no
    constraint. It is not PyPI's package of its name.

    ``complete`` is False when the dependency list could not be determined:
    the fetch failed, ``info`` does not name the release asked for,
    ``requires_dist`` is not of the type PyPI documents, or an entry is one
    ``packaging`` does not parse. The entries that could be read are returned
    all the same. A ``requires_dist`` that is absent or ``null`` declares
    nothing.

    ``fetcher`` defaults to a direct HTTP fetch; the walker passes a
    cache-backed fetcher so the response is reused for license resolution.
    """
    data = fetcher(_release_url(name, version), client)
    info = data.get("info") if data is not None else None
    if not isinstance(info, dict):
        return [], False
    asked_for = _same_release(info.get("version"), version)
    requires = info.get("requires_dist")
    if requires is None:
        return [], asked_for
    if not isinstance(requires, list):
        return [], False
    parsed = [parse_requirement(raw) if isinstance(raw, str) else None for raw in requires]
    read = [req for req in parsed if req is not None]
    package = Ecosystem.PYTHON.identity(name)
    own: list[Requirement] = []
    others: list[Requirement] = []
    for req in read:
        on_itself = not req.url and Ecosystem.PYTHON.identity(req.name) == package
        (own if on_itself else others).append(req)
    extras = _with_required_extras(requested_extras, own)
    children = [
        Dependency(
            name=req.name,
            version_constraint=str(req.specifier),
            ecosystem=Ecosystem.PYTHON,
            group=parent_group,
            depth=parent_depth + 1,
            extras=frozenset(req.extras),
            origin=published_reference_origin(req.url) if req.url else "",
        )
        for req in others
        if _marker_met(req.marker, extras)
    ]
    return children, asked_for and len(read) == len(parsed)
