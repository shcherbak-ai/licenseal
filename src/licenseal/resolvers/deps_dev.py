"""Resolve license information for Go modules via deps.dev.

deps.dev is the Open Source Insights project — a Google-operated index over
public package ecosystems that, for Go specifically, runs Google's
``licensecheck`` library (a high-confidence SPDX template matcher) over each
module's LICENSE file at the version's tagged commit. The output is structured
SPDX identifiers in the response's ``licenses`` array.

This is **not** prose extraction. Go's conventional license declaration is
the LICENSE file at module root (there's no manifest field for it, by design);
deps.dev is the ecosystem's canonical reader. Same trust shape as reading
``Cargo.toml``'s ``license = "MIT"`` for crates.io, routed through Go's
actual declaration form.

Two endpoints are used:

* ``POST /v3alpha/versionbatch`` — primary, batches up to 5000 ``(name,
  version)`` lookups per request. Almost every scan ships in 1-2 batch
  calls instead of N single GETs, which both reduces wall-clock and gives
  us a separate rate-limit budget from per-version GETs.
* ``GET /v3/systems/GO/packages/{name}/versions/{version}`` — fallback for
  the rare case where the batch POST itself fails (network / 5xx). Stable
  v3, same response shape as the per-item ``version`` object inside the
  batch response.

The earlier prototype against ``pkg.go.dev/v1beta`` is preserved in the
project history. It was correct on coverage (≈98% on sequential probes)
but its single per-IP rate budget couldn't carry bulk scans of large Go
projects (~73% 429s at 16-way concurrency, with cumulative throttling
even at cap=4). deps.dev sits on Google's API gateway, supports the batch
shape natively, and ships independent rate budgets per endpoint.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any, cast

import httpx

from licenseal._concurrency import map_with_context
from licenseal.analysis.spdx import (
    all_apply_reading,
    and_join_licenses,
    collapse_bundled_license_pairs,
    conjoin_licenses,
    normalize_license,
    read_license_array,
)
from licenseal.models import Dependency, LicenseInfo
from licenseal.resolvers.http import (
    Fetcher,
    fetch_registry_json,
    fetch_registry_json_post,
    has_utf8_encoding,
    object_field,
    quote_coordinate,
)
from licenseal.resolvers.version_selection import concrete_maven_version, satisfies

_DEPS_DEV_BATCH_URL = "https://api.deps.dev/v3alpha/versionbatch"
_DEPS_DEV_V3_VERSION_URL = "https://api.deps.dev/v3/systems/GO/packages/{name}/versions/{version}"

# Maven-side equivalent of the version endpoint, used by the Maven
# resolver's deps.dev fallback path (see ``resolvers.maven_central``).
_DEPS_DEV_MAVEN_VERSION_URL = (
    "https://api.deps.dev/v3/systems/MAVEN/packages/{name}/versions/{version}"
)

# NuGet-side equivalent, used by the NuGet resolver as Tier 3 fallback
# when the NuGet flatcontainer .nuspec has neither <license type="expression">
# nor a mappable <licenseUrl>. deps.dev's NUGET index supplies SPDX results
# from its own licensecheck pass over the package's actual LICENSE file.
_DEPS_DEV_NUGET_VERSION_URL = (
    "https://api.deps.dev/v3/systems/NUGET/packages/{name}/versions/{version}"
)

# Transitive resolution: deps.dev's ``GetDependencies`` endpoint returns
# the resolved subgraph rooted at the requested ``(name, version)``.
# Documented as available for npm, Cargo, Maven, and PyPI (not Go); we
# use the Maven flavor to offload Maven's resolution model (parent POMs,
# ``<dependencyManagement>``, BOMs, ``${…}`` substitution) — implementing
# that ourselves would be weeks of work for an algorithm that ``mvn``
# already runs.
_DEPS_DEV_MAVEN_DEPS_URL = (
    "https://api.deps.dev/v3/systems/MAVEN/packages/{name}/versions/{version}:dependencies"
)

# Cap items per batch POST. Documented request-side ceiling is 5000, but
# the response truncates at exactly 100 entries regardless of request size
# (verified empirically against PYPI/NPM/CARGO systems: request 101 → 100
# returned, request 1000 → 100 returned, with the excess deps silently
# absent from ``responses``). Any chunk > 100 silently drops the tail and
# pushes those deps through the per-version fallback for no benefit, so
# 100 is the load-bearing value here, not a tunable. Smaller chunks also
# bound 5xx blast radius and let multiple chunks overlap in the executor.
_BATCH_CHUNK_SIZE = 100

# Ceiling on concurrent batch POSTs, applied on top of ``--max-workers``.
# Each POST asks deps.dev to run its license matcher over up to
# ``_BATCH_CHUNK_SIZE`` packages, so a batch request is far heavier
# server-side — and more rate-limit-sensitive — than the per-package GETs
# that ``--max-workers`` otherwise governs. Without this cap, a large
# monorepo (thousands of single-ecosystem deps → dozens of 100-dep chunks)
# scanned at a high worker count would burst that many heavy POSTs at the
# endpoint at once. ``--max-workers`` still governs DOWNWARD — lowering it
# throttles the batch too (``min`` below) — this only bounds the ceiling.
# This is the explicit per-endpoint knob the concurrency note in
# ``resolvers.http`` anticipates: visible and documented, not an invisible
# per-host cap that silently overrides the user-facing flag.
_BATCH_MAX_WORKERS = 8


def _extract_pinned_version(version_constraint: str) -> str | None:
    """Pass through Go-style pinned semver verbatim.

    Go versions are always pinned (no ranges in ``go.mod`` / ``go.sum``; even
    with ``go get`` users are resolving against pinned versions chosen by
    Minimum Version Selection). Accepts standard ``vMAJOR.MINOR.PATCH``,
    pseudo-versions (``v0.0.0-20240101000000-abcdef123456``), and
    pre-release/build-metadata variants. Returns the value unchanged if it
    looks plausibly version-like, else None.
    """
    spec = version_constraint.strip()
    if not spec:
        return None
    # Strip licenseal-internal ``==`` if present (the cross-ecosystem
    # transitive walker sometimes wraps versions that way).
    if spec.startswith("=="):
        spec = spec[2:].strip()
    if not spec.startswith("v"):
        return None
    if len(spec) < 2 or not spec[1].isdigit():
        return None
    return spec


# Systems whose ``licenses`` array repeats a registry field that does not
# say whether its entries are alternatives or all apply. For RubyGems the
# array is the gemspec's ``licenses = [...]``, the same field rubygems.org
# serves, so it is read the same way: under both readings
# (:func:`~licenseal.analysis.spdx.read_license_array`).
_UNDEFINED_LIST_SYSTEMS: frozenset[str] = frozenset({"RUBYGEMS"})


def _licenses_to_spdx(licenses_field: object, *, system: str = "") -> str:
    """Join the response's ``licenses`` array into the string reported as ``license_raw``.

    deps.dev's documented contract is to return ONE entry per version that
    holds the full SPDX expression — including operators::

        "licenses": ["MIT"]
        "licenses": ["Apache-2.0 OR MIT"]
        "licenses": ["Apache-2.0 WITH LLVM-exception"]

    Verified empirically across 600 sampled deps in PYPI / NPM / CARGO
    (probe ``licenseal-scans/_probe_deps_dev_batch_coverage.py``): 599/600
    were 0- or 1-entry; the multi-entry case effectively does not occur
    in practice. The multi-entry branch below is retained as defensive
    code, with per-system join semantics:

    * For a system in ``_UNDEFINED_LIST_SYSTEMS`` (RubyGems) the array is a
      list with no stated meaning — join with ``, `` and leave the reading
      to the caller.
    * For every other system, join with ``AND`` (the conservative /
      more-restrictive choice; the user can override via
      ``licenseal.review.toml``). An entry that is itself an ``OR``
      expression is parenthesised, so every entry stays binding. The
      license itself is read from the entries (:func:`_read_conjunction`).

    deps.dev surfaces ``"non-standard"`` for packages whose ``<licenseUrl>``
    (NuGet) or ``<license>`` (Maven) tag couldn't be matched to an SPDX
    expression — the publisher declared a license but in a shape
    deps.dev's licensecheck couldn't categorize. The string is returned
    by deps.dev as a "no opinion" signal, NOT a "proprietary license"
    claim. Some legacy .NET Framework / pre-2018 NuGet packages (the
    platform's own base libraries from that era among them) carry
    only an old ``<licenseUrl>`` pointing at
    Microsoft's generic ``.NET Library`` EULA page, hitting this code
    path. ``"non-standard"`` is never fed into ``normalize_license``
    (where it would alias to ``Proprietary`` — semantically wrong for the
    deps.dev source, even though that alias is correct for the
    Cargo-publisher source where the string is publisher-authored). An
    array that holds it, alone or beside other entries, has no usable
    entries: the entries beside it describe only part of the license, so
    reporting them would drop a term nobody classified. The caller then
    surfaces UNKNOWN, which is the accurate signal for "deps.dev couldn't
    classify", and an ecosystem with its own registry resolves there.
    """
    collected = _license_entries(licenses_field)
    if not collected:
        return ""
    if len(collected) == 1:
        return collected[0]
    if system in _UNDEFINED_LIST_SYSTEMS:
        return ", ".join(collected)
    return and_join_licenses(collected)


_NON_STANDARD_RE = re.compile(r"(?<![\w.+-])non-standard(?![\w.+-])", re.IGNORECASE)


def _license_entries(licenses_field: object) -> list[str]:
    """Distinct usable license entries of a ``licenses`` array, in the order given.

    An array with an entry that names no license has no usable entries at
    all: deps.dev's ``"non-standard"``, the "I can't classify this" signal
    (see :func:`_licenses_to_spdx`), by itself or within an expression, a
    blank string, or a value that is not a string. The entries beside it are
    not the whole license.
    """
    if not isinstance(licenses_field, list):
        return []
    entries = [entry for entry in licenses_field if isinstance(entry, str)]
    if len(entries) != len(licenses_field) or any(
        not entry.strip() or _NON_STANDARD_RE.search(entry) for entry in entries
    ):
        return []
    return list(dict.fromkeys(entries))


def _read_conjunction(entries: list[str], *, slash_is_choice: bool) -> tuple[str, str]:
    """``(license_id, all_apply_license_id)`` of an array whose entries all apply.

    The entries are the license texts the matcher found side by side. Each is
    read by itself, so an entry that is an expression keeps its operands and
    the length of the array is no reason to read none of it. An entry that is
    a comma- or slash-separated list keeps both readings. An entry that
    cannot be read leaves the array unread.
    """
    choice = [normalize_license(entry) for entry in entries]
    if "UNKNOWN" in choice:
        return "UNKNOWN", ""
    all_apply = [
        all_apply_reading(entry, slash_is_choice=slash_is_choice) or read
        for entry, read in zip(entries, choice, strict=True)
    ]
    return (
        conjoin_licenses(collapse_bundled_license_pairs(choice)),
        conjoin_licenses(collapse_bundled_license_pairs(all_apply)) if all_apply != choice else "",
    )


def _repo_url_from_links(links_field: object) -> str:
    """Find the SOURCE_REPO link from deps.dev's ``links`` array.

    deps.dev returns ``links: [{"label": "SOURCE_REPO", "url": "..."}, ...]``
    where SOURCE_REPO points to the canonical VCS URL (GitHub / GitLab / etc.).
    Used to populate ``LicenseInfo.repository_url`` so the table renderer
    can construct a LICENSE-file hint URL.
    """
    if not isinstance(links_field, list):
        return ""
    for entry in links_field:
        if not isinstance(entry, dict):
            continue
        entry_d = cast("dict[str, Any]", entry)
        if entry_d.get("label") != "SOURCE_REPO":
            continue
        url = entry_d.get("url")
        if isinstance(url, str) and url:
            return url
    return ""


def _is_about(version_object: dict[str, Any], dep: Dependency, pinned: str, *, system: str) -> bool:
    """Whether a ``version`` object is for the version of the package asked for.

    Its ``versionKey`` says so, in any spelling of the name and the version. A
    field that is absent, or not a string, says nothing against it.
    """
    key = object_field(version_object, "versionKey")
    stated = {field: value for field, value in key.items() if value and isinstance(value, str)}
    name = stated.get("name", dep.name)
    version = stated.get("version", pinned)
    return (
        stated.get("system", system) == system
        and dep.ecosystem.identity(name) == dep.identity
        and (version == pinned or satisfies(dep.ecosystem, version, f"=={pinned}") is True)
    )


def _license_info_from_version_object(
    dep: Dependency,
    pinned: str,
    version_object: dict[str, Any] | None,
    *,
    system: str,
) -> LicenseInfo:
    """Build a ``LicenseInfo`` from a deps.dev ``version`` object.

    Same shape returned by:
    * the stable v3 single-version GET (top-level response)
    * the batch v3alpha response, inside each ``responses[i].version``

    ``system`` is the deps.dev system token (``PYPI`` / ``NPM`` / ``CARGO`` /
    ``GO`` / ``MAVEN`` / ``NUGET`` / ``RUBYGEMS``). It decides how the
    ``licenses`` array is read: a RubyGems array is a list with no stated
    meaning and keeps both readings; any other array with several entries
    is a conjunction; a single entry is the expression it holds, where a
    comma- or slash-separated list keeps both readings too, except ``/`` in
    a Cargo license, which Cargo documents as a choice.

    When the version object is missing, is for another version or package
    (:func:`_is_about`), or has no ``licenses``, returns an UNKNOWN result.
    ``from_registry=True`` is preserved on a real response with no detectable
    license (distinguishes "registry confirmed empty" from "network failure /
    not found").
    """
    if version_object is None or not _is_about(version_object, dep, pinned, system=system):
        return LicenseInfo(
            dependency=dep,
            license_id="UNKNOWN",
            license_raw="",
            resolved_version=pinned,
            from_registry=False,
        )

    licenses = version_object.get("licenses")
    raw_license = _licenses_to_spdx(licenses, system=system)
    entries = _license_entries(licenses)
    slash_is_choice = system == "CARGO"
    if system in _UNDEFINED_LIST_SYSTEMS:
        normalized, all_apply_license_id = read_license_array(entries)
    elif len(entries) > 1:
        normalized, all_apply_license_id = _read_conjunction(
            entries, slash_is_choice=slash_is_choice
        )
    else:
        normalized = normalize_license(raw_license)
        all_apply_license_id = all_apply_reading(raw_license, slash_is_choice=slash_is_choice)
    repo_url = _repo_url_from_links(version_object.get("links"))

    # ``versionKey.version`` echoes the version we asked for; prefer it over
    # the pinned input so re-encoded round-trips (e.g. ``+incompatible``) are
    # reflected accurately in the report.
    response_version = pinned
    version_key = version_object.get("versionKey")
    if isinstance(version_key, dict):
        candidate = version_key.get("version")
        if isinstance(candidate, str) and candidate:
            response_version = candidate

    return LicenseInfo(
        dependency=dep,
        license_id=normalized,
        license_raw=raw_license,
        repository_url=repo_url,
        resolved_version=response_version,
        from_registry=True,
        all_apply_license_id=all_apply_license_id,
    )


def resolve_go_license(
    dep: Dependency,
    client: httpx.Client,
    *,
    fetcher: Fetcher = fetch_registry_json,
) -> LicenseInfo:
    """Single-version fallback for Go license resolution.

    Used when the batch POST itself failed (network / 5xx) and the bulk
    cache is empty for this dep. Hits ``api.deps.dev``'s stable v3
    single-version endpoint, which returns the same ``version``-object
    shape as the per-item batch response.

    ``fetcher`` defaults to a direct HTTP fetch; the CLI passes a
    ``RegistryCache.fetch`` so a repeated single-version lookup serves
    from memory.
    """
    pinned = _extract_pinned_version(dep.version_constraint)
    if pinned is None:
        return LicenseInfo(
            dependency=dep,
            license_id="UNKNOWN",
            license_raw="",
            from_registry=False,
        )
    return resolve_via_deps_dev_stable_get(
        dep,
        pinned,
        system="GO",
        client=client,
        fetcher=fetcher,
    )


def resolve_via_deps_dev_stable_get(
    dep: Dependency,
    pinned_version: str,
    *,
    system: str,
    client: httpx.Client,
    fetcher: Fetcher,
) -> LicenseInfo:
    """Hit ``api.deps.dev``'s stable v3 single-version GET for any system.

    Generic resilience-fallback / single-version helper used by:

    * :func:`resolve_go_license` — Go's primary single-version fallback
      when the batch POST fails (Go has no manifest license field, so
      deps.dev is the canonical source).
    * :func:`resolvers.pypi._fallback_to_deps_dev`,
      :func:`resolvers.npm_registry._fallback_to_deps_dev`,
      :func:`resolvers.crates_io._fallback_to_deps_dev` — final-tier
      resilience fallback when PyPI / npm registry / crates.io fetches
      have already exhausted their HTTP-retry budget. Independent
      infrastructure (deps.dev on Google API gateway vs the official
      registries) means correlated outages are unlikely.
    * :func:`resolvers.nuget._resolve_via_deps_dev` — NuGet's final tier
      after the flatcontainer ``.nuspec`` fetch fails to yield a
      usable license.

    URL-encodes ``dep.name`` and ``pinned_version`` because
    package names can contain ``/`` (Go module paths) and versions can
    contain ``+`` (Go ``+incompatible``, Python local-version segments).
    Returns an UNKNOWN ``LicenseInfo`` with ``from_registry=False`` when
    deps.dev itself returns no data — caller surfaces that as
    "no canonical source had license info."
    """
    encoded_name = quote_coordinate(dep.name, safe="")
    encoded_version = quote_coordinate(pinned_version, safe="")
    url = (
        f"https://api.deps.dev/v3/systems/{system}/packages/"
        f"{encoded_name}/versions/{encoded_version}"
    )
    data = fetcher(url, client)
    if data is None:
        return LicenseInfo(
            dependency=dep,
            license_id="UNKNOWN",
            license_raw="",
            resolved_version=pinned_version,
            from_registry=False,
        )
    return _license_info_from_version_object(dep, pinned_version, data, system=system)


def _build_batch_chunks(
    deps: list[Dependency],
    *,
    version_extractor: Callable[[str], str | None],
    chunk_size: int,
) -> list[list[tuple[Dependency, str]]]:
    """Pin, dedup, and chunk one system's deps for the batch endpoint.

    Deps whose constraint can't be pinned by ``version_extractor`` are
    dropped (they flow through the per-package resolver instead). So is a
    dep whose name or version has no UTF-8 encoding: the request body cannot
    carry it, and leaving it out keeps the rest of its chunk answerable.
    Dedup is by ``(name, version)`` — the same package can appear multiple
    times in the flattened dep list; one batch entry suffices, and the
    resolver-side cache lookup re-binds the result to each dep instance.
    """
    seen: set[tuple[str, str]] = set()
    deduped: list[tuple[Dependency, str]] = []
    for dep in deps:
        pinned = version_extractor(dep.version_constraint)
        if pinned is None:
            continue
        if not (has_utf8_encoding(dep.name) and has_utf8_encoding(pinned)):
            continue
        key = (dep.name, pinned)
        if key in seen:
            continue
        seen.add(key)
        deduped.append((dep, pinned))
    return [deduped[i : i + chunk_size] for i in range(0, len(deduped), chunk_size)]


def _fetch_batch_chunk(
    chunk: list[tuple[Dependency, str]],
    client: httpx.Client,
    *,
    system: str,
) -> dict[tuple[str, str], LicenseInfo | None]:
    """POST one chunk to the batch endpoint; index results by ``(name, version)``.

    Returns an empty dict on whole-chunk failure (keys stay absent so each
    dep falls back to the single-version GET path; the outer merge stays a
    simple ``dict.update``). Responses are indexed by each entry's
    ``request.versionKey`` echo so any server-side reordering is tolerated.
    If ``request`` is missing, or ``version`` (the response data object) is
    for another version or package, the entry is dropped; if ``version`` is
    missing, the ``(name, version)`` is recorded as ``None``
    (confirmed-not-found).
    """
    body = {
        "requests": [
            {
                "versionKey": {
                    "system": system,
                    "name": dep.name,
                    "version": pinned,
                }
            }
            for dep, pinned in chunk
        ]
    }
    out: dict[tuple[str, str], LicenseInfo | None] = {}
    data = fetch_registry_json_post(_DEPS_DEV_BATCH_URL, body, client)
    if data is None:
        return out

    responses = data.get("responses", [])
    if not isinstance(responses, list):
        return out
    for resp in responses:
        if not isinstance(resp, dict):
            continue
        req = resp.get("request")
        if not isinstance(req, dict):
            continue
        version_key = req.get("versionKey")
        if not isinstance(version_key, dict):
            continue
        name = version_key.get("name")
        ver = version_key.get("version")
        if not isinstance(name, str) or not isinstance(ver, str):
            continue
        key = (name, ver)
        version_obj = resp.get("version")
        if isinstance(version_obj, dict):
            # Re-bind through the chunk's source Dependency — the
            # LicenseInfo is rebound again at the call site via
            # ``replace(info, dependency=dep)``.
            sentinel = next(
                (dep for dep, pinned in chunk if dep.name == name and pinned == ver),
                None,
            )
            # An answer for something else is none for what was asked.
            if sentinel is None or not _is_about(version_obj, sentinel, ver, system=system):
                continue
            out[key] = _license_info_from_version_object(sentinel, ver, version_obj, system=system)
        else:
            out[key] = None
    return out


def _version_extractor_for(system: str) -> Callable[[str], str | None]:
    """Return the per-system version normalizer for batch requests.

    Imports are deferred because several resolver modules import from this
    module (URL constants, ``_license_info_from_version_object``); importing
    them at module top would be circular. Per-system pinning notes:

    * ``GO`` — versions are always pinned; plausible semver passes through.
    * ``MAVEN`` — ``group:artifact`` is already the deps.dev ``name`` form,
      so only the ``version_constraint`` side needs normalizing, through
      the one reading the POM resolver and the walk use
      (``version_selection.concrete_maven_version``). The per-dep
      ``resolve_maven_central_license`` path remains canonical for artifacts
      whose license lives in a parent POM that deps.dev's ``licensecheck``
      over the artifact's own LICENSE file doesn't see.
    * ``CARGO`` — only ``=X.Y.Z`` / ``==X.Y.Z`` exact pins batch; range
      specs, ``=1.2`` and ``=1`` among them, need crates.io's version list
      and flow through ``resolve_rust_license``'s per-crate path.
    * ``NPM`` — package-alias unwrapping (``"npm:<target>@<spec>"``) happens
      at discovery, so ``dep.name`` is already the target package.
    * ``RUBYGEMS`` — lockfiles emit ``==X.Y.Z`` pins for every spec;
      manifest-only range specs return ``None`` and flow through
      ``resolve_ruby_license`` against the v1 latest-version endpoint.
    """
    if system == "GO":
        return _extract_pinned_version
    if system == "MAVEN":
        return concrete_maven_version
    if system == "NUGET":
        from licenseal.resolvers.nuget import _extract_pinned_version_nuget

        return _extract_pinned_version_nuget
    if system == "PYPI":
        from licenseal.resolvers.pypi import _extract_pinned_version as _extract_pypi_pin

        return _extract_pypi_pin
    if system == "NPM":
        from licenseal.resolvers.npm_registry import _extract_pinned_version as _extract_npm_pin

        return _extract_npm_pin
    if system == "CARGO":
        from licenseal.resolvers.crates_io import _extract_pinned_version as _extract_cargo_pin

        return _extract_cargo_pin
    if system == "RUBYGEMS":
        from licenseal.resolvers.rubygems import _extract_pinned_version as _extract_ruby_pin

        return _extract_ruby_pin
    raise ValueError(f"unknown deps.dev system: {system}")


def bulk_resolve_licenses(
    deps_by_system: Mapping[str, list[Dependency]],
    client: httpx.Client,
    *,
    chunk_size: int = _BATCH_CHUNK_SIZE,
    max_workers: int,
) -> dict[str, dict[tuple[str, str], LicenseInfo | None]]:
    """Pre-resolve licenses for every batched ecosystem in one shared fan-out.

    ``deps_by_system`` maps deps.dev system identifiers (``"GO"``,
    ``"PYPI"``, ``"NPM"``, ``"CARGO"``, ``"MAVEN"``, ``"NUGET"``,
    ``"RUBYGEMS"``) to that ecosystem's dep list. Returns one
    ``(name, version) -> LicenseInfo | None`` cache per input system:

    * **present, ``LicenseInfo``** — batch returned a real result. Caller
      uses it directly.
    * **present, ``None``** — batch confirmed the version doesn't exist
      (response had ``request`` but no ``version`` field). Caller skips
      further fetches and emits UNKNOWN (Go) or falls back (the rest).
    * **absent** — the chunk's POST failed, the dep's version couldn't be
      pinned by the system's extractor, or its name or version has no
      UTF-8 encoding. Caller falls through to the per-package
      official-registry path.

    Every system's chunks fan out through ONE threadpool
    ``min(chunks, max_workers, _BATCH_MAX_WORKERS)`` wide, so a polyglot
    scan overlaps its per-ecosystem batch POSTs instead of paying one
    sequential pool round per ecosystem — while the combined in-flight
    POST count against this rate-limit-sensitive endpoint keeps the same
    ceiling a single-ecosystem scan has. ``--max-workers`` still throttles
    downward; the cap only bounds the ceiling.
    """
    tagged_chunks: list[tuple[str, list[tuple[Dependency, str]]]] = []
    for system, deps in deps_by_system.items():
        extractor = _version_extractor_for(system)
        for chunk in _build_batch_chunks(deps, version_extractor=extractor, chunk_size=chunk_size):
            tagged_chunks.append((system, chunk))

    caches: dict[str, dict[tuple[str, str], LicenseInfo | None]] = {
        system: {} for system in deps_by_system
    }
    if not tagged_chunks:
        return caches
    if len(tagged_chunks) == 1:
        # Single chunk — fetch inline rather than paying pool setup.
        system, chunk = tagged_chunks[0]
        caches[system].update(_fetch_batch_chunk(chunk, client, system=system))
        return caches

    def _fetch_one(
        tagged: tuple[str, list[tuple[Dependency, str]]],
    ) -> tuple[str, dict[tuple[str, str], LicenseInfo | None]]:
        system, chunk = tagged
        return system, _fetch_batch_chunk(chunk, client, system=system)

    # Carry the caller's context into the batch-POST workers (see
    # licenseal._concurrency): a bare pool fetches in an empty context.
    for system, chunk_result in map_with_context(
        _fetch_one, tagged_chunks, min(max_workers, _BATCH_MAX_WORKERS)
    ):
        caches[system].update(chunk_result)
    return caches


def _fetch_deps_dev_dependencies(
    url: str,
    client: httpx.Client,
    fetcher: Fetcher,
) -> tuple[list[tuple[str, str]], list[tuple[str, str, str, str]], bool]:
    """Generic ``GetDependencies`` response parser.

    Used by :func:`fetch_maven_dependencies`. NuGet GetDependencies is
    NOT supported by deps.dev (docs explicitly list only npm / Cargo /
    Maven / PyPI; the NUGET URL returns 404). NuGet transitive
    resolution uses the nuspec-based walker in ``resolvers.nuget``
    instead.

    The third element tells whether the graph was read in full. It was not
    when the fetch failed (a version deps.dev does not know answers 404),
    the response carries an ``error``, ``nodes`` or ``edges`` is not a list,
    ``nodes`` is empty, a node is not a named, versioned package, or an edge
    does not lead from one listed node to another. What could be read is
    returned all the same. An ``edges`` that is absent or ``null`` lists
    nothing.
    """
    data = fetcher(url, client)
    if data is None:
        return ([], [], False)
    # A package without dependencies is a graph of one node, never of none.
    raw_nodes = data.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        return ([], [], False)
    complete = not data.get("error")

    # First pass: build the node table. Index 0 is always the SELF root
    # by deps.dev convention; we keep it in the indexed lookup so edge
    # ``fromNode``/``toNode`` references resolve correctly, but we don't
    # emit it as a dep (the caller already has the direct dep object).
    node_table: list[tuple[str, str] | None] = []
    nodes_out: list[tuple[str, str]] = []
    for raw_node in raw_nodes:
        version_key = raw_node.get("versionKey") if isinstance(raw_node, dict) else None
        node_name = version_key.get("name") if isinstance(version_key, dict) else None
        node_version = version_key.get("version") if isinstance(version_key, dict) else None
        if not isinstance(node_name, str) or not isinstance(node_version, str):
            node_table.append(None)
            complete = False
            continue
        relation = raw_node.get("relation")
        node_table.append((node_name, node_version))
        if relation == "SELF":
            continue
        nodes_out.append((node_name, node_version))

    raw_edges = data.get("edges")
    if raw_edges is None:
        raw_edges = []
    if not isinstance(raw_edges, list):
        return (nodes_out, [], False)
    edges_out: list[tuple[str, str, str, str]] = []
    for raw_edge in raw_edges:
        parent = _node_at(node_table, raw_edge, "fromNode")
        child = _node_at(node_table, raw_edge, "toNode")
        if parent is None or child is None:
            complete = False
            continue
        edges_out.append((*parent, *child))
    return (nodes_out, edges_out, complete)


def _node_at(
    node_table: list[tuple[str, str] | None], edge: object, end: str
) -> tuple[str, str] | None:
    """The node that one end of an edge names by its position, if it is one."""
    index = edge.get(end) if isinstance(edge, dict) else None
    if type(index) is not int or not 0 <= index < len(node_table):
        return None
    return node_table[index]


def fetch_maven_dependencies(
    name: str,
    version: str,
    client: httpx.Client,
    *,
    fetcher: Fetcher = fetch_registry_json,
) -> tuple[list[tuple[str, str]], list[tuple[str, str, str, str]], list[tuple[str, str]]]:
    """Fetch the resolved Maven dependency subgraph for ``(name, version)``.

    Hits ``api.deps.dev``'s ``GetDependencies`` endpoint with the MAVEN
    system. The response shape::

        {
            "nodes": [
                {"versionKey": {"system":"MAVEN", "name":"g:a", "version":"1.0"},
                 "relation": "SELF"},
                {"versionKey": {"system":"MAVEN", "name":"x:y", "version":"2.0"},
                 "relation": "DIRECT"},
                ...
            ],
            "edges": [
                {"fromNode": 0, "toNode": 1, "requirement": "2.0"},
                ...
            ],
            "error": ""  // populated when the resolver couldn't fully expand
        }

    ``relation`` distinguishes the requested root (``SELF``) from deps it
    pulls in (``DIRECT`` / ``INDIRECT``). We skip the SELF node and emit
    every other node as a ``(coord, version)`` tuple; the edge list is
    re-mapped from node-index to ``(from_coord, from_version, to_coord,
    to_version)`` so the caller can build a name-keyed edge graph for
    reachability attribution.

    Returns ``(nodes, edges, unread)``. ``unread`` lists the packages whose
    dependencies could not be read: ``(name, version)`` itself when deps.dev
    did not return its whole graph (the fetch failed, the version is not
    indexed, or the response reports an ``error``), and nothing otherwise.
    The nodes that were read are returned either way, and the direct dep
    still flows through with whatever license info we already have.
    """
    encoded_name = quote_coordinate(name, safe="")
    encoded_version = quote_coordinate(version, safe="")
    url = _DEPS_DEV_MAVEN_DEPS_URL.format(name=encoded_name, version=encoded_version)
    nodes, edges, complete = _fetch_deps_dev_dependencies(url, client, fetcher)
    return (nodes, edges, [] if complete else [(name, version)])
