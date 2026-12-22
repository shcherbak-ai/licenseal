"""Resolve license information from the npm registry."""

from __future__ import annotations

import re
import reprlib
from collections.abc import Callable

import httpx

from licenseal.analysis.spdx import (
    all_apply_reading,
    normalize_license,
    read_license_array,
    versions_stated_beside,
)
from licenseal.discovery.npm._specs import declared_package, published_spec_origin
from licenseal.models import (
    Dependency,
    DependencyGroup,
    Ecosystem,
    LicenseInfo,
    strip_url_credentials,
)
from licenseal.resolvers.deps_dev import resolve_via_deps_dev_stable_get
from licenseal.resolvers.http import (
    NO_KNOWN_404,
    Fetcher,
    fetch_registry_json,
    object_field,
    quote_coordinate,
)
from licenseal.resolvers.version_selection import resolve_npm_spec, satisfies

_NPM_REGISTRY_URL = "https://registry.npmjs.org"
# A prerelease (``-rc.1``), build metadata (``+build.5``), or the first and
# then the second may follow the three numbers.
_PINNED_VERSION_RE = re.compile(
    r"v?(\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?)", re.ASCII
)

# Characters the names of packages published before npm's current naming rules
# may hold; the registry is asked for them as written.
_LEGACY_NAME_CHARACTERS = "!'()*"


def _package_url(name: str) -> str:
    """Package endpoint: every published version and the dist-tags.

    The ``/`` of a scoped name (``@scope/name``) separates two path segments,
    as the registry serves it. It is the only ``/`` a name has: any other one
    is encoded with the segment it is in.
    """
    scope, slash, rest = name.partition("/")
    if slash and scope.startswith("@"):
        scope = quote_coordinate(scope, safe="@" + _LEGACY_NAME_CHARACTERS)
        return f"{_NPM_REGISTRY_URL}/{scope}/{quote_coordinate(rest, safe=_LEGACY_NAME_CHARACTERS)}"
    return f"{_NPM_REGISTRY_URL}/{quote_coordinate(name, safe=_LEGACY_NAME_CHARACTERS)}"


def _version_url(name: str, version: str) -> str:
    """Endpoint of one version, or of the version a dist-tag (``latest``) names.

    ``+`` before a version's build metadata is sent as written.
    """
    return f"{_package_url(name)}/{quote_coordinate(version, safe='+')}"


def _extract_pinned_version(version_constraint: str) -> str | None:
    """Return the exact npm version when the spec is pinned.

    A spec pins when it is one complete version and nothing else: bare
    (``1.2.3``), behind npm's equality operator (``=1.2.3``, ``= 1.2.3``),
    or in licenseal's internal lockfile-output form (``==1.2.3``), which the
    npm lockfile parsers emit for resolved deps. A ``v`` prefix is allowed
    in each (``v1.2.3``, ``=v1.2.3``) and is not part of the version.

    Anything else is a range and returns None: another operator, a partial
    version (``=1.2`` covers every ``1.2.x``), several comparators, ``||``.
    """
    spec = version_constraint.strip()
    if spec.startswith("=="):
        spec = spec[2:].strip()
    elif spec.startswith("="):
        spec = spec[1:].strip()
    match = _PINNED_VERSION_RE.fullmatch(spec)
    return match.group(1) if match else None


def _normalize_repository_url(url: str) -> str:
    """Normalize npm repository references into browser-friendly HTTPS links."""
    # Before a location without a scheme becomes a path on github.com.
    normalized = strip_url_credentials(url.strip())
    if not normalized:
        return ""
    if normalized.startswith("git+"):
        normalized = normalized[4:]
    if normalized.startswith("git://"):
        normalized = "https://" + normalized[6:]
    if normalized.startswith("github:"):
        normalized = f"https://github.com/{normalized[7:]}"
    elif normalized.startswith("gitlab:"):
        normalized = f"https://gitlab.com/{normalized[7:]}"
    elif normalized.startswith("bitbucket:"):
        normalized = f"https://bitbucket.org/{normalized[10:]}"
    elif normalized.count("/") == 1 and "://" not in normalized and not normalized.startswith("@"):
        normalized = f"https://github.com/{normalized}"
    if "#" in normalized:
        normalized = normalized.split("#", 1)[0]
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    return normalized


def _extract_repository_url(data: dict) -> str:
    """Best-effort extraction of the package repository URL from npm metadata."""
    repository = data.get("repository", "")
    if isinstance(repository, str):
        return _normalize_repository_url(repository)
    if isinstance(repository, dict):
        url = repository.get("url", "")
        if isinstance(url, str):
            return _normalize_repository_url(url)
    return ""


def _extract_homepage_url(data: dict) -> str:
    """Best-effort extraction of the package homepage URL from npm metadata.

    Kept separate from ``_extract_repository_url`` so consumers can
    distinguish a package-author-supplied homepage (untrusted, may point
    anywhere) from a structured ``repository`` URL.
    """
    homepage = data.get("homepage", "")
    if isinstance(homepage, str) and homepage.strip():
        return _normalize_repository_url(homepage)
    return ""


def _license_name(entry: object) -> object:
    """The license of a ``license`` / ``licenses`` entry, which may be an object.

    That of the legacy ``{"type": ..., "url": ...}`` object is its ``type``,
    or its URL when the type names a license family and the URL the version.
    """
    if not isinstance(entry, dict):
        return entry
    name, url = entry.get("type"), entry.get("url")
    if isinstance(name, str) and isinstance(url, str) and versions_stated_beside(name, [url]):
        return url
    return name


def _read_legacy_licenses(raw: object) -> tuple[str, str, str]:
    """Read the pre-modern ``licenses`` (plural) field.

    npm's pre-CommonJS-era convention published license metadata as
    ``"licenses": [{"type": "MIT", "url": "..."}]``, as one such object, or
    with plain strings in their place. Many old-but-still-used packages never
    switched to the modern singular ``"license"`` string. Several entries
    express dual licensing: they are a choice.

    Returns ``(license_raw, license_id, all_apply_license_id)``. Each entry is
    read by itself, so nothing written in one reaches the entries beside it,
    and an entry that is a list with no defined meaning (``MIT, ISC``) keeps
    its two readings. An entry that names no license leaves the whole field
    unread: the entries beside it do not say what it says.
    """
    entries = raw if isinstance(raw, list) else [raw]
    types = [_license_name(entry) for entry in entries]
    names = [value.strip() for value in types if isinstance(value, str)]
    if not names or len(names) != len(types) or not all(names):
        return "", "UNKNOWN", ""
    all_apply = [all_apply_reading(name) for name in names]
    both = [reading or name for reading, name in zip(all_apply, names, strict=True)]
    return (
        names[0] if len(names) == 1 else "(" + " OR ".join(names) + ")",
        read_license_array(names)[0],
        read_license_array(both)[0] if any(all_apply) else "",
    )


def _resolve_version(
    name: str, spec: str, client: httpx.Client, fetcher: Fetcher
) -> tuple[str, dict | None]:
    """Resolve ``spec`` to a version of ``name``: ``(version, response read for it)``.

    A pinned spec is returned as written, with no request, unless it holds
    build metadata: npm publishes a version without it, so the spelling the
    package document lists is the one to look up. No spec at all is the
    version the ``latest`` dist-tag names, read from that version's document.
    Anything else is a dist-tag or a range, resolved on the package document
    (:func:`resolve_npm_spec`). The response that was read is returned beside
    the version for the caller to go on reading.

    The version is ``""`` when there is none to report: the lookup failed or
    its answer names no version, the spec cannot be read, or no listed version
    satisfies it. The walker and the license resolver both resolve through
    here.
    """
    pinned = _extract_pinned_version(spec) or ""
    if pinned and "+" not in pinned:
        return pinned, None
    if not spec.strip():
        latest = fetcher(_version_url(name, "latest"), client)
        version = latest.get("version") if latest is not None else None
        return (version if isinstance(version, str) else ""), latest
    package_data = fetcher(_package_url(name), client)
    if package_data is None:
        return pinned, None
    return resolve_npm_spec(package_data, pinned or spec) or pinned, package_data


def _is_version(described: object, version: str) -> bool:
    """Whether the version a document names is ``version``, in any spelling of it."""
    return isinstance(described, str) and (
        described == version or satisfies(Ecosystem.NPM, described, f"={version}") is True
    )


def _version_entry(package_data: dict | None, version: str) -> dict | None:
    """The entry a package document has for ``version``: that version's own metadata."""
    versions = package_data.get("versions") if package_data is not None else None
    entry = versions.get(version) if isinstance(versions, dict) else None
    return entry if isinstance(entry, dict) else None


def resolve_npm_license(
    dep: Dependency,
    client: httpx.Client,
    *,
    fetcher: Fetcher = fetch_registry_json,
    not_found: Callable[[str], bool] = NO_KNOWN_404,
) -> LicenseInfo:
    """Resolve license for an npm package from the registry.

    ``fetcher`` defaults to a direct HTTP fetch but can be the ``fetch``
    method of a :class:`~licenseal.resolvers.http.RegistryCache` to dedupe
    URLs already fetched by the transitive walker.

    The version the declaration resolves to, pinned or selected by a range,
    is looked up at its own endpoint. ``not_found`` tells whether the
    registry answered a URL that ``fetcher`` returned nothing for with HTTP
    404 (``RegistryCache.not_found`` beside that cache's ``fetch``). A 404
    means the registry has no document at that endpoint: the package
    document's entry for the version, which is the same release's metadata,
    then answers. Any other miss is a lookup that failed, and is not answered
    from the package document. The default knows of no 404, so with it every
    miss is a failed lookup.
    """
    name = dep.name
    spec = dep.version_constraint.strip()

    version, fetched = _resolve_version(name, spec, client, fetcher)
    data: dict | None = None
    if not spec:
        # No spec is the version ``latest`` names, which that response
        # describes. One that names none is no version's document.
        data = fetched if version else None
    elif version:
        url = _version_url(name, version)
        data = fetcher(url, client)
        if data is None and not_found(url):
            package_data = fetched if fetched is not None else fetcher(_package_url(name), client)
            data = _version_entry(package_data, version)
    if data is None:
        # Resilience fallback: npm registry's HTTP retries exhausted
        # (5xx storm, partial outage). deps.dev runs on independent
        # infrastructure so a correlated outage is unlikely. Only fires
        # when we have a concrete version — a spec that resolved to none
        # has no version to look up.
        if version:
            return resolve_via_deps_dev_stable_get(
                dep,
                version,
                system="NPM",
                client=client,
                fetcher=fetcher,
            )
        return LicenseInfo(
            dependency=dep,
            license_id="UNKNOWN",
            license_raw="",
            from_registry=False,
        )

    # The version is reported as the document spells it. One that names none is
    # still the one asked for, and one that names another does not change it:
    # its license is an estimate.
    stated = data.get("version")
    described = stated if isinstance(stated, str) else ""
    resolved_version = described if _is_version(described, version) else version
    repository_url = _extract_repository_url(data)
    homepage_url = _extract_homepage_url(data)

    # ``license`` is a string, or the legacy ``{"type": ...}`` object.
    declared = data.get("license")
    raw_license = "" if declared is None else _license_name(declared)
    second_readings = ("", "")
    if not isinstance(raw_license, str):
        # A value of another shape declares a license that cannot be read. The
        # older field is not read in its place, but beside it.
        raw_license, license_id, all_apply_license_id = reprlib.repr(declared), "UNKNOWN", ""
        second_readings = _read_legacy_licenses(data.get("licenses"))[1:]
    elif raw_license:
        license_id = normalize_license(raw_license)
        # npm defines ``license`` as an SPDX expression: ``,`` and ``/``
        # between licenses have no meaning there.
        all_apply_license_id = all_apply_reading(raw_license)
    else:
        # Legacy npm metadata used a `licenses` array (or single dict) instead
        # of the modern `license` string. Many packages published before the
        # convention change still ship the plural-form metadata; without this
        # fallback they classify as UNKNOWN despite declaring a license.
        raw_license, license_id, all_apply_license_id = _read_legacy_licenses(data.get("licenses"))

    return LicenseInfo(
        dependency=dep,
        license_id=license_id,
        license_raw=raw_license,
        repository_url=repository_url,
        homepage_url=homepage_url,
        resolved_version=resolved_version,
        from_registry=True,
        all_apply_license_id=all_apply_license_id,
        second_readings=second_readings,
        license_estimated=described not in ("", resolved_version),
    )


def fetch_npm_dependencies(
    name: str,
    version: str,
    client: httpx.Client,
    *,
    parent_depth: int,
    parent_group: DependencyGroup = DependencyGroup.PROD,
    include_optional: bool = True,
    include_peer: bool = True,
    fetcher: Fetcher = fetch_registry_json,
) -> tuple[list[Dependency], bool]:
    """Fetch the package's declared dependencies from the npm registry.

    Returns ``(children, complete)``. Reads ``dependencies``,
    ``peerDependencies``, and ``optionalDependencies`` from the
    version-specific metadata. ``devDependencies`` are skipped (callers
    handle dev filtering at the orchestrator level via ``--dev``). A name in
    several of them is one dependency, declared as npm reads it: the entry
    of ``optionalDependencies`` overrides that of ``dependencies``, which
    overrides that of ``peerDependencies``.

    A peer dependency that ``peerDependenciesMeta`` marks optional is not a
    requirement: npm does not install it for this package.

    A spec that names a git repository, a URL, or a path is a child with that
    origin and no constraint. It is not the registry package of its name.

    ``complete`` is False when the dependency list could not be determined:
    the fetch failed, the document does not name the version asked for, one
    of those fields is present and is not an object, or an entry has no name
    or no spec that is a string. Whatever could be read is returned all the
    same. A field that is absent or ``null`` declares nothing.

    Children inherit ``parent_group``: a transitive only reachable through
    a devDep stays in the dev group so the dev → warning downgrade applies
    correctly. Default PROD matches the most common case (transitives of a
    prod-group seed) and keeps single-call test sites unchanged.

    ``fetcher`` defaults to a direct HTTP fetch; the walker passes a
    cache-backed fetcher so the response is reused for license resolution.
    """
    data = fetcher(_version_url(name, version), client)
    if data is None:
        return [], False
    complete = _is_version(data.get("version"), version)
    out: list[Dependency] = []
    seen: set[str] = set()
    peer_meta = object_field(data, "peerDependenciesMeta")
    # In the order of precedence: the first field that names a package has it.
    fields: list[str] = ["dependencies"]
    if include_optional:
        fields.insert(0, "optionalDependencies")
    if include_peer:
        fields.append("peerDependencies")
    for field_name in fields:
        deps_dict = data.get(field_name)
        if deps_dict is None:
            continue
        if not isinstance(deps_dict, dict):
            complete = False
            continue
        for dep_name, spec in deps_dict.items():
            if (
                field_name == "peerDependencies"
                and object_field(peer_meta, dep_name).get("optional") is True
            ):
                continue
            if not dep_name or not isinstance(spec, str):
                complete = False
                continue
            if dep_name in seen:
                continue
            seen.add(dep_name)
            target_name, target_spec = declared_package(dep_name, spec)
            origin = published_spec_origin(target_spec)
            out.append(
                Dependency(
                    name=target_name,
                    version_constraint="" if origin else target_spec,
                    ecosystem=Ecosystem.NPM,
                    group=parent_group,
                    depth=parent_depth + 1,
                    origin=origin,
                )
            )
    return out, complete
