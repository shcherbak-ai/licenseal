"""Resolve license information for Composer packages from Packagist.

Lockfile-first resolver: composer.lock embeds an SPDX-shaped ``license``
field per package, so the resolver answers from that map when available
and only falls back to Packagist's ``/p2/{vendor}/{package}.json`` endpoint
for deps the lockfile doesn't cover (manifest-only mode) or where the
lockfile's license field is empty.

Packagist exposes no batch endpoint, and deps.dev does not index
Packagist — so the per-package fallback is the only network path here.
Lockfile-first behaviour minimizes load on a donation-funded registry.
"""

from __future__ import annotations

from typing import Any

import httpx

from licenseal.analysis.spdx import all_apply_reading, normalize_license
from licenseal.discovery.php.lockfiles import LockfileLicenseMap
from licenseal.models import Dependency, DependencyGroup, Ecosystem, LicenseInfo
from licenseal.resolvers.http import Fetcher, fetch_registry_json, quote_coordinate
from licenseal.resolvers.version_selection import composer_version, select_version

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.PHP.identity

_PACKAGIST_REGISTRY_URL = "https://repo.packagist.org/p2"

# Composer 2 metadata is served minified. A response marked
# ``"minified": "composer/2.0"`` lists, for every version entry after the
# first, only the keys whose value differs from the entry before it; the
# string ``"__unset"`` stands for a key the entry does not have.
_MINIFIED_FORMAT = "composer/2.0"
_MINIFIED_UNSET = "__unset"


def _packagist_url(name: str) -> str:
    """Build the canonical Packagist v2 metadata URL for a package.

    The ``/`` between vendor and package separates two path segments. It is
    the only ``/`` a name has: any other one is encoded with the package.
    """
    vendor, slash, package = name.lower().partition("/")
    return (
        f"{_PACKAGIST_REGISTRY_URL}/{quote_coordinate(vendor)}{slash}"
        f"{quote_coordinate(package)}.json"
    )


def _extract_pinned_version(version_constraint: str) -> str | None:
    """Return the exact Composer version when the spec is pinned.

    The PHP lockfile parser emits ``==X.Y.Z``; manifest-mode constraints
    use Composer-native shapes (``^1.2``, ``~1.2``, ``1.2.*``, ``dev-main``,
    ``>=1.0 <2.0``). Only the ``==`` form pins. Returns the version in the
    canonical (v-stripped) form so lockfile-license map lookups are shape-
    stable regardless of how the publisher tagged the release.
    """
    spec = version_constraint.strip()
    if not spec or " " in spec or "||" in spec:
        return None
    if spec.startswith("=="):
        candidate = spec[2:].strip()
        if not candidate:
            return None
        return candidate.lstrip("v")
    return None


def _normalize_repository_url(url: str) -> str:
    """Normalize Composer repository URLs into browser-friendly HTTPS links.

    Composer's ``source.url`` carries the upstream VCS URL — typically
    ``git@github.com:...`` (SSH form) or ``https://github.com/...git``.
    Reports want HTTPS without the trailing ``.git`` so the link opens
    the human-readable page.
    """
    normalized = url.strip()
    if not normalized:
        return ""
    if normalized.startswith("git@github.com:"):
        normalized = "https://github.com/" + normalized[len("git@github.com:") :]
    elif normalized.startswith("git@gitlab.com:"):
        normalized = "https://gitlab.com/" + normalized[len("git@gitlab.com:") :]
    elif normalized.startswith("git@bitbucket.org:"):
        normalized = "https://bitbucket.org/" + normalized[len("git@bitbucket.org:") :]
    elif normalized.startswith("git+"):
        normalized = normalized[4:]
    elif normalized.startswith("git://"):
        normalized = "https://" + normalized[len("git://") :]
    # Strip the fragment before stripping the .git suffix — ``...git#ref``
    # would otherwise survive both passes (suffix check fails on the
    # fragmented form, then the fragment strip leaves ``.git`` behind).
    if "#" in normalized:
        normalized = normalized.split("#", 1)[0]
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    return normalized


def _extract_repository_url(entry: dict) -> str:
    source = entry.get("source", {})
    if isinstance(source, dict):
        url = source.get("url", "")
        if isinstance(url, str):
            return _normalize_repository_url(url)
    return ""


def _extract_homepage_url(entry: dict) -> str:
    homepage = entry.get("homepage", "")
    if isinstance(homepage, str) and homepage.strip():
        return _normalize_repository_url(homepage)
    return ""


def _license_field_to_raw(value: object) -> str:
    """Same shape rule as composer.json — bare string or OR-joined array.

    Composer's schema defines a ``license`` array as a choice between its
    entries, so the join states it. A comma or slash inside one string is
    not part of that schema and stays a list with no defined meaning.
    """
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        items = [v.strip() for v in value if isinstance(v, str) and v.strip()]
        if not items:
            return ""
        if len(items) == 1:
            return items[0]
        return " OR ".join(items)
    return ""


def _expand_minified(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rebuild complete version entries from Composer's minified deltas.

    Each entry is applied on top of the one before it: a key it lists replaces
    the inherited value, ``"__unset"`` removes the key, and a key it does not
    list is inherited unchanged. A removed key stays removed for the entries
    that follow until one of them lists it again.
    """
    expanded: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for entry in entries:
        for key, value in entry.items():
            if value == _MINIFIED_UNSET:
                current.pop(key, None)
            else:
                current[key] = value
        expanded.append(dict(current))
    return expanded


def _versions_from_response(data: dict, name: str) -> list[dict[str, Any]]:
    """Extract the ordered version-entries list from a Packagist response.

    The v2 endpoint returns ``{"packages": {"<name>": [<version-entries>]}}``
    where the list is in descending version order. Lookup uses lowercase
    name (Packagist is case-insensitive).

    Every returned entry is complete. A minified response (see
    ``_MINIFIED_FORMAT``) is expanded here, before any version is selected,
    so an older entry carries the license and requirements it inherits. The
    cache trim keeps the marker and drops whole keys only, so a cached
    response expands to the same entries as an untrimmed one.
    """
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        return []
    entries = packages.get(name.lower())
    if not isinstance(entries, list):
        return []
    versions = [e for e in entries if isinstance(e, dict)]
    if data.get("minified") == _MINIFIED_FORMAT:
        return _expand_minified(versions)
    return versions


def _exact_version(version_constraint: str) -> str | None:
    """The one version the constraint names, as written; None for a range.

    A lockfile pin, or a bare Composer version (``1.2.3``, ``v2.0.0-beta1``),
    which Composer reads as exactly that version. Unlike a lockfile pin, a
    bare version still goes through the published list: the registry may
    spell it ``1.2.3.0`` or ``v1.2.3``.
    """
    pinned = _extract_pinned_version(version_constraint)
    if pinned is not None:
        return pinned
    version = version_constraint.strip().removeprefix("=").strip()
    return None if composer_version(version) is None else version.lstrip("vV")


def _declares_exact_version(version_constraint: str) -> bool:
    """Whether the constraint names one version rather than a range."""
    return _exact_version(version_constraint) is not None


def _select_version_entry(
    entries: list[dict[str, Any]], spec: str, pinned: str | None
) -> dict[str, Any] | None:
    """Pick the entry the dep's version spec resolves to, or None when there is none.

    For a pinned ``==X.Y.Z`` spec, match by exact version string (Packagist
    serves both with and without the ``v`` prefix). Any other spec is read
    as a Composer constraint and resolves to the highest published version
    satisfying it; no spec at all is the latest release.

    A pin the response does not list, a constraint that is not a version
    range (a ``dev-*`` branch), and a range no published version satisfies
    all select nothing. Selection never falls back to the first entry: its
    license belongs to another release. The walker and the license resolver
    both select through here.
    """
    if pinned is not None:
        target = pinned.lstrip("v")
        for entry in entries:
            # Match against the displayed ``version`` first (``"3.5.0"``);
            # ``version_normalized`` is Composer's internal 4-segment form
            # (``"3.5.0.0"``) which doesn't equality-match the lockfile-
            # stored value. Fall back to the normalized form for entries
            # that only carry it.
            display_version = entry.get("version")
            if isinstance(display_version, str) and display_version.lstrip("v") == target:
                return entry
            entry_version = entry.get("version_normalized") or ""
            if isinstance(entry_version, str) and entry_version.lstrip("v") == target:
                return entry
        return None
    by_version: dict[str, dict[str, Any]] = {}
    for entry in entries:
        version = entry.get("version")
        if isinstance(version, str):
            by_version.setdefault(version, entry)
    selected = select_version(Ecosystem.PHP, spec, by_version)
    return None if selected is None else by_version[selected]


def _resolve_version(name: str, spec: str, client: httpx.Client, fetcher: Fetcher) -> str | None:
    """Resolve ``spec`` to a version of ``name``, or None when there is none.

    The registry walk's version choice. A lockfile pin is returned as it is;
    anything else is selected from the package's Packagist response the way
    :func:`resolve_php_license` selects it, so both report the same version:
    an exact version Packagist does not list is that version, as written.
    """
    pinned = _extract_pinned_version(spec)
    if pinned:
        return pinned
    data = fetcher(_packagist_url(name), client)
    entries = _versions_from_response(data, name) if data is not None else []
    entry = _select_version_entry(entries, spec, None)
    return entry["version"].lstrip("v") if entry else _exact_version(spec)


def resolve_php_license(
    dep: Dependency,
    client: httpx.Client,
    *,
    lockfile_license_map: LockfileLicenseMap | None = None,
    fetcher: Fetcher = fetch_registry_json,
) -> LicenseInfo:
    """Resolve license for a Composer package.

    Lockfile-first: if ``lockfile_license_map`` carries a non-empty entry
    for ``dep``'s name, pinned version, and origin, return it without any
    HTTP fetch.
    Falls through to a single Packagist v2 metadata fetch for everything
    else (deps the lockfile didn't cover, lockfile entries with an empty
    license field, or manifest-only mode without a lockfile). A version the
    dep names exactly and Packagist does not list is UNKNOWN at that version.
    """
    name = dep.name
    spec = dep.version_constraint.strip()
    pinned = _extract_pinned_version(spec)

    if lockfile_license_map is not None and pinned is not None:
        raw = lockfile_license_map.get((_key(name), pinned, dep.origin))
        if raw:
            return LicenseInfo(
                dependency=dep,
                license_id=normalize_license(raw),
                license_raw=raw,
                resolved_version=pinned,
                from_registry=True,
                all_apply_license_id=all_apply_reading(raw),
            )

    data = fetcher(_packagist_url(name), client)
    entries = _versions_from_response(data, name) if data is not None else []
    entry = _select_version_entry(entries, spec, pinned)
    if entry is None:
        return LicenseInfo(
            dependency=dep,
            license_id="UNKNOWN",
            license_raw="",
            resolved_version=_exact_version(spec) or "",
            from_registry=False,
        )
    raw = _license_field_to_raw(entry.get("license"))
    # An entry found by its normalized form can lack the displayed one.
    published = entry.get("version")
    resolved_version = published.lstrip("v") if isinstance(published, str) else pinned or ""
    return LicenseInfo(
        dependency=dep,
        license_id=normalize_license(raw) if raw else "UNKNOWN",
        license_raw=raw,
        repository_url=_extract_repository_url(entry),
        homepage_url=_extract_homepage_url(entry),
        resolved_version=resolved_version,
        from_registry=True,
        all_apply_license_id=all_apply_reading(raw),
    )


def _entry_at(data: dict, name: str, version: str) -> dict[str, Any] | None:
    """The entry of a Packagist response for one resolved version."""
    return _select_version_entry(_versions_from_response(data, name), "", version)


def fetch_stand_ins(
    name: str, version: str, client: httpx.Client, *, fetcher: Fetcher = fetch_registry_json
) -> list[tuple[str, str, bool]]:
    """What a package version stands in for, by its ``replace`` and ``provide`` maps.

    One ``(key, constraint, replaces)`` for each name. ``self.version`` is the
    version itself. ``replaces`` is False for a name that is only provided.
    An entry that cannot be read stands in for nothing.
    """
    data = fetcher(_packagist_url(name), client)
    entry = _entry_at(data, name, version) if data is not None else None
    return [
        (_key(other), version if constraint == "self.version" else constraint, field == "replace")
        for field in ("replace", "provide")
        if entry is not None and isinstance(listed := entry.get(field), dict)
        for other, constraint in listed.items()
        if isinstance(constraint, str)
    ]


def fetch_packagist_dependencies(
    name: str,
    version: str,
    client: httpx.Client,
    *,
    parent_depth: int,
    parent_group: DependencyGroup = DependencyGroup.PROD,
    fetcher: Fetcher = fetch_registry_json,
) -> tuple[list[Dependency], bool]:
    """Fetch the package's declared runtime dependencies from Packagist.

    Returns ``(children, complete)``. Used by the manifest-only transitive
    walker (no composer.lock present). Reads only ``require`` from the
    matched version entry — dev requirements aren't followed transitively
    (matches the npm / Python / Rust posture of dev being a top-level
    concern, not a transitive one).

    ``complete`` is False when the dependency list could not be determined:
    the fetch failed, the response has no entry for ``version``, the entry's
    ``require`` is not a map, or a constraint in it is not a string. The
    requirements that could be read are returned all the same. A ``require``
    that is absent, ``null``, or an empty list (how PHP writes an empty map)
    declares nothing.

    Platform pseudo-packages (``php``, ``ext-*``, ``lib-*``, ``hhvm`` — names
    without a ``/``) are filtered out.
    """
    data = fetcher(_packagist_url(name), client)
    if data is None:
        return [], False
    entry = _entry_at(data, name, version)
    if entry is None:
        return [], False
    require = entry.get("require")
    if require is None or require == []:
        return [], True
    if not isinstance(require, dict):
        return [], False
    complete = True
    out: list[Dependency] = []
    seen: set[str] = set()
    for child_name, child_spec in require.items():
        # No ``/`` means a platform pseudo-package, never an installable
        # ``vendor/package``. A vendor that merely starts with ``php-`` /
        # ``ext-`` / ``lib-`` is a real package and is walked.
        if not isinstance(child_name, str) or "/" not in child_name:
            continue
        if not isinstance(child_spec, str):
            complete = False
            continue
        lowered = _key(child_name)
        if lowered in seen:
            continue
        seen.add(lowered)
        out.append(
            Dependency(
                name=child_name,
                version_constraint=child_spec,
                ecosystem=Ecosystem.PHP,
                group=parent_group,
                depth=parent_depth + 1,
            )
        )
    return out, complete
