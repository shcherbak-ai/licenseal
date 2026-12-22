"""Resolve license information for Ruby gems from rubygems.org.

Three endpoints carry the load:

* ``GET /api/v2/rubygems/{name}/versions/{version}.json`` — primary, used
  for the version a lockfile pins (the typical scan path) and for the one a
  requirement resolves to.
  Returns ``{"licenses": ["MIT"], "source_code_uri": "...", "dependencies":
  {"runtime": [...], "development": [...]}}``.
* ``GET /api/v1/gems/{name}.json`` — for a gem with no pinned version (a
  manifest-only scan). Returns the latest version's metadata in the same
  shape (top-level ``licenses`` array etc.). The latest release is the one
  reported when it satisfies the declared requirement. Its response is that
  release's own metadata: it answers for a gem declared with no requirement,
  and for the latest release when the per-version endpoint answers 404.
* ``GET /api/v1/versions/{name}.json`` — the gem's version list, requested
  only when the latest release is outside the declared requirement, to find
  the highest release inside it, and when an exact pin is not published
  under the spelling it is written in, to find the release it names.

Unlike PHP / Composer, ``Gemfile.lock`` carries no embedded SPDX license
field, so there is **no lockfile-license pre-pass** for Ruby — every dep
either hits the deps.dev batch cache (handled in the CLI dispatch) or
falls through to one of the rubygems.org endpoints here.

A gem with an ``origin`` (a ``GIT`` / ``PATH`` section in Gemfile.lock, a
``git:`` / ``path:`` gem in a Gemfile) is not a rubygems.org gem. The CLI
never passes one to this module.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

import httpx

from licenseal.analysis.spdx import read_license_array
from licenseal.models import Dependency, DependencyGroup, Ecosystem, LicenseInfo
from licenseal.resolvers.http import (
    NO_KNOWN_404,
    Fetcher,
    fetch_registry_json,
    fetch_registry_text,
    object_field,
    quote_coordinate,
)
from licenseal.resolvers.version_selection import satisfies, select_version

_RUBYGEMS_REGISTRY_URL = "https://rubygems.org"

# A requirement that is a version and nothing else: ``gem "x", "1.2.3"``.
_BARE_VERSION_RE = re.compile(r"\d+(?:\.[0-9A-Za-z]+)*")


def _rubygems_version_url(name: str, version: str) -> str:
    """Per-version v2 endpoint URL."""
    return (
        f"{_RUBYGEMS_REGISTRY_URL}/api/v2/rubygems/{quote_coordinate(name)}"
        f"/versions/{quote_coordinate(version)}.json"
    )


def _rubygems_gem_url(name: str) -> str:
    """Latest-version v1 endpoint URL (unpinned fallback)."""
    return f"{_RUBYGEMS_REGISTRY_URL}/api/v1/gems/{quote_coordinate(name)}.json"


def _rubygems_versions_url(name: str) -> str:
    """Version-list v1 endpoint URL (every published version of a gem)."""
    return f"{_RUBYGEMS_REGISTRY_URL}/api/v1/versions/{quote_coordinate(name)}.json"


def _extract_pinned_version(version_constraint: str) -> str | None:
    """Return the exact RubyGems version when the spec is pinned.

    Accepts three pin shapes:

    * ``==X.Y.Z`` — licenseal-internal form emitted by the lockfile parser.
    * ``= X.Y.Z`` — Gem::Requirement's native exact-pin operator, which
      appears in ``dependencies.runtime.requirements`` on the registry
      response. The walker propagates that constraint to children.
    * ``X.Y.Z`` — a bare version, which Gem::Requirement reads as ``=``
      (``gem "x", "1.2.3"`` in a Gemfile).

    Range / wildcard / multi-constraint shapes (``~> 1.2``, ``>= 1.0``,
    ``"~> 1.2", ">= 1.2.3"``) return None. RubyGems versions do not use a
    ``v`` prefix (unlike Packagist's optional decorative ``v``), so no
    prefix-stripping is needed.
    """
    spec = version_constraint.strip()
    if not spec or "," in spec:
        return None
    if _BARE_VERSION_RE.fullmatch(spec):
        return spec
    if spec.startswith("=="):
        candidate = spec[2:].strip()
        if not candidate or " " in candidate:
            return None
        return candidate
    if spec.startswith("="):
        candidate = spec[1:].strip()
        # pragma: no branch — ``=`` form is always one of two outcomes
        if not candidate or " " in candidate:  # pragma: no branch
            return None
        return candidate
    return None


def _license_entries(value: object) -> list[str]:
    """Entries of the registry ``licenses`` field.

    rubygems.org always returns ``licenses`` as an array of strings. A bare
    string is accepted defensively even though the v2/v1 endpoints never
    emit it. An entry of another type is a license that could not be read,
    ``UNKNOWN``; a blank or ``null`` one names none.
    """
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    entries = [v.strip() if isinstance(v, str) else "UNKNOWN" for v in value if v is not None]
    return [entry for entry in entries if entry]


def _extract_repository_url(entry: dict) -> str:
    """Return the publisher-declared ``source_code_uri``, or "" when absent.

    The homepage is surfaced separately via :func:`_extract_homepage_url`
    into ``LicenseInfo.homepage_url``; the two registry fields stay in
    their own slots rather than one falling back to the other.
    """
    src = entry.get("source_code_uri")
    if isinstance(src, str) and src.strip():
        return src.strip()
    return ""


def _extract_homepage_url(entry: dict) -> str:
    homepage = entry.get("homepage_uri")
    if isinstance(homepage, str) and homepage.strip():
        return homepage.strip()
    return ""


def _resolved_version_from_entry(entry: dict) -> str:
    """v2 endpoint uses ``number``; v1 uses ``version``. Read whichever exists."""
    number = entry.get("number")
    if isinstance(number, str) and number:
        return number
    version = entry.get("version")
    if isinstance(version, str) and version:
        return version
    return ""


def _is_version(described: str, version: str) -> bool:
    """Whether the version a document names is ``version``, in any spelling of it."""
    return described == version or satisfies(Ecosystem.RUBY, described, f"= {version}") is True


def _unknown(dep: Dependency, version: str = "") -> LicenseInfo:
    """UNKNOWN, at ``version`` when the project names one or one was selected."""
    return LicenseInfo(
        dependency=dep,
        license_id="UNKNOWN",
        license_raw="",
        resolved_version=version,
        from_registry=False,
    )


def _published_versions(name: str, client: httpx.Client, text_fetcher: Fetcher) -> list[str]:
    """Every version number rubygems.org lists for a gem; empty when it lists none.

    The endpoint answers with a JSON array, so it is fetched as text (the
    JSON fetcher takes objects only) and parsed here. One number can be
    listed once per platform; the repeats are harmless to a selection.
    """
    data = text_fetcher(_rubygems_versions_url(name), client)
    text = data.get("text") if data is not None else None
    if not isinstance(text, str):
        return []
    try:
        entries = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(entries, list):
        return []
    return [
        entry["number"]
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("number"), str)
    ]


def _resolve_pin(
    name: str, spec: str, client: httpx.Client, fetcher: Fetcher, text_fetcher: Fetcher
) -> str | None:
    """The version an exact pin names, as rubygems.org spells it; None when ``spec`` is no pin.

    RubyGems compares versions with trailing zero segments ignored, so
    ``1.2``, ``1.2.0``, and ``1.2.0.0`` are one version, while the API
    answers only for the spelling the gem was published under. A lockfile
    entry (``==X``) is spelled as published and is returned as it is, with
    no request. A pin in a manifest or in another gem's requirements
    (``gem "x", "1.2"``, ``= 1.2``) is asked for as written first, which is
    the request its caller makes next; only when that misses is the gem's
    version list fetched, for the published version equal to the pin.

    A pin no published version equals is returned as written: its lookup
    then finds nothing, and the gem is UNKNOWN at that version. The walker
    and the license resolver both resolve through here.
    """
    pinned = _extract_pinned_version(spec)
    if pinned is None or spec.strip().startswith("=="):
        return pinned
    if isinstance(fetcher(_rubygems_version_url(name, pinned), client), dict):
        return pinned
    published = _published_versions(name, client, text_fetcher)
    return select_version(Ecosystem.RUBY, f"= {pinned}", published) or pinned


def _select_version(
    name: str,
    spec: str,
    latest: dict,
    client: httpx.Client,
    text_fetcher: Fetcher,
    *,
    direct: bool,
) -> str | None:
    """The version an unpinned ``spec`` resolves to, or None when there is none.

    ``latest`` is the gem's latest-release response. No requirement at all is
    that release (an empty string when the response names no version), and
    so is a requirement it satisfies: no further request.
    Only when the latest release is outside the requirement is the gem's
    version list fetched, for the highest release inside it.

    Bundler takes a prerelease like any other version when the project's own
    requirement (``direct``) names one, as ``>= 1.0.pre`` does, so the list is
    fetched for that too. In the requirement of another gem a release comes
    first.

    A requirement that cannot be read, or that no published version
    satisfies, resolves to nothing; it never falls back to the latest
    release. The walker and the license resolver both resolve through here.
    """
    newest = _resolved_version_from_entry(latest)
    if not spec.strip():
        return newest
    in_range = satisfies(Ecosystem.RUBY, newest, spec)
    if in_range is None:
        return None
    # A letter, or the ``-`` that RubyGems reads as ``.pre.``, is what makes a
    # version a prerelease, and no operator has either.
    names_prerelease = any(char.isalpha() or char == "-" for char in spec)
    if in_range and not (direct and names_prerelease):
        return newest
    published = _published_versions(name, client, text_fetcher)
    return select_version(Ecosystem.RUBY, spec, published, release_first=not direct)


def _license_info(dep: Dependency, data: dict, version: str) -> LicenseInfo:
    """Build the result from one version's metadata (the v1 and v2 shapes agree).

    The version is reported as the document spells it. One that names another
    version than ``version`` does not change it: its license is an estimate.
    """
    described = _resolved_version_from_entry(data)
    resolved_version = described if _is_version(described, version) else version
    # A gemspec's ``licenses`` array does not say whether its entries are
    # alternatives or all apply, so both readings are kept.
    entries = _license_entries(data.get("licenses"))
    license_id, all_apply_license_id = read_license_array(entries)
    return LicenseInfo(
        dependency=dep,
        license_id=license_id,
        license_raw=", ".join(entries),
        repository_url=_extract_repository_url(data),
        homepage_url=_extract_homepage_url(data),
        resolved_version=resolved_version,
        from_registry=True,
        all_apply_license_id=all_apply_license_id,
        license_estimated=described not in ("", resolved_version),
    )


def resolve_ruby_license(
    dep: Dependency,
    client: httpx.Client,
    *,
    lockfile_license_map: None = None,  # noqa: ARG001 — kept for cross-eco dispatch parity
    fetcher: Fetcher = fetch_registry_json,
    text_fetcher: Fetcher = fetch_registry_text,
    not_found: Callable[[str], bool] = NO_KNOWN_404,
) -> LicenseInfo:
    """Resolve license for a Ruby gem via rubygems.org.

    A pinned dep (``==X.Y.Z``, ``= X.Y.Z``, a bare version) is the version
    the gem was published under (:func:`_resolve_pin`); an unpinned one is
    resolved to a version first (:func:`_select_version`). A requirement that
    selects no version is UNKNOWN with no version. No requirement at all is
    the latest release, read from the latest-release response.

    Any other version, pinned or selected by a range, is looked up at the v2
    per-version endpoint. ``not_found`` tells whether the registry answered a
    URL that ``fetcher`` returned nothing for with HTTP 404
    (``RegistryCache.not_found`` beside that cache's ``fetch``). A 404 means
    the registry has no document at that endpoint: the latest-release
    response then answers when it describes this very version. Any other
    miss is a lookup that failed. The default knows of no 404, so with it
    every miss is a failed lookup. A version nothing answers for is UNKNOWN,
    and the result still names it.

    ``text_fetcher`` fetches the gem's version list, which is a JSON array.
    """
    name = dep.name
    version = _resolve_pin(name, dep.version_constraint, client, fetcher, text_fetcher)

    latest: dict | None = None
    if version is None:
        latest = fetcher(_rubygems_gem_url(name), client)
        if not isinstance(latest, dict):
            return _unknown(dep)
        version = _select_version(
            name, dep.version_constraint, latest, client, text_fetcher, direct=dep.depth == 0
        )
        if not version:
            return _unknown(dep)
        if not dep.version_constraint.strip():
            return _license_info(dep, latest, version)

    url = _rubygems_version_url(name, version)
    data = fetcher(url, client)
    if not isinstance(data, dict) and not_found(url):
        if latest is None:
            latest = fetcher(_rubygems_gem_url(name), client)
        if isinstance(latest, dict) and _resolved_version_from_entry(latest) == version:
            data = latest
    if not isinstance(data, dict):
        return _unknown(dep, version)
    return _license_info(dep, data, version)


def fetch_rubygems_dependencies(
    name: str,
    version: str,
    client: httpx.Client,
    *,
    parent_depth: int,
    parent_group: DependencyGroup = DependencyGroup.PROD,
    fetcher: Fetcher = fetch_registry_json,
) -> tuple[list[Dependency], bool]:
    """Fetch runtime dependencies of ``name@version`` from rubygems.org.

    Returns ``(children, complete)``. Used by the manifest-only transitive
    walker (no Gemfile.lock present). Reads only the ``dependencies.runtime``
    list — development dependencies aren't followed transitively (same
    posture as PHP / npm / Python).

    ``complete`` is False when the dependency list could not be determined:
    the fetch failed, the document does not name the version asked for,
    ``dependencies`` is not an object with a ``runtime`` list, which it is for
    a gem without any as well, or an entry is not an object naming a gem and,
    as a string, its requirements. The entries that could be read are returned
    all the same.
    """
    data = fetcher(_rubygems_version_url(name, version), client)
    if not isinstance(data, dict):
        return [], False
    runtime = object_field(data, "dependencies").get("runtime")
    if not isinstance(runtime, list):
        return [], False
    complete = _is_version(_resolved_version_from_entry(data), version)
    out: list[Dependency] = []
    seen: set[str] = set()
    for entry in runtime:
        child_name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(child_name, str) or not child_name.strip():
            complete = False
            continue
        requirements = entry.get("requirements")
        if not isinstance(requirements, str):
            complete = False
            continue
        key = Ecosystem.RUBY.identity(child_name)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            Dependency(
                name=child_name.strip(),
                version_constraint=requirements.strip(),
                ecosystem=Ecosystem.RUBY,
                group=parent_group,
                depth=parent_depth + 1,
            )
        )
    return out, complete
