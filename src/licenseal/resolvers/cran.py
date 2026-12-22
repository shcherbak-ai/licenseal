"""Resolve R package licenses from the official CRAN ``PACKAGES`` index.

CRAN publishes ``cran.r-project.org/src/contrib/PACKAGES`` — a DCF index of
every current source package carrying its ``License`` and dependency edges
(``Depends`` / ``Imports`` / ``LinkingTo`` / ``Suggests`` / ``Enhances``).
licenseal fetches it once per scan (the same index ``install.packages`` / ``pak``
consult), parses it, and resolves every R package's license and transitive
closure locally — no per-package requests and no community mirror.

The index carries only *current* versions. A pin to another version (a
``renv.lock`` / ``packrat.lock`` entry, or a ``DESCRIPTION`` requirement
written ``(== x)``) is reported at the pinned version with the license the
index records for the current one, marked as an estimate
(``LicenseInfo.license_estimated``). A package absent from the index
(archived, or off-CRAN such as Bioconductor / GitHub) resolves to UNKNOWN.
R's ``License`` grammar is translated to SPDX by
:func:`~licenseal.analysis.spdx.normalize_r_license`. The ``LICENSE`` file a
``+ file LICENSE`` spec points at is never fetched: on a license other than
MIT or BSD its terms are reported as an ``UNKNOWN`` operand joined to that
license with ``AND``.
"""

from __future__ import annotations

import httpx

from licenseal.analysis.spdx import normalize_r_license
from licenseal.discovery.r._dcf import parse_dcf, parse_package_list
from licenseal.discovery.r.description import is_base_package
from licenseal.models import Dependency, Ecosystem, LicenseInfo
from licenseal.resolvers.http import Fetcher, fetch_registry_text
from licenseal.resolvers.version_selection import satisfies

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.R.identity

_CRAN_INDEX_URL = "https://cran.r-project.org/src/contrib/PACKAGES"

# Runtime / build dependency fields followed transitively. Suggests / Enhances
# (optional / test / vignette) are not followed — matching the npm / Python
# posture of not walking optional deps.
_EDGE_FIELDS = ("Depends", "Imports", "LinkingTo")

# name_lower -> DCF record (field name -> value)
CranIndex = dict[str, "dict[str, str]"]


def fetch_cran_index(
    client: httpx.Client,
    *,
    fetcher: Fetcher = fetch_registry_text,
) -> CranIndex:
    """Fetch + parse the CRAN ``PACKAGES`` index into a ``name_lower -> record`` map.

    Fetched as text (DCF) through the shared registry cache so the index is
    pulled at most once per scan. Returns an empty map on fetch failure — the
    callers then resolve every R package to UNKNOWN, the safe verdict.
    """
    data = fetcher(_CRAN_INDEX_URL, client)
    if not isinstance(data, dict):
        return {}
    text = data.get("text", "")
    if not isinstance(text, str) or not text:
        return {}
    index: CranIndex = {}
    for record in parse_dcf(text):
        name = record.get("Package", "").strip()
        if name:
            index.setdefault(_key(name), record)
    return index


def _extract_pinned_version(version_constraint: str) -> str | None:
    """Return the exact version when the spec is a ``==X.Y.Z`` pin.

    The renv.lock / packrat.lock parsers emit ``==X.Y.Z`` (R versions may carry
    a hyphen, e.g. ``==1.6-1``); manifest-mode constraints (``>= 1.0``, ``*``)
    are ranges → None.
    """
    spec = version_constraint.strip()
    if not spec or "," in spec:
        return None
    if spec.startswith("=="):
        candidate = spec[2:].strip()
        if not candidate or " " in candidate:
            return None
        return candidate
    return None


def index_edge_names(record: dict[str, str]) -> list[str]:
    """Return the runtime/build dependency names declared by a CRAN record.

    Reads ``Depends`` / ``Imports`` / ``LinkingTo`` (DCF comma-lists with
    optional version constraints); the ``R`` pseudo-package and base-priority
    packages are filtered (not standalone CRAN packages). Order-preserving and
    de-duplicated.
    """
    out: list[str] = []
    seen: set[str] = set()
    for field in _EDGE_FIELDS:
        value = record.get(field)
        if not value:
            continue
        for name, _constraint in parse_package_list(value):
            if is_base_package(name):
                continue
            lowered = _key(name)
            if lowered in seen:
                continue
            seen.add(lowered)
            out.append(name)
    return out


def _same_version(pinned: str, indexed: str) -> bool:
    """Whether a pinned version is the version the index lists.

    R reads ``-`` and ``.`` in a version as one separator, so ``1.6-1`` and
    ``1.6.1`` are the same version. Text that is not an R version is the
    same only as the same text.
    """
    verdict = satisfies(Ecosystem.R, indexed, f"=={pinned}")
    return pinned == indexed if verdict is None else verdict


def _unknown(dep: Dependency, version: str = "") -> LicenseInfo:
    """UNKNOWN, at the version the project pins when it pins one."""
    return LicenseInfo(
        dependency=dep,
        license_id="UNKNOWN",
        license_raw="",
        resolved_version=version,
        from_registry=False,
    )


def resolve_r_license(dep: Dependency, index: CranIndex) -> LicenseInfo:
    """Resolve an R package's license from the parsed CRAN ``PACKAGES`` index.

    A package absent from the current index (archived / off-CRAN) resolves to
    UNKNOWN. The reported ``resolved_version`` is the pin of a lockfile entry
    or of a ``(== x)`` requirement when present, whether or not the index has
    the package, else the index's current version. The index records the
    license of that current version only, so the license of a pin to any other
    version (:func:`_same_version`) is an estimate. The index carries no
    repository/homepage URLs, so those stay empty for R. A package with an
    ``origin`` (GitHub / Bioconductor / Local) is not a CRAN package; the CLI
    never passes one to this function.
    """
    pinned = _extract_pinned_version(dep.version_constraint)
    record = index.get(dep.identity)
    if record is None:
        return _unknown(dep, pinned or "")
    raw = record.get("License", "").strip()
    current = record.get("Version", "").strip()
    return LicenseInfo(
        dependency=dep,
        # ``<license> + file LICENSE`` on a license other than MIT / BSD
        # says further terms apply. The file is never fetched, so those
        # terms stay in the license as an operand that did not resolve.
        license_id=normalize_r_license(raw, file_terms_bind=True) if raw else "UNKNOWN",
        license_raw=raw,
        resolved_version=pinned or current,
        from_registry=True,
        license_estimated=pinned is not None and not _same_version(pinned, current),
    )
