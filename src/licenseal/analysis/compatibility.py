"""License compatibility assessment."""

from __future__ import annotations

import re
from dataclasses import replace
from itertools import product
from typing import NamedTuple

from licenseal.analysis.risk import (
    _aggregate,
    _split_top_level,
    _strip_outer_parens,
    classify_risk,
    nests_too_deep,
    split_exception,
    unrecognized_exception,
)
from licenseal.analysis.spdx import (
    canonical_license_id,
    is_family_without_version,
    is_listed_license,
    licenses_of_family,
    malformed_expression_conjunction,
    names_only_listed_licenses,
    normalize_license,
    unresolved_list_readings,
    unresolved_operand_expression,
)
from licenseal.models import (
    AnalysisReport,
    CompatibilityResult,
    CompatibilityVerdict,
    DependencyGroup,
    LicenseInfo,
    RiskLevel,
)

# Source-available licenses classify as UNKNOWN on the *dep* side (custom
# commercial-use restrictions are user-context-dependent and need manual
# review). But on the *project* side, they're effectively permissive for
# the compatibility matrix: the project's restrictive license is the
# project's own choice; it doesn't constrain what deps it can consume.
# Without this override, a BUSL / SSPL / Elastic / FSL-* project sees
# ``<dep> uses <license> — could not determine compatibility with <project>``
# for every dep, turning a clean dep tree into 100% UNKNOWN.
#
# Prefix matching covers all version/variant suffixes — FSL alone has
# FSL-1.0-Apache-2.0, FSL-1.0-MIT, FSL-1.1-Apache-2.0, FSL-1.1-MIT,
# FSL-1.1-ALv2; PolyForm has six+ variants; etc. The dep-side risk
# patterns in risk.py use the same prefix set.
_SOURCE_AVAILABLE_PROJECT_PREFIXES: tuple[str, ...] = (
    "BUSL-",
    "SSPL-",
    "Elastic-",
    "FSL-",
    "Parity-",
    "PolyForm-",
)


def _project_compat_risk(project_spdx: str) -> RiskLevel:
    """Risk level to use for the project's compatibility-matrix lookup.

    A restrictive *project* license doesn't constrain what deps it can
    consume — the project's restrictive choice is its own. So two families of
    project license get treated as PERMISSIVE for the matrix lookup:

    * ``Proprietary`` — a closed-source project can consume permissive deps
      (and still can't absorb copyleft). This treatment is project-side only;
      ``classify_risk`` rates ``Proprietary`` as UNKNOWN so that a
      ``Proprietary`` *dep* arm doesn't leak into dep-side OR aggregation.
    * Source-available licenses (BUSL / SSPL / Elastic / FSL / …) — same
      rationale; without this every dep of such a project reads UNKNOWN.

    Where the project offers a choice (``OR``, at any level), it distributes
    under *every* arm, so its deps must clear every arm: the matrix row is
    the strictest-consumption row across arms — the one with the LOWEST
    severity, since a PERMISSIVE row flags the most. Dep-side OR aggregation
    (elect one arm, drop unknowns) is the wrong semantics here: it would drop
    a ``Proprietary`` / ``LicenseRef-*`` / unrecognized arm and let an
    ``AGPL-3.0-only OR Proprietary`` open-core project consume copyleft deps
    that poison its commercial arm. An arm licenseal does not recognize at
    all (``Commercial``) is judged exactly as a ``Proprietary`` arm: the
    project distributes under it too, and nothing says it can absorb
    copyleft.

    UNKNOWN is a project license that is not recognized: a name licenseal
    does not know, or terms it cannot read beside another license under
    ``AND``, or no recognized arm at all. A copyleft ID that is not a listed
    license (``GPL-4.0``) is one too: it has a class by its name alone and no
    pair rule knows it, so its row would pass dependencies nothing was
    checked against.
    """
    if nests_too_deep(project_spdx):
        return RiskLevel.UNKNOWN
    expr = _strip_outer_parens(project_spdx.strip())
    if expr == "Proprietary" or (
        expr.startswith(_SOURCE_AVAILABLE_PROJECT_PREFIXES)
        and classify_risk(expr) == RiskLevel.UNKNOWN
    ):
        return RiskLevel.PERMISSIVE
    or_parts = _split_top_level(expr, " OR ")
    if len(or_parts) > 1:
        rows = [_project_compat_risk(arm) for arm in or_parts]
        if all(row == RiskLevel.UNKNOWN for row in rows):
            return RiskLevel.UNKNOWN
        return min(
            (RiskLevel.PERMISSIVE if row == RiskLevel.UNKNOWN else row for row in rows),
            key=lambda row: row.severity,
        )
    and_parts = _split_top_level(expr, " AND ")
    if len(and_parts) > 1:
        return _aggregate(
            [
                _project_compat_risk(part) if part.startswith("(") else _listed_risk(part)
                for part in and_parts
            ],
            prefer_lower=False,
        )
    return _listed_risk(expr)


def _listed_risk(leaf: str) -> RiskLevel:
    """Risk class of one license, UNKNOWN when it is not a listed license."""
    return classify_risk(leaf) if is_listed_license(split_exception(leaf)[0]) else RiskLevel.UNKNOWN


# Compatibility matrix: (project_risk, dependency_risk) -> verdict
# Key principle: a permissive project cannot incorporate copyleft dependencies
# (they would force the project to adopt the copyleft license).
# A copyleft project CAN incorporate permissive dependencies.
#
# (STRONG, NETWORK) is a WARNING rather than INCOMPATIBLE because AGPL-3.0
# § 13 and the matching GPL-3.0 § 13 explicitly permit combining the two
# (the combined work is legal; the AGPL portion's source-on-network-access
# obligation simply binds anyone who deploys the result over the network).
# GPL-2.0-only + AGPL-3.0 is genuinely incompatible; the coarse matrix can't
# distinguish v2 from v3, but the pair-override layer below can — it
# upgrades exactly that pairing to INCOMPATIBLE while this cell stays a
# WARNING for the legal v3 combination.
_COMPAT_MATRIX: dict[tuple[RiskLevel, RiskLevel], CompatibilityVerdict] = {
    # Permissive project
    (RiskLevel.PERMISSIVE, RiskLevel.PERMISSIVE): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.PERMISSIVE, RiskLevel.WEAK_COPYLEFT): CompatibilityVerdict.WARNING,
    (RiskLevel.PERMISSIVE, RiskLevel.STRONG_COPYLEFT): CompatibilityVerdict.INCOMPATIBLE,
    (RiskLevel.PERMISSIVE, RiskLevel.NETWORK_COPYLEFT): CompatibilityVerdict.INCOMPATIBLE,
    (RiskLevel.PERMISSIVE, RiskLevel.UNKNOWN): CompatibilityVerdict.UNKNOWN,
    # Weak copyleft project
    (RiskLevel.WEAK_COPYLEFT, RiskLevel.PERMISSIVE): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.WEAK_COPYLEFT, RiskLevel.WEAK_COPYLEFT): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.WEAK_COPYLEFT, RiskLevel.STRONG_COPYLEFT): CompatibilityVerdict.INCOMPATIBLE,
    (RiskLevel.WEAK_COPYLEFT, RiskLevel.NETWORK_COPYLEFT): CompatibilityVerdict.INCOMPATIBLE,
    (RiskLevel.WEAK_COPYLEFT, RiskLevel.UNKNOWN): CompatibilityVerdict.UNKNOWN,
    # Strong copyleft project
    (RiskLevel.STRONG_COPYLEFT, RiskLevel.PERMISSIVE): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.STRONG_COPYLEFT, RiskLevel.WEAK_COPYLEFT): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.STRONG_COPYLEFT, RiskLevel.STRONG_COPYLEFT): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.STRONG_COPYLEFT, RiskLevel.NETWORK_COPYLEFT): CompatibilityVerdict.WARNING,
    (RiskLevel.STRONG_COPYLEFT, RiskLevel.UNKNOWN): CompatibilityVerdict.UNKNOWN,
    # Network copyleft project
    (RiskLevel.NETWORK_COPYLEFT, RiskLevel.PERMISSIVE): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.NETWORK_COPYLEFT, RiskLevel.WEAK_COPYLEFT): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.NETWORK_COPYLEFT, RiskLevel.STRONG_COPYLEFT): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.NETWORK_COPYLEFT, RiskLevel.NETWORK_COPYLEFT): CompatibilityVerdict.COMPATIBLE,
    (RiskLevel.NETWORK_COPYLEFT, RiskLevel.UNKNOWN): CompatibilityVerdict.UNKNOWN,
    # Unknown project license
    (RiskLevel.UNKNOWN, RiskLevel.PERMISSIVE): CompatibilityVerdict.UNKNOWN,
    (RiskLevel.UNKNOWN, RiskLevel.WEAK_COPYLEFT): CompatibilityVerdict.UNKNOWN,
    (RiskLevel.UNKNOWN, RiskLevel.STRONG_COPYLEFT): CompatibilityVerdict.UNKNOWN,
    (RiskLevel.UNKNOWN, RiskLevel.NETWORK_COPYLEFT): CompatibilityVerdict.UNKNOWN,
    (RiskLevel.UNKNOWN, RiskLevel.UNKNOWN): CompatibilityVerdict.UNKNOWN,
}

# --- Pair-level overrides ----------------------------------------------------
#
# The coarse (project_risk, dep_risk) matrix cannot express incompatibilities
# between specific license pairs that land in a too-soft cell. The entries
# below are the conflicts the FSF documents, and the open question two copyleft
# licenses of different families leave; an override only ever STRENGTHENS the
# matrix verdict, never relaxes it. For a multi-licensed project every
# simple-ID leaf of the project expression is checked — the project
# distributes under every arm it offers, so a conflict against any arm flags
# (the same deps-must-clear-every-arm semantics as the
# strictest-row selection in ``_project_compat_risk``).

# GPLv3-family dep licenses that cannot be combined into a GPL-2.0-only work:
# GPLv3's additional conditions (express patent grant, anti-tivoization) are
# "further restrictions" under GPLv2 § 6, and a GPL-2.0-only project has no
# upgrade clause to escape them. LGPL-3.0 and AGPL-3.0 code is combinable
# with the GPL only at v3.
_GPL3_FAMILY_DEP_IDS: frozenset[str] = frozenset(
    {
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
    }
)

# Licenses that the FSF's license list
# (https://www.gnu.org/licenses/license-list.html) names as incompatible with
# the GNU GPL, whatever its version, or as nonfree, which it calls incompatible
# with the GPL as such (Artistic-1.0, RPL). The two MPL entries beside MPL-1.1
# are in its text on MPL-2.0. A license whose class is UNKNOWN is not here: it
# goes to manual review anyway. Two licenses on the list are a warning instead,
# since the list itself, or the license, names a way to combine them with the
# GPL that metadata cannot settle: EPL-2.0, when the contributor designated the
# GPL as a secondary license, and the EUPL, whose appendix of compatible
# licenses names the GPL (the rule for copyleft of another family covers it).
_GPL_INCOMPATIBLE_DEP_IDS: frozenset[str] = frozenset(
    {
        "AFL-1.1",
        "AFL-1.2",
        "AFL-2.0",
        "AFL-2.1",
        "AFL-3.0",
        "AGPL-1.0-only",
        "Apache-1.0",
        "Apache-1.1",
        "Artistic-1.0",
        "BSD-4-Clause",
        "CDDL-1.0",
        "CDDL-1.1",
        "EPL-1.0",
        "IPL-1.0",
        "LPPL-1.2",
        "LPPL-1.3a",
        "MPL-1.0",
        "MPL-1.1",
        "MPL-2.0-no-copyleft-exception",
        "MS-PL",
        "MS-RL",
        "ODbL-1.0",
        "OLDAP-2.3",
        "OSL-1.0",
        "OSL-1.1",
        "OSL-2.0",
        "OSL-2.1",
        "OSL-3.0",
        "OpenSSL",
        "PHP-3.01",
        "Python-2.0",
        "RPL-1.1",
        "RPL-1.5",
        "Zend-2.0",
        "ZPL-1.1",
    }
)

# Licenses the list does not name, each with the one it does name whose
# conflicting terms they hold: the advertising clause of the original BSD
# license, the conditions of the LPPL on modified files, and the wording of the
# Artistic License 1.0. BSD-4-Clause-UC is not among them: the University of
# California withdrew its advertising clause.
_SAME_TERMS_AS_GPL_INCOMPATIBLE: dict[str, str] = {
    "Artistic-1.0-Perl": "Artistic-1.0",
    "Artistic-1.0-cl8": "Artistic-1.0",
    "Artistic-dist": "Artistic-1.0",
    "BSD-4-Clause-Shortened": "BSD-4-Clause",
    "BSD-4.3TAHOE": "BSD-4-Clause",
    "BSD-Advertising-Acknowledgement": "BSD-4-Clause",
    "BSD-Inferno-Nettverk": "BSD-4-Clause",
    "BSD-Systemics": "BSD-4-Clause",
    "LPPL-1.0": "LPPL-1.2",
    "LPPL-1.1": "LPPL-1.2",
    "LPPL-1.3c": "LPPL-1.3a",
    "MIT-advertising": "BSD-4-Clause",
}

# Licenses the same list calls compatible with GPLv3 and incompatible with
# GPLv2, with the terms it gives as the cause.
_GPL2_INCOMPATIBLE_DEP_TERMS: dict[str, str] = {
    "Apache-2.0": "patent-termination and indemnification terms",
    "ECL-2.0": "patent-license and indemnification terms",
    "FTL": "attribution requirements",
}

# Exceptions that lift the Apache-2.0 / GPL-2.0-only conflict: the LLVM
# exception lets a recipient waive the Apache-2.0 sections that conflict
# with GPLv2 when the code is combined with GPLv2 code.
_APACHE_GPL2_WAIVER_EXCEPTIONS: frozenset[str] = frozenset({"LLVM-exception"})

_GPL_FAMILY_PROJECT_IDS: frozenset[str] = frozenset(
    {
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
    }
)

# Project IDs whose combined work must carry GPLv3-family terms, which
# GPL-2.0-only code cannot adopt (no 'or later' upgrade clause).
_GPL3_FAMILY_PROJECT_IDS: frozenset[str] = frozenset(
    {
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
    }
)


# Dependencies under a copyleft license whose own terms, or whose publisher,
# allow the combined work to carry the project's license of another family.
# Creative Commons names GPLv3 alone as a license adapted CC-BY-SA-4.0 material
# may be put under, and does not name CC-BY-SA-4.0 as one for GPLv3 code: the
# pair is compatible in this direction only. The FSF lists the Sleepycat
# license as compatible with the GNU GPL.
_COMPATIBLE_COPYLEFT_PROJECT_IDS: dict[str, frozenset[str]] = {
    "CC-BY-SA-4.0": frozenset({"GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later"}),
    "Sleepycat": _GPL_FAMILY_PROJECT_IDS,
}


def _copyleft_family(license_id: str) -> str:
    """Family of a strong- or network-copyleft license, ``""`` for any other license.

    The family is the ID up to its version. The GNU GPL and AGPL-3.0 are one:
    section 13 of GPL-3.0 and of AGPL-3.0 permits combining them. AGPL-1.0 is
    not of that family: the FSF lists it as incompatible with the GNU GPL, and
    only its 'or later' grant leads to AGPL-3.0.
    """
    if classify_risk(license_id) not in (RiskLevel.STRONG_COPYLEFT, RiskLevel.NETWORK_COPYLEFT):
        return ""
    if license_id.startswith("AGPL-3.0"):
        return "GPL"
    return re.split(r"-\d", license_id, maxsplit=1)[0]


def _project_copyleft_families(project_spdx: str) -> frozenset[str]:
    """Copyleft families that every arm of the project license is under.

    A project under ``GPL-3.0-only AND CC-BY-SA-4.0`` is under both, so a
    dependency of either family adds no terms the project does not carry.
    """
    if nests_too_deep(project_spdx):
        return frozenset()
    expr = _strip_outer_parens(project_spdx.strip())
    for sep, combine in ((" OR ", frozenset.intersection), (" AND ", frozenset.union)):
        parts = _split_top_level(expr, sep)
        if len(parts) > 1:
            return combine(*map(_project_copyleft_families, parts))
    return frozenset({_copyleft_family(canonical_license_id(split_exception(expr)[0]))} - {""})


def _pair_conflict(
    project_spdx: str, project_families: frozenset[str], dep_leaf: str
) -> tuple[CompatibilityVerdict, str] | None:
    """Pair-specific verdict + reason fragment for a conflict the matrix misses.

    ``project_spdx`` is one simple-ID arm of the project license and
    ``project_families`` what :func:`_project_copyleft_families` returns for
    the whole of it. ``dep_leaf`` is a single expression leaf (no top-level
    OR/AND). Returns ``None`` when the pair has no override — the matrix
    verdict stands.

    The entries key on current SPDX IDs, so a deprecated GNU spelling is
    rewritten first: ``GPL-3.0`` is ``GPL-3.0-only`` and ``GPL-3.0+`` is
    ``GPL-3.0-or-later``. That has to happen before the ``+`` is stripped —
    stripped first, an 'or later' grant would read as the bare, 'only' ID.
    A deprecated ``-with-`` ID (``GPL-3.0-with-GCC-exception``) is looked up
    as the ``WITH`` leaf it stands for.

    A ``WITH`` leaf is looked up by its bare license: an exception that only
    adds a permission, and one the rules do not recognize, both leave that
    license's conflicts standing (``Apache-2.0 WITH Swift-exception`` and
    ``Apache-2.0 WITH Commons-Clause`` conflict like ``Apache-2.0``). A
    dependency's exception lifts a conflict only where its own text permits
    the very combination: a linking exception on a GPL license, which
    permits linking with modules under any license — the case in which it
    relaxes the risk class to weak copyleft — and an exception in
    ``_APACHE_GPL2_WAIVER_EXCEPTIONS`` for the Apache-2.0 entry under a
    GPL-2.0-only project, and no other. An exception on the project's own
    license lifts none (:func:`_project_pair_leaves`).
    """
    base, exception = split_exception(dep_leaf)
    if (
        exception
        and classify_risk(base) == RiskLevel.STRONG_COPYLEFT
        and classify_risk(dep_leaf) == RiskLevel.WEAK_COPYLEFT
    ):
        return None
    leaf = canonical_license_id(base).rstrip("+")
    if project_spdx == "GPL-2.0-only":
        if leaf == "AGPL-1.0-or-later":
            return (
                CompatibilityVerdict.INCOMPATIBLE,
                "the FSF documents AGPL-1.0 as GPL-incompatible, and a GPL-2.0-only project "
                "cannot take its upgrade to AGPL-3.0",
            )
        if leaf in _GPL3_FAMILY_DEP_IDS:
            return (
                CompatibilityVerdict.INCOMPATIBLE,
                f"{leaf} carries GPLv3-family terms that GPLv2 § 6 treats as further "
                f"restrictions, and a GPL-2.0-only project has no upgrade clause",
            )
        waived = leaf == "Apache-2.0" and exception in _APACHE_GPL2_WAIVER_EXCEPTIONS
        if leaf in _GPL2_INCOMPATIBLE_DEP_TERMS and not waived:
            return (
                CompatibilityVerdict.INCOMPATIBLE,
                f"the FSF documents {leaf} as GPLv2-incompatible "
                f"({_GPL2_INCOMPATIBLE_DEP_TERMS[leaf]}), and a GPL-2.0-only project cannot "
                f"upgrade to GPLv3 to resolve it",
            )
    if (leaf == "GPL-2.0-only" and project_spdx in _GPL3_FAMILY_PROJECT_IDS) or (
        leaf == "GPL-1.0-only" and project_spdx in _GPL_FAMILY_PROJECT_IDS
    ):
        return (
            CompatibilityVerdict.INCOMPATIBLE,
            f"{leaf} code cannot be combined into a {project_spdx} work "
            f"(no 'or later' upgrade clause)",
        )
    if project_spdx in _GPL_FAMILY_PROJECT_IDS:
        if leaf in _GPL_INCOMPATIBLE_DEP_IDS:
            return (
                CompatibilityVerdict.INCOMPATIBLE,
                f"the FSF documents {leaf} as GPL-incompatible, so it cannot be combined "
                f"into a {project_spdx} work",
            )
        if leaf in _SAME_TERMS_AS_GPL_INCOMPATIBLE:
            return (
                CompatibilityVerdict.INCOMPATIBLE,
                f"{leaf} has the terms for which the FSF documents "
                f"{_SAME_TERMS_AS_GPL_INCOMPATIBLE[leaf]} as GPL-incompatible, so it cannot be "
                f"combined into a {project_spdx} work",
            )
        if leaf == "EPL-2.0":
            return (
                CompatibilityVerdict.WARNING,
                f"EPL-2.0 is GPL-incompatible unless the contributor designated the GPL "
                f"as a secondary license — verify that grant before combining it into "
                f"your {project_spdx} project",
            )
    family = _copyleft_family(leaf)
    project_family = _copyleft_family(project_spdx)
    if (
        family
        and project_family
        and family not in project_families | {project_family}
        and project_spdx not in _COMPATIBLE_COPYLEFT_PROJECT_IDS.get(leaf, frozenset())
    ):
        return (
            CompatibilityVerdict.WARNING,
            f"{leaf} and {project_spdx} are copyleft licenses of different families, so the "
            f"terms of both would apply to the combined work; their compatibility needs review",
        )
    return None


class _Outcome(NamedTuple):
    """What a dependency expression binds the consumer to once its ``OR``
    choices are elected: the risk class, the pair-level conflict, and the
    licenses that did not resolve."""

    risk: RiskLevel
    pair: tuple[CompatibilityVerdict, str] | None
    unresolved: list[str]


def _elect(
    project_risk: RiskLevel, project_leaf: str, project_families: frozenset[str], dep_expr: str
) -> _Outcome:
    """Outcome of ``dep_expr`` under the ``OR`` choices that suit the project best.

    Risk class, pair conflict and unresolved licenses are settled together
    for each operand, so one ``OR`` arm cannot supply the risk class while
    another supplies the clean pair check. ``project_leaf`` is one simple-ID
    arm of the project license and ``project_families`` its copyleft families,
    both as :func:`_pair_conflict` takes them. The walk mirrors
    :func:`classify_risk`'s parser with bind/elect semantics:

    * **leaf** → its risk class, its pair override against ``project_leaf``,
      and the leaf itself when it classifies UNKNOWN, carries a ``WITH``
      exception the rules do not recognize, or is not a listed license. The
      last two matter for a copyleft license, whose class stays known: the
      unread exception, or the license no pair rule knows, still has to be
      reviewed wherever its class alone would pass.
    * **AND** → every operand binds: the risk classes aggregate as in
      :func:`classify_risk`, the worst pair conflict stands, and the
      unresolved licenses add up.
    * **OR** → the fully-resolved arm with the most lenient verdict, taken
      whole: the dependency is judged exactly as that arm is when it is the
      whole license, so a conflict of an arm the project does not take
      never follows the one it takes (``Apache-2.0 OR EPL-2.0`` under
      GPL-2.0-only is the EPL-2.0 warning). An arm that binds an unresolved
      license is never elected over a fully-resolved one, matching the
      dep-side convention that unresolvable arms never relax a verdict
      (``AGPL-3.0-only OR Proprietary`` stays driven by its AGPL arm).
    * **OR with no fully-resolved arm** → no choice can be elected cleanly,
      so the unresolved licenses of every arm are unavoidable (``(GPL AND
      <custom>) OR Proprietary``). The risk class is the least restrictive
      known one, and the worst pair conflict stands unless an arm of known
      risk is conflict-free.
    """
    if nests_too_deep(dep_expr):
        return _Outcome(RiskLevel.UNKNOWN, None, ["UNKNOWN"])
    expr = dep_expr.strip()
    unwrapped = _strip_outer_parens(expr)
    if unwrapped != expr:
        return _elect(project_risk, project_leaf, project_families, unwrapped)

    # Split at the lowest-precedence operator first: AND binds tighter than OR.
    or_parts = _split_top_level(expr, " OR ")
    is_or = len(or_parts) > 1
    parts = or_parts if is_or else _split_top_level(expr, " AND ")
    if len(parts) == 1:
        risk = classify_risk(expr)
        unread = (
            risk == RiskLevel.UNKNOWN
            or unrecognized_exception(expr)
            or not is_listed_license(split_exception(expr)[0])
        )
        pair = _pair_conflict(project_leaf, project_families, expr)
        return _Outcome(risk, pair, [expr] if unread else [])

    arms = [_elect(project_risk, project_leaf, project_families, part) for part in parts]
    worst = _worst_pair_conflict([arm.pair for arm in arms if arm.pair is not None])
    unresolved = list(dict.fromkeys(tok for arm in arms for tok in arm.unresolved))
    risk = _aggregate([arm.risk for arm in arms], prefer_lower=is_or)
    if not is_or:
        return _Outcome(risk, worst, unresolved)

    resolved = [arm for arm in arms if not arm.unresolved]
    if resolved:
        return min(
            resolved,
            key=lambda arm: (
                _VERDICT_STRICTNESS[_outcome_verdict(project_risk, arm)[0]],
                arm.risk.severity,
            ),
        )
    if any(arm.pair is None and arm.risk != RiskLevel.UNKNOWN for arm in arms):
        worst = None
    return _Outcome(risk, worst, unresolved)


def _worst_pair_conflict(
    conflicts: list[tuple[CompatibilityVerdict, str]],
) -> tuple[CompatibilityVerdict, str] | None:
    """Most actionable conflict: a definite INCOMPATIBLE beats a WARNING."""
    if not conflicts:
        return None
    for conflict in conflicts:
        if conflict[0] == CompatibilityVerdict.INCOMPATIBLE:
            return conflict
    return conflicts[0]


def _project_pair_leaves(project_spdx: str) -> list[str]:
    """Simple-ID leaves of the project expression, for pair-conflict checks.

    Both ``OR`` and ``AND`` flatten: a multi-licensed project distributes
    under every arm it offers, so the dep must clear each one. A leaf with a
    ``WITH`` exception, a deprecated ``-with-`` ID included, stands for its
    bare license: the exception is a permission the project gives those who
    use it, and changes nothing about what the project itself may combine.
    Each leaf is returned in its current SPDX spelling, the form the pair
    entries key on.
    """
    if nests_too_deep(project_spdx):
        return ["UNKNOWN"]
    expr = _strip_outer_parens(project_spdx.strip())
    for sep in (" OR ", " AND "):
        parts = _split_top_level(expr, sep)
        if len(parts) > 1:
            return [leaf for part in parts for leaf in _project_pair_leaves(part)]
    return [canonical_license_id(split_exception(expr)[0])]


# Verdicts from most to least lenient. INCOMPATIBLE (a definite, documented
# conflict) outranks everything, including UNKNOWN — the same precedence
# ``risk._aggregate`` gives a pinned copyleft violation over an unresolvable
# AND arm. UNKNOWN outranks WARNING: its manual-review routing is already at
# least as loud.
_VERDICT_STRICTNESS: dict[CompatibilityVerdict, int] = {
    CompatibilityVerdict.COMPATIBLE: 0,
    CompatibilityVerdict.WARNING: 1,
    CompatibilityVerdict.UNKNOWN: 2,
    CompatibilityVerdict.INCOMPATIBLE: 3,
}


def _outcome_verdict(
    project_risk: RiskLevel, outcome: _Outcome
) -> tuple[CompatibilityVerdict, str]:
    """Verdict for an outcome, with the pair's reason fragment when the pair set it.

    The matrix verdict for the outcome's risk class stands unless the pair
    conflict is stricter: an override only ever strengthens the matrix, so a
    pair WARNING never softens INCOMPATIBLE or UNKNOWN. Where both are a
    WARNING the pair gives the reason, which names what has to be settled
    between the two licenses. The fragment is empty when the matrix verdict
    stands.
    """
    verdict = _COMPAT_MATRIX.get((project_risk, outcome.risk), CompatibilityVerdict.UNKNOWN)
    if outcome.pair is not None and (
        _VERDICT_STRICTNESS[outcome.pair[0]] > _VERDICT_STRICTNESS[verdict]
        or outcome.pair[0] == verdict == CompatibilityVerdict.WARNING
    ):
        return outcome.pair
    return verdict, ""


_RISK_LABELS = {
    RiskLevel.PERMISSIVE: "permissive license",
    RiskLevel.WEAK_COPYLEFT: (
        "weak copyleft license — modifications to the licensed files must remain "
        "under the same license; linking from other files is allowed"
    ),
    RiskLevel.STRONG_COPYLEFT: (
        "strong copyleft license — derivative works must be released under the "
        "same (or a compatible) license"
    ),
    RiskLevel.NETWORK_COPYLEFT: (
        "network copyleft license — copyleft extends to network use (SaaS)"
    ),
    RiskLevel.UNKNOWN: "unknown license — manual review required",
}

# Longest origin shown in a reason. The full string is the report's ``origin``
# field and the ``source`` line of a scaffolded review stanza.
_ORIGIN_REASON_MAX = 200


def is_recognised_project_license(project_license: str) -> bool:
    """Whether ``project_license`` gives the compatibility check a row to judge against.

    False for a declared value that does not normalize to a license the
    matrix can place (``"-"``, a sentence, a name with no SPDX mapping). Every
    dependency of a project judged against such a value comes out UNKNOWN.
    """
    project_spdx = normalize_license(project_license)
    return _project_compat_risk(project_spdx) != RiskLevel.UNKNOWN


# The verdicts of a declared license and of the one a second source names, by
# which stands over the other: the later one. A warning says what there is to
# review, so it stands over an unknown verdict.
_SECOND_SOURCE_ORDER = (
    CompatibilityVerdict.COMPATIBLE,
    CompatibilityVerdict.UNKNOWN,
    CompatibilityVerdict.WARNING,
    CompatibilityVerdict.INCOMPATIBLE,
)


def check_compatibility(
    project_license_raw: str,
    license_info: LicenseInfo,
) -> CompatibilityResult:
    """Check a single dependency's license against the project license."""
    project_spdx = normalize_license(project_license_raw)
    project_risk = _project_compat_risk(project_spdx)
    return _check_compat(project_spdx, project_risk, license_info)


def _check_compat(
    project_spdx: str,
    project_risk: RiskLevel,
    license_info: LicenseInfo,
) -> CompatibilityResult:
    """Internal compatibility check with pre-computed project risk.

    A declared license licenseal does not know is judged by itself and, when a
    second source names a license beside it, by that license too: both bind.
    Where the second source's license alone is a violation or a warning, that
    is the verdict. Where it alone would pass, the row does not: the declared
    terms nobody read still need review. The same holds for a license family
    without a version: a second source of another license can only make its
    verdict stricter.
    """
    declared = _check_declared(project_spdx, project_risk, license_info)
    second, second_all_apply = license_info.second_readings
    if (
        second in ("", "UNKNOWN", license_info.license_id)
        or license_info.reviewed
        or (
            declared.verdict != CompatibilityVerdict.UNKNOWN
            and not is_family_without_version(license_info.license_id)
        )
    ):
        return declared
    named = _check_declared(
        project_spdx,
        project_risk,
        replace(
            license_info,
            license_id=second,
            license_raw=second,
            all_apply_license_id=second_all_apply,
        ),
    )
    if _SECOND_SOURCE_ORDER.index(named.verdict) <= _SECOND_SOURCE_ORDER.index(declared.verdict):
        return replace(
            declared, reason=f"{declared.reason}; a second source of its metadata names {second}"
        )
    return CompatibilityResult(
        license_info=license_info,
        risk_level=named.risk_level,
        verdict=named.verdict,
        reason=_second_source_reason(license_info, named.reason),
    )


def _check_declared(
    project_spdx: str,
    project_risk: RiskLevel,
    license_info: LicenseInfo,
) -> CompatibilityResult:
    """Judge the license ``license_info`` holds, without what a second source names.

    Settles which expressions the license is judged as, and leaves each one
    to :func:`_judge`, which never reads the declared string again: a
    reading cannot lead back here, whatever the string holds.
    """
    # A license list whose source does not say whether its entries are
    # alternatives is judged under both readings. A reviewed license is an
    # explicit expression and is judged as written.
    if license_info.all_apply_license_id and not license_info.reviewed:
        return _check_both_readings(project_spdx, project_risk, license_info)

    # A declared string that is a malformed expression did not normalize, but
    # the licenses it names still bind: it is judged as all of them applying
    # together with one unreadable operand. That reading can only turn up a
    # violation — with the unreadable operand in it, it is never compatible —
    # so anything short of one keeps the plain unknown-license result below.
    if license_info.is_unknown:
        conjunction = malformed_expression_conjunction(license_info.license_raw or "")
        if conjunction:
            judged = _judge(
                project_spdx, project_risk, replace(license_info, license_id=conjunction)
            )
            if judged.verdict == CompatibilityVerdict.INCOMPATIBLE:
                return CompatibilityResult(
                    license_info=license_info,
                    risk_level=judged.risk_level,
                    verdict=judged.verdict,
                    reason=_malformed_expression_reason(license_info, judged.reason),
                )
        # A comma- or slash-separated list with an entry that is not a
        # recognized license did not normalize either. Its recognized entries
        # still bind, so it is judged like any list with no stated meaning,
        # with the unrecognized entry as an unresolved operand. That operand
        # keeps the list from ever being compatible, so as above only a
        # violation — one under both readings — replaces the plain
        # unknown-license result below.
        choice, all_apply = unresolved_list_readings(license_info.license_raw or "")
        if choice:
            judged = _check_both_readings(
                project_spdx,
                project_risk,
                replace(license_info, license_id=choice, all_apply_license_id=all_apply),
            )
            if judged.verdict == CompatibilityVerdict.INCOMPATIBLE:
                return CompatibilityResult(
                    license_info=license_info,
                    risk_level=judged.risk_level,
                    verdict=judged.verdict,
                    reason=_unresolved_list_reason(license_info, judged.reason),
                )

    # A declared string that splits at its ``AND`` operators into operands,
    # one of which is not a license, did not normalize either: it reads
    # UNKNOWN, or Proprietary when a rule for the whole string matched first.
    # The operands that are licenses bind whatever the rest says, so it is
    # judged as the conjunction its operands form. A string with a choice at
    # its top level has no such reading: a violation fails even without
    # strict mode, and there the unread operand may be a license the project
    # could have taken. Only a violation replaces the result the string has
    # below, so this reading never lowers a verdict.
    if not license_info.reviewed and (
        license_info.is_unknown or license_info.license_id == "Proprietary"
    ):
        conjunction = unresolved_operand_expression(license_info.license_raw or "")
        if conjunction:
            judged = _judge(
                project_spdx, project_risk, replace(license_info, license_id=conjunction)
            )
            if judged.verdict == CompatibilityVerdict.INCOMPATIBLE:
                return CompatibilityResult(
                    license_info=license_info,
                    risk_level=judged.risk_level,
                    verdict=judged.verdict,
                    reason=_unresolved_operand_reason(license_info, judged.reason),
                )

    return _judge(project_spdx, project_risk, license_info)


# The most license families without a version that one expression is judged at
# every version of. Each more multiplies the combinations by its versions.
_MAX_VERSIONLESS_FAMILIES = 3


def _judge(
    project_spdx: str,
    project_risk: RiskLevel,
    license_info: LicenseInfo,
) -> CompatibilityResult:
    """Judge the effective license of ``license_info``, at every version it can be.

    A license family without a version (``GPL``) can be any license of the
    family. When all of them get the same verdict, that is the verdict. When
    they differ, taking one would be a guess: the expression is judged as it
    is written, with the family as a license that did not resolve.
    """
    written = _judge_expression(project_spdx, project_risk, license_info)
    judged = [
        _judge_expression(
            project_spdx,
            project_risk,
            replace(license_info, license_id=license_id, reviewed_license_id=""),
        )
        for license_id in _at_every_version(license_info.effective_license_id)
    ]
    if not judged:
        return written
    newest = judged[-1]
    if newest.verdict == CompatibilityVerdict.UNKNOWN or any(
        each.verdict != newest.verdict for each in judged
    ):
        return replace(written, risk_level=newest.risk_level)
    return CompatibilityResult(
        license_info=license_info,
        risk_level=newest.risk_level,
        verdict=newest.verdict,
        reason=(
            f"{license_info.dependency.name} uses {license_info.effective_license_id}, and its "
            f"metadata does not say which version; every version gets this verdict. "
            f"For the newest: {newest.reason}"
        ),
    )


def _at_every_version(license_id: str) -> list[str]:
    """``license_id`` with a version for each license family it names without one.

    One expression for each combination of their versions, the newest last.
    Empty when it names no such family, or more than are judged.
    """
    # Every other part is a license or an operator, with nothing around it.
    parts = re.split(r"([^\s()]+)", license_id)
    families = list(dict.fromkeys(filter(is_family_without_version, parts)))
    if not 0 < len(families) <= _MAX_VERSIONLESS_FAMILIES:
        return []
    combinations = product(*map(licenses_of_family, families))
    stated = [dict(zip(families, versions, strict=True)) for versions in combinations]
    return ["".join(versions.get(part, part) for part in parts) for versions in stated]


def _judge_expression(
    project_spdx: str,
    project_risk: RiskLevel,
    license_info: LicenseInfo,
) -> CompatibilityResult:
    """Judge the effective license of ``license_info`` as the expression it is."""
    dep_license = license_info.effective_license_id
    is_dev = license_info.dependency.group == DependencyGroup.DEV

    # Proprietary deps short-circuit the matrix: every proprietary license
    # carries custom commercial terms (paid use, no-redistribution, royalties,
    # field-of-use limits) that licenseal cannot reason about. A human must
    # read the actual license text. Dev-only deps still warn — they don't
    # ship with the project but the developer machine still uses the package.
    if dep_license == "Proprietary":
        verdict = CompatibilityVerdict.WARNING if is_dev else CompatibilityVerdict.UNKNOWN
        return CompatibilityResult(
            license_info=license_info,
            risk_level=RiskLevel.UNKNOWN,
            verdict=verdict,
            reason=_proprietary_reason(license_info, is_dev),
        )

    # ``risk_level`` is a property of the dependency: its least restrictive
    # choice, whatever the project. The verdict comes from the choice the
    # project can actually take, which is settled per ``OR`` arm — matrix
    # cell, pair-level override (GPL-family version conflicts, licenses that
    # are GPL-incompatible, copyleft of another family) and unresolved
    # licenses together. A multi-licensed project distributes under every arm
    # it offers, so the dependency is settled against each simple-ID arm and
    # the strictest outcome stands, one a pair-level override set before one
    # the matrix did.
    dep_risk = classify_risk(dep_license)
    families = _project_copyleft_families(project_spdx)
    settled = []
    for leaf in _project_pair_leaves(project_spdx):
        candidate = _elect(project_risk, leaf, families, dep_license)
        settled.append((candidate, *_outcome_verdict(project_risk, candidate)))
    outcome, verdict, pair_fragment = max(
        settled, key=lambda each: (_VERDICT_STRICTNESS[each[1]], bool(each[2]))
    )

    # Downgrade violations to warnings for dev dependencies. Under a project
    # license with no matrix row the violation can only come from a pair
    # entry, and the matrix alone already says UNKNOWN: the downgrade stops
    # there instead of dropping below it.
    if is_dev and verdict == CompatibilityVerdict.INCOMPATIBLE:
        verdict = (
            CompatibilityVerdict.UNKNOWN
            if project_risk == RiskLevel.UNKNOWN
            else CompatibilityVerdict.WARNING
        )

    # The elected choice can still bind the consumer to an unresolved license
    # — an ``AND`` operand always binds, and an ``OR`` only escapes it when
    # some arm is fully resolved (a GPL project consuming ``GPL-3.0-only AND
    # <custom>``, or ``(GPL AND <custom>) OR Proprietary``: no selectable
    # branch is fully resolved, so ``<custom>`` still needs review). Route it
    # to manual review — but never soften the stricter INCOMPATIBLE, which
    # already flags a definite conflict (e.g. the same dep in a permissive
    # project).
    exception = _unread_exception(dep_license)
    if outcome.unresolved and verdict in (
        CompatibilityVerdict.COMPATIBLE,
        CompatibilityVerdict.WARNING,
    ):
        return CompatibilityResult(
            license_info=license_info,
            risk_level=dep_risk,
            verdict=CompatibilityVerdict.UNKNOWN,
            reason=(
                _unread_exception_reason(license_info, [exception])
                if exception
                else _unversioned_family_reason(license_info)
                or _unresolved_and_reason(license_info, outcome.unresolved)
            ),
        )

    # What nobody read in a term that is otherwise a known license: the
    # exception of a lone term, or those of the operands a compound binds.
    unread = [exception] if exception else _unread_operand_exceptions(outcome.unresolved)
    if unread and verdict == CompatibilityVerdict.UNKNOWN and not pair_fragment:
        reason = _unread_exception_reason(license_info, unread)
    elif pair_fragment:
        reason = _pair_conflict_reason(license_info, pair_fragment, is_dev)
    else:
        # The reason names the dependency's own risk class when that class
        # lands in the same matrix cell as the choice taken, and the class of
        # the choice taken when the project cannot take the least restrictive
        # one.
        same_cell = _COMPAT_MATRIX.get((project_risk, dep_risk)) == _COMPAT_MATRIX.get(
            (project_risk, outcome.risk)
        )
        reason = _build_reason(
            project_spdx,
            project_risk,
            license_info,
            dep_risk if same_cell else outcome.risk,
            verdict,
            is_dev,
        )
    if exception and (verdict != CompatibilityVerdict.UNKNOWN or pair_fragment):
        # The verdict comes from the license itself; say that the exception
        # beside it was not part of it.
        reason += (
            f" — '{exception}' is not an exception licenseal recognizes, so the license "
            f"is judged without it"
        )

    return CompatibilityResult(
        license_info=license_info,
        risk_level=dep_risk,
        verdict=verdict,
        reason=reason,
    )


def _unread_exception(dep_license: str) -> str:
    """The unrecognized ``WITH`` exception of a single license whose own class is known.

    ``""`` for a compound expression, a recognized or absent exception, and a
    license that does not classify either: there the license itself is what
    did not resolve.
    """
    if " AND " in dep_license or " OR " in dep_license:
        return ""
    exception = unrecognized_exception(dep_license)
    if exception and classify_risk(split_exception(dep_license)[0]) != RiskLevel.UNKNOWN:
        return exception
    return ""


def _unread_operand_exceptions(unresolved: list[str]) -> list[str]:
    """The unrecognized ``WITH`` exceptions among the unresolved operands of a compound.

    Only an exception on a license whose own class is known counts, as in
    :func:`_unread_exception`. Each exception is listed once, in the order
    of the operands.
    """
    return list(dict.fromkeys(filter(None, map(_unread_exception, unresolved))))


def _unread_exception_reason(license_info: LicenseInfo, exceptions: list[str]) -> str:
    """Reason for a license that would pass but carries exceptions nobody read."""
    name = license_info.dependency.name
    dep_license = license_info.effective_license_id
    if len(exceptions) == 1:
        return (
            f"{name} uses {dep_license} — '{exceptions[0]}' is not an exception licenseal "
            f"recognizes, so the terms it adds were not evaluated; manual review required"
        )
    named = ", ".join(f"'{exception}'" for exception in exceptions)
    return (
        f"{name} uses {dep_license} — {named} are not exceptions licenseal recognizes, "
        f"so the terms they add were not evaluated; manual review required"
    )


def _check_both_readings(
    project_spdx: str,
    project_risk: RiskLevel,
    license_info: LicenseInfo,
) -> CompatibilityResult:
    """Judge a license list with an undefined meaning as a choice and as a conjunction.

    ``license_id`` holds the list as a choice and ``all_apply_license_id``
    as every entry applying. When both readings give the same verdict, the
    result is the choice reading's, which is what a source that did define
    the list as a choice would report. When they differ, electing either
    one would be a guess: the verdict is UNKNOWN and the reason names both.
    """
    choice = _judge(project_spdx, project_risk, license_info)
    all_apply = _judge(
        project_spdx,
        project_risk,
        replace(license_info, license_id=license_info.all_apply_license_id),
    )
    if choice.verdict == all_apply.verdict:
        return choice
    return CompatibilityResult(
        license_info=license_info,
        risk_level=choice.risk_level,
        verdict=CompatibilityVerdict.UNKNOWN,
        reason=(
            f"{license_info.dependency.name} lists several licenses without stating whether "
            f"they are alternatives: read as a choice ({license_info.license_id}) the verdict "
            f"is {choice.verdict.value}, read as all applying "
            f"({license_info.all_apply_license_id}) it is {all_apply.verdict.value} — confirm "
            f"which holds and record that expression in licenseal.review.toml"
        ),
    )


def _pair_conflict_reason(license_info: LicenseInfo, fragment: str, is_dev: bool) -> str:
    """Reason for a verdict set by the pair-override layer."""
    name = license_info.dependency.name
    dep_license = license_info.effective_license_id
    base = f"{name} uses {dep_license} — {fragment}"
    if is_dev:
        return base + " (dev-only dependency; will not ship with your project)"
    return base


def _unresolved_and_reason(license_info: LicenseInfo, unresolved: list[str]) -> str:
    """Reason for a compound dep whose recognized arm is project-compatible but
    which still binds the consumer to an unresolved license (no fully-resolved
    branch can be elected)."""
    name = license_info.dependency.name
    dep_license = license_info.effective_license_id
    versionless = [term for term in unresolved if _is_versionless(term)]
    unread = [term for term in unresolved if term not in versionless]
    unavoidable = []
    if unread:
        unavoidable.append(f"{', '.join(unread)}, which did not resolve to a recognized license")
    if versionless:
        unavoidable.append(f"{', '.join(versionless)}, stated without a version")
    return (
        f"{name} uses {dep_license}; the consumer cannot avoid {', nor '.join(unavoidable)} "
        f"— manual review required"
    )


def _is_versionless(term: str) -> bool:
    """True for a license family without a version, alone or with an exception that was read."""
    return is_family_without_version(split_exception(term)[0]) and not unrecognized_exception(term)


def _lacks_only_versions(license_id: str) -> bool:
    """True when the version of a license family is all that ``license_id`` leaves open."""
    terms = re.split(r" (?:OR|AND) ", re.sub(r"[()]", "", license_id))
    unread = [term for term in terms if not names_only_listed_licenses(term)]
    return bool(unread) and all(map(_is_versionless, unread))


def _second_source_reason(license_info: LicenseInfo, judged_reason: str) -> str:
    """Reason for a verdict that a second source set beside what the package declares:
    terms nobody can read, or a license family without a version.

    ``judged_reason`` is the reason for the license that source names.
    """
    name = license_info.dependency.name
    declared = (
        "names a license family without a version"
        if _lacks_only_versions(license_info.license_id)
        else "did not resolve to a recognized license"
    )
    return (
        f"{name} declares '{_shown_raw(license_info)}', which {declared}, and a second source "
        f"of its metadata (a classifier, a license URL or a license scan) names "
        f"{license_info.second_readings[0]} — {judged_reason}"
    )


def _unversioned_family_reason(license_info: LicenseInfo) -> str:
    """Reason for a license family without a version, ``""`` for any other license."""
    family = license_info.effective_license_id
    if not is_family_without_version(family):
        return ""
    return (
        f"{license_info.dependency.name} uses {family}, and its metadata does not say which "
        f"version; the versions have different terms — manual review required"
    )


def _malformed_expression_reason(license_info: LicenseInfo, judged_reason: str) -> str:
    """Reason for a violation found in a malformed license expression.

    ``judged_reason`` is the reason for the conjunction the string was judged
    as, which names that conjunction and the conflict.
    """
    name = license_info.dependency.name
    return (
        f"{name} declares '{_shown_raw(license_info)}', which is not a well-formed license "
        f"expression and is judged as every license it names applying together — "
        f"{judged_reason}"
    )


def _unresolved_operand_reason(license_info: LicenseInfo, judged_reason: str) -> str:
    """Reason for a violation found among the operands of a string that did not normalize.

    ``judged_reason`` is the reason for the conjunction the operands form,
    which names that conjunction and the conflict.
    """
    name = license_info.dependency.name
    return (
        f"{name} declares '{_shown_raw(license_info)}', which is not a well-formed license "
        f"expression and is judged by its operands, with UNKNOWN for each one that is not a "
        f"license — {judged_reason}"
    )


def _unresolved_list_reason(license_info: LicenseInfo, judged_reason: str) -> str:
    """Reason for a violation found in a license list with an unrecognized entry.

    ``judged_reason`` is the reason for the list read as a choice, which
    names that expression and the conflict.
    """
    name = license_info.dependency.name
    return (
        f"{name} declares '{_shown_raw(license_info)}', a license list with an entry that "
        f"did not resolve to a recognized license; it is a violation whether its entries "
        f"are alternatives or all apply — {judged_reason}"
    )


def _shown_raw(license_info: LicenseInfo) -> str:
    """The declared license string, fit for a one-line reason.

    ``license_raw`` is unbounded — PyPI's free-text ``license`` field (and
    some other registries) can hold a whole single-line license body — and a
    reason is printed verbatim into the terminal table, the markdown report,
    and the JSON. Whitespace is collapsed and the length capped so a giant
    value can't wreck the layout; the full string always remains in the
    report's own ``license_raw`` field.
    """
    raw = " ".join((license_info.license_raw or "").split())
    if len(raw) > 80:
        raw = raw[:79] + "…"
    return raw


def _proprietary_reason(license_info: LicenseInfo, is_dev: bool) -> str:
    name = license_info.dependency.name
    base = (
        f"{name} uses a proprietary license — custom commercial terms cannot "
        f"be auto-classified; read the actual license and confirm permitted use"
    )
    if is_dev:
        return base + " (dev-only dependency; will not ship with your project)"
    return base


def _build_reason(
    project_spdx: str,
    project_risk: RiskLevel,
    license_info: LicenseInfo,
    dep_risk: RiskLevel,
    verdict: CompatibilityVerdict,
    is_dev: bool,
) -> str:
    """Build a human-readable reason string."""
    dep_name = license_info.dependency.name
    dep_license = license_info.effective_license_id

    if verdict == CompatibilityVerdict.COMPATIBLE:
        return f"{dep_license} is {_RISK_LABELS[dep_risk]}"

    if verdict == CompatibilityVerdict.WARNING:
        if is_dev:
            return (
                f"{dep_name} uses {dep_license} ({_RISK_LABELS[dep_risk]}), "
                f"but it is a dev-only dependency and will not ship with your project"
            )
        return (
            f"{dep_name} uses {dep_license} — {_RISK_LABELS[dep_risk]}. "
            f"Review whether this is acceptable for your {project_spdx} project"
        )

    if verdict == CompatibilityVerdict.INCOMPATIBLE:
        return (
            f"{dep_name} uses {dep_license} ({_RISK_LABELS[dep_risk]}), "
            f"which is incompatible with your {project_spdx} project license"
        )

    # Unknown
    if license_info.is_unknown:
        origin = " ".join(license_info.dependency.origin.split())
        if origin:
            # Not a registry package, so no license was looked up. The reason
            # names the source: it is what tells this row from a registry
            # package of the same name, and what a review of it is keyed on.
            if len(origin) > _ORIGIN_REASON_MAX:
                origin = origin[: _ORIGIN_REASON_MAX - 1] + "…"
            return (
                f"{dep_name} comes from an off-registry source ({origin}); its license "
                f"is not looked up — manual review required"
            )
        # Metadata WAS present, it just didn't normalize to a recognized
        # license. Surface the raw string so a reviewer can resolve it at a
        # glance instead of being told (falsely) there's nothing there.
        raw = _shown_raw(license_info)
        if raw:
            return (
                f"{dep_name} declares '{raw}' which did not resolve to a recognized "
                f"license — manual review required"
            )
        return f"{dep_name} has no license information — manual review required"
    return (
        _unversioned_family_reason(license_info)
        or f"{dep_name} uses {dep_license} — could not determine compatibility with {project_spdx}"
    )


def analyze(project_license: str, license_infos: list[LicenseInfo]) -> AnalysisReport:
    """Run full compatibility analysis.

    The stored ``project_license`` is the normalized SPDX form — the same
    value the compatibility matrix is keyed on. Reporting the raw publisher
    string (e.g. ``"Apache Software License"``) instead would falsely
    suggest the project license is non-canonical when licenseal in fact
    correctly resolved it.
    """
    project_spdx = normalize_license(project_license)
    project_risk = _project_compat_risk(project_spdx)
    results = [_check_compat(project_spdx, project_risk, li) for li in license_infos]
    return AnalysisReport(project_license=project_spdx, results=results)
