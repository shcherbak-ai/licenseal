"""Tests for licenseal.analysis.compatibility."""

from __future__ import annotations

import itertools
import json
import textwrap

import httpx
import pytest
import respx
from click.testing import CliRunner

from licenseal.analysis.compatibility import (
    _GPL_INCOMPATIBLE_DEP_IDS,
    _SAME_TERMS_AS_GPL_INCOMPATIBLE,
    _check_compat,
    _project_compat_risk,
    _project_copyleft_families,
    _project_pair_leaves,
    analyze,
    check_compatibility,
    is_recognised_project_license,
)
from licenseal.analysis.risk import (
    _ADDED_PERMISSION_EXCEPTIONS,
    _DEPRECATED_WITH_IDS,
    _LINKING_EXCEPTIONS,
    classify_risk,
)
from licenseal.analysis.spdx import (
    _FAMILY_LICENSES,
    KNOWN_SPDX_IDS,
    and_join_licenses,
    canonical_license_id,
    collapse_bundled_license_pairs,
    conjoin_licenses,
    licenses_of_family,
    normalize_license,
    normalize_r_license,
)
from licenseal.cli import main
from licenseal.models import (
    CompatibilityVerdict,
    Dependency,
    DependencyGroup,
    Ecosystem,
    LicenseInfo,
    RiskLevel,
)


def _make_license_info(
    license_id: str,
    name: str = "pkg",
    group: DependencyGroup = DependencyGroup.PROD,
) -> LicenseInfo:
    dep = Dependency(
        name=name,
        version_constraint="",
        ecosystem=Ecosystem.PYTHON,
        group=group,
    )
    return LicenseInfo(
        dependency=dep,
        license_id=license_id,
        license_raw=license_id,
    )


class TestCheckCompatibility:
    def test_permissive_on_permissive(self):
        li = _make_license_info("MIT")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE
        assert result.risk_level == RiskLevel.PERMISSIVE

    def test_copyleft_on_permissive_is_violation(self):
        li = _make_license_info("GPL-3.0-only", name="gpl-pkg")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.STRONG_COPYLEFT
        assert "incompatible" in result.reason

    def test_weak_copyleft_on_permissive_is_warning(self):
        li = _make_license_info("LGPL-3.0-only", name="lgpl-pkg")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.WARNING
        assert result.risk_level == RiskLevel.WEAK_COPYLEFT

    def test_permissive_on_copyleft_is_ok(self):
        li = _make_license_info("MIT")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_network_copyleft_on_permissive_is_violation(self):
        li = _make_license_info("AGPL-3.0-only", name="agpl-pkg")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.NETWORK_COPYLEFT

    def test_network_copyleft_on_strong_copyleft_is_warning(self):
        # AGPL-3.0 § 13 and GPL-3.0 § 13 explicitly permit combining the two;
        # the AGPL portion's network-source-disclosure obligation binds anyone
        # who later deploys the combined work over the network. So the matrix
        # downgrades from INCOMPATIBLE to WARNING — the licenses don't conflict,
        # but the project's effective obligations are upgraded.
        li = _make_license_info("AGPL-3.0-only")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.WARNING

    def test_network_copyleft_on_network_copyleft_is_ok(self):
        li = _make_license_info("AGPL-3.0-only")
        result = check_compatibility("AGPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_dev_dependency_violation_downgraded_to_warning(self):
        li = _make_license_info("GPL-3.0-only", name="test-lib", group=DependencyGroup.DEV)
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.WARNING
        assert "dev-only" in result.reason

    def test_unknown_dep_license(self):
        li = _make_license_info("UNKNOWN", name="mystery-pkg")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert "no license" in result.reason.lower() or "manual review" in result.reason.lower()

    def test_proprietary_project_license(self):
        """Proprietary project can freely use permissive dependencies."""
        li = _make_license_info("MIT")
        result = check_compatibility("Proprietary", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_unknown_both(self):
        li = _make_license_info("UNKNOWN")
        result = check_compatibility("UNKNOWN", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_weak_copyleft_project_with_weak_copyleft_dep(self):
        li = _make_license_info("LGPL-3.0-only")
        result = check_compatibility("MPL-2.0", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_weak_copyleft_project_with_strong_copyleft_dep(self):
        li = _make_license_info("GPL-3.0-only")
        result = check_compatibility("MPL-2.0", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_strong_copyleft_project_with_weak_copyleft_dep(self):
        li = _make_license_info("LGPL-3.0-only")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_strong_copyleft_project_with_strong_copyleft_dep(self):
        li = _make_license_info("GPL-3.0-only")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_proprietary_project_with_copyleft_dep(self):
        """Proprietary project cannot incorporate strong copyleft dependencies."""
        li = _make_license_info("GPL-3.0-only")
        result = check_compatibility("Proprietary", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_compatible_reason_mentions_risk_label(self):
        li = _make_license_info("MIT")
        result = check_compatibility("MIT", li)
        assert "permissive" in result.reason

    def test_unknown_dep_but_not_unknown_id_reason(self):
        li = _make_license_info("SomeCustomLicense", name="custom-pkg")
        result = check_compatibility("MIT", li)
        assert result.reason == (
            "custom-pkg uses SomeCustomLicense — could not determine compatibility with MIT"
        )

    def test_use_restricted_dep_requires_review_under_every_project_license(self):
        # SPDX IDs that share a permissive prefix but carry a use restriction
        # must not come back compatible — under any project license.
        for dep_id in (
            "BSD-3-Clause-No-Military-License",
            "BSD-3-Clause-No-Nuclear-License",
            "BSD-3-Clause-No-Nuclear-License-2014",
            "BSD-Protection",
            "Unicode-TOU",
        ):
            for project in ("MIT", "Apache-2.0", "GPL-3.0-only", "Proprietary"):
                result = check_compatibility(project, _make_license_info(dep_id, name="dep"))
                assert result.verdict == CompatibilityVerdict.UNKNOWN, (project, dep_id)
                assert result.risk_level == RiskLevel.UNKNOWN
                assert result.reason == (
                    f"dep uses {dep_id} — could not determine compatibility with {project}"
                )

    def test_warranty_disclaimer_bsd_variant_stays_compatible(self):
        result = check_compatibility("MIT", _make_license_info("BSD-3-Clause-No-Nuclear-Warranty"))
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_proprietary_dep_with_permissive_project_requires_review(self):
        """A proprietary DEP always requires manual review regardless of the
        project's license — its custom commercial terms cannot be auto-
        classified, even when the project itself is permissive."""
        li = _make_license_info("Proprietary", name="closed-source-sdk")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert "proprietary" in result.reason.lower()
        assert "review" in result.reason.lower() or "license" in result.reason.lower()

    def test_proprietary_dep_with_proprietary_project_still_requires_review(self):
        """Even in a proprietary project, proprietary deps still need review —
        the dep's terms may conflict with the project's intended distribution."""
        li = _make_license_info("Proprietary", name="closed-source-sdk")
        result = check_compatibility("Proprietary", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_proprietary_dev_dep_softens_to_warning(self):
        """Dev-only proprietary deps don't ship with the project, so the
        verdict softens from UNKNOWN to WARNING."""
        li = _make_license_info("Proprietary", group=DependencyGroup.DEV)
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.WARNING
        assert "dev-only" in result.reason.lower() or "will not ship" in result.reason.lower()

    def test_copyleft_or_proprietary_dual_license_is_flagged(self):
        """A `copyleft OR commercial` dual-license dep (an
        "AGPL OR commercial" offer) must be flagged against a permissive project —
        the Proprietary arm must not let it masquerade as permissive."""
        li = _make_license_info("AGPL-3.0-only OR Proprietary", name="pymupdf")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.NETWORK_COPYLEFT

    def test_permissive_or_proprietary_dual_license_keeps_escape(self):
        """A `permissive OR commercial` dep stays compatible — the consumer
        can elect the permissive arm."""
        li = _make_license_info("MIT OR Proprietary", name="dual-pkg")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_unknown_dep_with_raw_metadata_names_the_raw_string(self):
        """When a dep has license metadata that didn't normalize, the reason
        must surface the raw string — not claim there's no license info."""
        li = _make_license_info("UNKNOWN", name="pypdfium2")
        li.license_raw = "weird, unparseable, license soup"
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "weird, unparseable, license soup" in result.reason
        assert "no license information" not in result.reason

    def test_unknown_dep_with_no_metadata_says_so(self):
        """With genuinely empty metadata, the 'no license information' wording
        still applies."""
        li = _make_license_info("UNKNOWN", name="ghost-pkg")
        li.license_raw = ""
        result = check_compatibility("MIT", li)
        assert "no license information" in result.reason

    def test_unknown_dep_with_long_raw_is_collapsed_and_truncated(self):
        """A giant / multi-line raw license body must not spill into the reason
        and wreck the terminal/markdown/JSON layout. Whitespace is collapsed and
        the value is capped; the full string still lives in license_raw."""
        li = _make_license_info("UNKNOWN", name="verbose-pkg")
        li.license_raw = (
            "Line one of a rambling custom license.\n\nLine two with    extra   "
            "spaces.\n" + "blah " * 60
        )
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "\n" not in result.reason  # newlines collapsed
        assert "  " not in result.reason  # runs of spaces collapsed
        assert "…" in result.reason  # truncated
        assert len(result.reason) < 200  # bounded regardless of raw length
        assert result.reason.endswith("manual review required")

    def test_reviewed_unknown_dep_becomes_compatible(self):
        li = _make_license_info("UNKNOWN", name="mystery-pkg")
        li.license_raw = "Custom internal license"
        li.reviewed_license_id = "MIT"
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE
        assert li.detected_license_id == "UNKNOWN"
        assert li.effective_license_id == "MIT"


class TestAndExpressionWithUnresolvedArm:
    """A compound license can bind the consumer to an unresolved license that
    ``classify_risk`` (context-free) hid behind a recognized one — an ``AND``
    arm always binds, and an ``OR`` only escapes it when some arm is fully
    resolved. The verdict layer re-surfaces an unavoidable unresolved license
    (the project license is known here), but must never soften a definite
    incompatibility that a known arm pins, and must not escalate when a clean
    arm is electable."""

    def test_compatible_copyleft_arm_does_not_mask_unknown(self):
        # GPL project + ``GPL-3.0-only AND <custom>``: the GPL arm is compatible
        # with a GPL project, but the unresolved arm still binds → review, not
        # a false-clean COMPATIBLE.
        li = _make_license_info("GPL-3.0-only AND CustomLicense", name="dual")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "CustomLicense" in result.reason
        assert result.reason.endswith("manual review required")

    def test_network_copyleft_compatible_arm_does_not_mask_unknown(self):
        li = _make_license_info("AGPL-3.0-only AND CustomLicense", name="dual")
        result = check_compatibility("AGPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_warning_arm_does_not_mask_unknown(self):
        # GPL project + ``AGPL-3.0-only AND <custom>``: AGPL is a WARNING for a
        # GPL project (combinable under §13); the unresolved arm escalates it.
        li = _make_license_info("AGPL-3.0-only AND CustomLicense", name="dual")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_incompatible_copyleft_arm_is_not_softened(self):
        # Permissive project + ``GPL-3.0-only AND <custom>``: the GPL arm is a
        # definite incompatibility. The unresolved arm must NOT downgrade that
        # to UNKNOWN (which could pass under --no-strict) — INCOMPATIBLE stays.
        li = _make_license_info("GPL-3.0-only AND CustomLicense", name="dual")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_all_recognized_and_stays_compatible(self):
        # No unresolved arm → no escalation; a fully-recognized AND that the
        # project can absorb stays COMPATIBLE.
        li = _make_license_info("GPL-3.0-only AND MIT", name="dual")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_or_arm_is_not_treated_as_binding(self):
        # ``MIT OR <custom>`` is an escapable choice (elect MIT), not an
        # all-bind AND — it must not escalate to UNKNOWN.
        li = _make_license_info("CustomLicense OR MIT", name="dual")
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_or_of_and_with_unknown_has_no_clean_arm(self):
        # ``(GPL-3.0-only AND <custom>) OR Proprietary`` for a GPL project:
        # classify_risk collapses the first OR arm to strong copyleft (hiding
        # <custom>), and the second arm is proprietary. NEITHER electable branch
        # is fully resolved, so this must escalate to review rather than report
        # the GPL-compatible-but-incomplete first arm as COMPATIBLE.
        li = _make_license_info("(GPL-3.0-only AND CustomLicense) OR Proprietary", name="dual")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "CustomLicense" in result.reason

    def test_or_with_fully_resolved_arm_is_electable(self):
        # ``(LGPL AND <custom>) OR MIT``: MIT is a fully-resolved, electable
        # arm, so the unresolved <custom> in the other arm is avoidable — stays
        # COMPATIBLE, no escalation.
        li = _make_license_info("(LGPL-3.0-only AND CustomLicense) OR MIT", name="dual")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_copyleft_or_proprietary_dual_license_is_unchanged(self):
        # The deliberately-preserved ``copyleft OR commercial`` case: the AGPL
        # arm is fully resolved, so the proprietary arm is avoidable and the
        # escalation must NOT fire — the verdict stays driven by the copyleft
        # arm (INCOMPATIBLE for a permissive project).
        li = _make_license_info("AGPL-3.0-only OR Proprietary", name="dual")
        assert check_compatibility("MIT", li).verdict == CompatibilityVerdict.INCOMPATIBLE
        # And a network-copyleft project can elect the AGPL arm cleanly.
        li2 = _make_license_info("AGPL-3.0-only OR Proprietary", name="dual")
        assert check_compatibility("AGPL-3.0-only", li2).verdict == CompatibilityVerdict.COMPATIBLE


class TestComposedExpressionGrouping:
    """An ``AND`` of independent license entries keeps every entry binding,
    whichever order the entries arrive in."""

    _OR_ENTRY = "Apache-2.0 OR GPL-2.0-only"
    _COPYLEFT_ENTRY = "AGPL-3.0-only"

    def test_or_entry_cannot_escape_the_other_entry(self):
        for entries in (
            [self._OR_ENTRY, self._COPYLEFT_ENTRY],
            [self._COPYLEFT_ENTRY, self._OR_ENTRY],
        ):
            li = _make_license_info(normalize_license(and_join_licenses(entries)))
            result = check_compatibility("MIT", li)
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, entries
            assert result.risk_level == RiskLevel.NETWORK_COPYLEFT, entries

    def test_each_entry_alone_is_the_control(self):
        # The OR entry on its own is electable down to Apache-2.0; only the
        # composition with the copyleft entry makes it a violation.
        alone = check_compatibility("MIT", _make_license_info(self._OR_ENTRY))
        assert alone.verdict == CompatibilityVerdict.COMPATIBLE
        copyleft = check_compatibility("MIT", _make_license_info(self._COPYLEFT_ENTRY))
        assert copyleft.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_bare_join_is_the_escape_the_grouping_closes(self):
        # Without the group, SPDX precedence reads the bare join as
        # ``Apache-2.0 OR (GPL-2.0-only AND AGPL-3.0-only)``.
        bare = _make_license_info(f"{self._OR_ENTRY} AND {self._COPYLEFT_ENTRY}")
        assert check_compatibility("MIT", bare).verdict == CompatibilityVerdict.COMPATIBLE

    def test_mixed_lowercase_connectors_get_the_uppercase_verdict(self):
        pairs = (
            (
                "GPL-3.0-only or Apache-2.0 and AGPL-3.0-only",
                "GPL-3.0-only OR Apache-2.0 AND AGPL-3.0-only",
            ),
            (
                "Apache-2.0 and AGPL-3.0-only or GPL-3.0-only",
                "Apache-2.0 AND AGPL-3.0-only OR GPL-3.0-only",
            ),
            ("MIT or Apache-2.0 and GPL-3.0-only", "MIT OR Apache-2.0 AND GPL-3.0-only"),
            ("(MIT or Apache-2.0) and GPL-3.0-only", "(MIT OR Apache-2.0) AND GPL-3.0-only"),
        )
        for project in ("MIT", "MPL-2.0", "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"):
            for lowercase, uppercase in pairs:
                lower = check_compatibility(
                    project, _make_license_info(normalize_license(lowercase))
                )
                upper = check_compatibility(
                    project, _make_license_info(normalize_license(uppercase))
                )
                assert lower.verdict == upper.verdict, (project, lowercase)
                assert lower.risk_level == upper.risk_level, (project, lowercase)

    def test_mixed_lowercase_connectors_no_longer_clear_a_permissive_project(self):
        li = _make_license_info(normalize_license("GPL-3.0-only or Apache-2.0 and AGPL-3.0-only"))
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.STRONG_COPYLEFT


class TestLicenseRefOperandOrder:
    """A custom ``LicenseRef-*`` operand gives the same verdict wherever it
    sits in the expression."""

    @staticmethod
    def _check(project: str, raw: str):
        return check_compatibility(project, _make_license_info(normalize_license(raw), name="dep"))

    def test_reference_and_copyleft_is_a_violation_in_either_order(self):
        for raw in ("LicenseRef-custom AND GPL-3.0-only", "GPL-3.0-only AND LicenseRef-custom"):
            result = self._check("MIT", raw)
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, raw
            assert result.risk_level == RiskLevel.STRONG_COPYLEFT, raw

    def test_reference_and_copyleft_needs_review_under_a_copyleft_project(self):
        # The GPL arm suits the project; the custom arm still binds.
        for raw in ("LicenseRef-custom AND GPL-3.0-only", "GPL-3.0-only AND LicenseRef-custom"):
            result = self._check("GPL-3.0-only", raw)
            assert result.verdict == CompatibilityVerdict.UNKNOWN, raw
            assert result.reason == (
                "dep uses GPL-3.0-only AND Proprietary; the consumer cannot avoid "
                "Proprietary, which did not resolve to a recognized license — "
                "manual review required"
            )

    def test_reference_or_permissive_is_electable_in_either_order(self):
        for raw in ("LicenseRef-custom OR MIT", "MIT OR LicenseRef-custom"):
            result = self._check("MIT", raw)
            assert result.verdict == CompatibilityVerdict.COMPATIBLE, raw
            assert result.risk_level == RiskLevel.PERMISSIVE, raw

    def test_reference_or_copyleft_keeps_the_copyleft_arm_in_either_order(self):
        for raw in ("LicenseRef-custom OR GPL-3.0-only", "GPL-3.0-only OR LicenseRef-custom"):
            result = self._check("MIT", raw)
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, raw

    def test_reference_alone_is_the_control(self):
        result = self._check("MIT", "LicenseRef-custom")
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "proprietary license" in result.reason

    def test_references_only_keep_the_proprietary_routing(self):
        # Prod: manual review. Dev: the proprietary downgrade to a warning.
        result = self._check("MIT", "LicenseRef-a AND LicenseRef-b")
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "proprietary license" in result.reason
        dev = _make_license_info(
            normalize_license("LicenseRef-a AND LicenseRef-b"), group=DependencyGroup.DEV
        )
        assert check_compatibility("MIT", dev).verdict == CompatibilityVerdict.WARNING

    def test_project_reference_arm_does_not_hide_the_other_arm(self):
        # The project's GPL-2.0-only arm cannot take Apache-2.0, whichever
        # side of the ``OR`` the commercial arm is written on.
        for project in (
            "LicenseRef-Commercial OR GPL-2.0-only",
            "GPL-2.0-only OR LicenseRef-Commercial",
        ):
            result = check_compatibility(project, _make_license_info("Apache-2.0"))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            assert "GPLv2-incompatible" in result.reason

    def test_project_reference_arm_still_pins_the_permissive_row(self):
        for project in (
            "LicenseRef-Commercial OR AGPL-3.0-only",
            "AGPL-3.0-only OR LicenseRef-Commercial",
        ):
            result = check_compatibility(project, _make_license_info("GPL-3.0-only"))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project
        report = analyze("LicenseRef-Commercial OR AGPL-3.0-only", [])
        assert report.project_license == "AGPL-3.0-only OR Proprietary"


class TestMalformedExpressionVerdict:
    """A license string with a dangling operator or parens that do not pair
    up is judged as every license it names applying together, plus one
    operand that could not be read. It can be a violation; it is never
    compatible because its well-formed half happens to be electable."""

    @staticmethod
    def _check(project: str, raw: str, group: DependencyGroup = DependencyGroup.PROD):
        li = _make_license_info(normalize_license(raw), name="dep", group=group)
        li.license_raw = raw
        return check_compatibility(project, li)

    @pytest.mark.parametrize(
        "project, raw",
        [
            ("MIT", "MIT OR GPL-3.0-only WITH"),
            ("MIT", "MIT OR AND"),
            ("MIT", "MIT AND"),
            ("MIT", "(MIT OR Apache-2.0"),
            ("MIT", "MIT OR (Apache-2.0"),
            ("MIT", "LGPL-3.0-only AND MIT AND"),
            ("GPL-3.0-only", "MIT OR GPL-3.0-only AND"),
            ("GPL-2.0-only", "GPL-2.0-only OR (MIT"),
            # Nothing it names is recognized, or it names nothing.
            ("MIT", "CustomLicense AND"),
            ("MIT", "OR AND"),
        ],
    )
    def test_malformed_expression_without_a_violation_is_unknown(self, project, raw):
        result = self._check(project, raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert result.reason == (
            f"dep declares '{raw}' which did not resolve to a recognized license — "
            "manual review required"
        )

    @pytest.mark.parametrize(
        "project, raw, judged_as, risk",
        [
            ("MIT", "MIT AND GPL-3.0-only AND", "GPL-3.0-only AND MIT AND UNKNOWN", "strong"),
            # The operators of a malformed string are not trusted: its ``OR``
            # is not read as a choice.
            ("MIT", "MIT OR GPL-3.0-only AND", "GPL-3.0-only AND MIT AND UNKNOWN", "strong"),
            ("MIT", "AND GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT AND UNKNOWN", "strong"),
            ("MIT", "MIT OR AND GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN", "strong"),
            ("MIT", "GPL-3.0-only AND OR MIT", "GPL-3.0-only AND MIT AND UNKNOWN", "strong"),
            ("MIT", "MIT OR (GPL-3.0-only AND", "GPL-3.0-only AND MIT AND UNKNOWN", "strong"),
            ("MIT", "MIT OR (GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN", "strong"),
            ("MIT", "MIT) OR (AGPL-3.0-only", "AGPL-3.0-only AND MIT AND UNKNOWN", "network"),
            ("MPL-2.0", "(GPL-2.0-only", "GPL-2.0-only AND UNKNOWN", "strong"),
        ],
    )
    def test_malformed_expression_naming_a_violation_is_a_violation(
        self, project, raw, judged_as, risk
    ):
        result = self._check(project, raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        risk_level, label = {
            "strong": (
                RiskLevel.STRONG_COPYLEFT,
                "strong copyleft license — derivative works must be released under the "
                "same (or a compatible) license",
            ),
            "network": (
                RiskLevel.NETWORK_COPYLEFT,
                "network copyleft license — copyleft extends to network use (SaaS)",
            ),
        }[risk]
        assert result.risk_level == risk_level
        assert result.reason == (
            f"dep declares '{raw}', which is not a well-formed license expression and is "
            f"judged as every license it names applying together — dep uses {judged_as} "
            f"({label}), which is incompatible with your {project} project license"
        )
        # The dependency still reports the license as it was detected.
        assert result.license_info.license_id == "UNKNOWN"
        assert result.license_info.license_raw == raw

    def test_pair_level_violation_in_a_malformed_expression_is_a_violation(self):
        result = self._check("GPL-3.0-only", "GPL-2.0-only AND OR GPL-3.0-only")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "is not a well-formed license expression" in result.reason
        assert "GPL-2.0-only code cannot be combined into a GPL-3.0-only work" in result.reason
        apache = self._check("GPL-2.0-only", "(Apache-2.0 WITH Swift-exception OR MIT")
        assert apache.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "GPLv2-incompatible" in apache.reason
        # An exception that lifts the conflict leaves nothing to report.
        waived = self._check("GPL-2.0-only", "(Apache-2.0 WITH LLVM-exception OR MIT")
        assert waived.verdict == CompatibilityVerdict.UNKNOWN

    def test_dev_dependency_with_a_malformed_expression_stays_unknown(self):
        # The violation is downgraded for a dev dependency, and the operand
        # that could not be read then routes it to review.
        result = self._check("MIT", "MIT AND GPL-3.0-only AND", group=DependencyGroup.DEV)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert result.reason == (
            "dep declares 'MIT AND GPL-3.0-only AND' which did not resolve to a recognized "
            "license — manual review required"
        )

    def test_long_malformed_expression_is_truncated_in_the_reason(self):
        raw = " AND ".join(["GPL-3.0-only", "MIT", "ISC", "Zlib", "0BSD", "BSD-2-Clause"]) * 2
        raw += " AND"
        assert 80 < len(raw) <= 200
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert f"declares '{raw[:79]}…', which is not" in result.reason

    def test_review_of_a_malformed_expression_is_judged_as_written(self):
        li = _make_license_info("UNKNOWN", name="dep")
        li.license_raw = "MIT OR GPL-3.0-only AND"
        li.reviewed_license_id = "GPL-3.0-only OR MIT"
        assert check_compatibility("MIT", li).verdict == CompatibilityVerdict.COMPATIBLE

    def test_unknown_license_without_a_declared_string_is_unchanged(self):
        li = _make_license_info("UNKNOWN", name="dep")
        li.license_raw = None  # type: ignore[assignment]
        result = check_compatibility("MIT", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.reason == "dep has no license information — manual review required"

    def test_completed_expression_is_the_control(self):
        # The same strings with the missing operand supplied classify normally.
        completed = self._check("MIT", "MIT OR GPL-3.0-only AND Apache-2.0")
        assert completed.verdict == CompatibilityVerdict.COMPATIBLE
        unelectable = self._check("MIT", "GPL-3.0-only AND Apache-2.0")
        assert unelectable.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_unknown_leaf_in_a_well_formed_or_stays_electable(self):
        result = self._check("MIT", "MIT OR CustomLicense")
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "license_id", ["GPL-3.0-only AND UNKNOWN", "GPL-3.0-only AND CustomLicense"]
    )
    def test_violation_beside_an_unknown_operand_stays_a_violation(self, license_id):
        # The well-formed counterpart of the malformed strings above.
        for project in ("MIT", "Apache-2.0", "MPL-2.0", "Proprietary"):
            result = check_compatibility(project, _make_license_info(license_id, name="dep"))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            assert result.risk_level == RiskLevel.STRONG_COPYLEFT
        # No operand is a violation under a GPL project, so the unknown one
        # decides.
        result = check_compatibility("GPL-3.0-only", _make_license_info(license_id, name="dep"))
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_project_license_with_a_dangling_operator_is_unknown(self):
        assert analyze("MIT OR AND", []).project_license == "UNKNOWN"
        result = check_compatibility("MIT OR AND", _make_license_info("MIT"))
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    @pytest.mark.parametrize("raw", ["MIT GPL-3.0-only", "GPL-3.0-only MIT", "GPL-3.0 MIT Zlib"])
    def test_license_ids_with_no_operator_between_them_all_apply(self, raw):
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.STRONG_COPYLEFT
        assert result.reason.startswith(
            f"dep declares '{raw}', which is not a well-formed license expression and is "
            "judged as every license it names applying together — dep uses GPL-3.0-only AND MIT "
        )
        assert result.license_info.license_id == "UNKNOWN"
        # No license it names is a violation under a GPL project.
        assert self._check("GPL-3.0-only", raw).verdict == CompatibilityVerdict.UNKNOWN

    @pytest.mark.parametrize(
        "raw",
        [
            "MIT Apache-2.0",
            # Another word beside the license: the string is not read.
            "Dual GPL-3.0-only",
            "GPL-3.0-only license terms",
            "GPL-3.0-only CustomLicense",
            "GPL-3.0-only & MIT",
            "GPL-3.0-only + MIT",
        ],
    )
    def test_string_with_no_operator_and_no_violation_named_stays_unknown(self, raw):
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.reason == (
            f"dep declares '{raw}' which did not resolve to a recognized license — "
            "manual review required"
        )


class TestOperandThatDidNotResolve:
    """A license string that splits at its ``AND`` operators into operands,
    not all of them licenses, is a violation when an operand that is a
    license is one: it binds whatever the rest says. A string with a choice
    at its top level is not read this way. Anything short of a violation
    keeps the verdict and the reason the string had, and the license it is
    reported under never changes."""

    _PLAIN_UNKNOWN = (
        "dep declares '{}' which did not resolve to a recognized license — manual review required"
    )
    _PROPRIETARY = (
        "dep uses a proprietary license — custom commercial terms cannot be "
        "auto-classified; read the actual license and confirm permitted use"
    )

    @staticmethod
    def _check(project: str, raw: str, group: DependencyGroup = DependencyGroup.PROD):
        li = _make_license_info(normalize_license(raw), name="dep", group=group)
        li.license_raw = raw
        return check_compatibility(project, li)

    @pytest.mark.parametrize(
        "raw, judged_as, reported",
        [
            ("GPL-3.0-only AND Some Custom Terms", "GPL-3.0-only AND UNKNOWN", "UNKNOWN"),
            ("Some Custom Terms AND GPL-3.0-only", "GPL-3.0-only AND UNKNOWN", "UNKNOWN"),
            # An operand that is a license by its name, beside one that is not.
            (
                "GPL-3.0-only AND MIT license AND Some Custom Terms",
                "GPL-3.0-only AND MIT AND UNKNOWN",
                "UNKNOWN",
            ),
            # A pointer to a bundled file.
            (
                "SEE LICENSE IN LICENSE.txt AND GPL-3.0-only",
                "GPL-3.0-only AND UNKNOWN",
                "Proprietary",
            ),
            (
                "see license in LICENSE.txt and GPL-3.0-only",
                "GPL-3.0-only AND UNKNOWN",
                "Proprietary",
            ),
            # A wording that says proprietary, as an operand.
            ("GPL-3.0-only AND Commercial License", "GPL-3.0-only AND UNKNOWN", "UNKNOWN"),
            ("GPL-3.0-only and Commercial License", "GPL-3.0-only AND UNKNOWN", "Proprietary"),
            ("GPL-3.0-only and proprietary", "GPL-3.0-only AND UNKNOWN", "Proprietary"),
            # A group that holds a choice is one operand that is not a
            # license: the license beside it binds all the same.
            (
                "GPL-3.0-only AND (MIT OR Some Custom Terms)",
                "GPL-3.0-only AND UNKNOWN",
                "UNKNOWN",
            ),
            (
                "(GPL-3.0-only AND Some Custom Terms) AND MIT",
                "GPL-3.0-only AND MIT AND UNKNOWN",
                "UNKNOWN",
            ),
        ],
    )
    def test_violating_operand_makes_the_dependency_a_violation(self, raw, judged_as, reported):
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.STRONG_COPYLEFT
        assert result.reason == (
            f"dep declares '{raw}', which is not a well-formed license expression and is "
            f"judged by its operands, with UNKNOWN for each one that is not a license — "
            f"dep uses {judged_as} (strong copyleft license — derivative works must be "
            "released under the same (or a compatible) license), which is incompatible with "
            "your MIT project license"
        )
        # The dependency still reports the license as it was detected.
        assert result.license_info.license_id == reported
        assert result.license_info.license_raw == raw

    @pytest.mark.parametrize(
        "raw, reported",
        [
            ("GPL-3.0-only AND MIT license", "GPL-3.0-only AND MIT"),
            ("GPL-3.0-only AND SEE LICENSE IN LICENSE.txt", "GPL-3.0-only AND Proprietary"),
        ],
    )
    def test_operands_that_all_normalize_make_an_expression(self, raw, reported):
        # Nothing in it is unread, so the string is not judged by its operands
        # but as the expression it is.
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.license_info.license_id == reported
        assert result.reason.startswith(f"dep uses {reported} (strong copyleft license")

    def test_network_copyleft_operand_keeps_its_class(self):
        result = self._check("Apache-2.0", "AGPL-3.0-only AND Some Custom Terms")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.NETWORK_COPYLEFT
        assert "dep uses AGPL-3.0-only AND UNKNOWN (network copyleft license" in result.reason

    def test_one_word_operand_is_the_control(self):
        # An unrecognized operand of one word is a well-formed expression,
        # and was a violation all along.
        result = self._check("MIT", "GPL-3.0-only AND CustomLicense")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.license_info.license_id == "CustomLicense AND GPL-3.0-only"

    @pytest.mark.parametrize(
        "project, raw",
        [
            # No operand is a violation.
            ("MIT", "MIT AND Some Custom Terms"),
            ("MIT", "LGPL-3.0-only AND Some Custom Terms"),
            ("MIT", "Some Custom Terms AND Other Custom Terms"),
            ("GPL-3.0-only", "GPL-3.0-only AND Some Custom Terms"),
            ("GPL-3.0-only", "AGPL-3.0-only AND Some Custom Terms"),
            # A license next to a ``WITH`` nobody can read is not named.
            ("MIT", "GPL-3.0-only WITH Some Custom Exception AND MIT"),
        ],
    )
    def test_string_without_a_violating_operand_stays_unknown(self, project, raw):
        assert normalize_license(raw) == "UNKNOWN"
        result = self._check(project, raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert result.reason == self._PLAIN_UNKNOWN.format(raw)

    @pytest.mark.parametrize(
        "raw",
        [
            # The text that cannot be read may be a license the project could
            # have chosen, so the violating choice beside it is not definite.
            "GPL-3.0-only OR Some Custom Terms",
            "Some Custom Terms OR GPL-3.0-only",
            "GPL-2.0 or BSD (dual licensed)",
            "BSD or GPL-2.0 (dual licensed)",
            "Some Custom Terms or GPLv3 or later",
            # A choice at the top level, whatever its arms hold.
            "MIT OR Some Custom Terms",
            "MIT OR GPL-3.0-only AND Some Custom Terms",
            "GPL-3.0-only AND Some Custom Terms OR AGPL-3.0-only",
            "(GPL-3.0-only AND Some Custom Terms) OR GPL-2.0-only",
            "(GPL-3.0-only OR Some Custom Terms)",
        ],
    )
    def test_string_with_a_choice_at_its_top_level_is_not_read(self, raw):
        assert normalize_license(raw) == "UNKNOWN"
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert result.reason == self._PLAIN_UNKNOWN.format(raw)

    @pytest.mark.parametrize(
        "raw, license_id",
        [
            # A later-version clause is part of the license, not a choice.
            ("GPLv3 or later", "GPL-3.0-or-later"),
            ("GPL-3.0-only or commercial license", "GPL-3.0-only OR Proprietary"),
            ("AGPL-3.0 or commercial", "AGPL-3.0-only OR Proprietary"),
            ("AGPL-3.0 or proprietary", "AGPL-3.0-only OR Proprietary"),
            ("AGPL-3.0-only; Proprietary", "AGPL-3.0-only OR Proprietary"),
            ("AGPL-3.0-only, Proprietary", "AGPL-3.0-only OR Proprietary"),
            ("see license in LICENSE.txt or GPL-3.0-only", "GPL-3.0-only OR Proprietary"),
        ],
    )
    def test_custom_license_as_the_other_choice_is_read_as_the_operator_reads(
        self, raw, license_id
    ):
        # The custom license is never the one taken, however the choice is
        # written: ``AGPL-3.0 OR Commercial`` is the control.
        assert normalize_license(raw) == license_id
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert self._check("MIT", "AGPL-3.0 OR Commercial").verdict == result.verdict

    def test_well_formed_choice_with_a_one_word_operand_is_the_control(self):
        # An unrecognized choice of one word is a well-formed expression: it
        # is never the one taken, and the rule for it is not this one.
        result = self._check("MIT", "GPL-3.0-only OR CustomLicense")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.license_info.license_id == "CustomLicense OR GPL-3.0-only"

    @pytest.mark.parametrize(
        "raw",
        [
            "MIT/Apache-2.0 and GPL-3.0-only",
            "MIT, Apache-2.0 or GPL-3.0-only",
            "GPL-3.0-only AND Some Custom Terms, MIT",
        ],
    )
    def test_list_separator_beside_an_operator_leaves_the_string_unread(self, raw):
        # Whether the separator or the operator binds tighter is not known,
        # and under one of the two readings MIT is a choice of its own.
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.reason == self._PLAIN_UNKNOWN.format(raw)

    @pytest.mark.parametrize(
        "raw, reported",
        [
            # Sentences with "and" / "or" in which no operand is a license.
            ("Free for personal and commercial use", "Proprietary"),
            ("See the LICENSE and NOTICE files", "UNKNOWN"),
            ("This software uses the GPL and may be redistributed", "UNKNOWN"),
            ("Licensed under the GPL-3.0-only or any later version", "UNKNOWN"),
            ("you can redistribute it and/or modify it under the GPL-3.0-only", "UNKNOWN"),
            ("Proprietary and confidential", "Proprietary"),
            # An operand is a license the project can take.
            ("MIT or similar permissive terms", "UNKNOWN"),
            ("BSD and other open source terms", "UNKNOWN"),
            ("Dual licensed under MIT or commercial terms", "Proprietary"),
        ],
    )
    def test_prose_that_names_no_violating_license_as_an_operand_is_unchanged(self, raw, reported):
        assert normalize_license(raw) == reported
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert result.reason == (
            self._PROPRIETARY if reported == "Proprietary" else self._PLAIN_UNKNOWN.format(raw)
        )

    @pytest.mark.parametrize(
        "raw, judged_as",
        [
            ("GPL-3.0-only and see the LICENSE file for details", "GPL-3.0-only AND UNKNOWN"),
            ("Dual MIT and GPL", "GPL AND UNKNOWN"),
            (
                "This software is licensed under the GPL and may be redistributed",
                "GPL AND UNKNOWN",
            ),
        ],
    )
    def test_prose_with_a_violating_license_as_a_whole_operand_is_a_violation(self, raw, judged_as):
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert (
            "judged by its operands, with UNKNOWN for each one that is not a license — "
            f"dep uses {judged_as}"
        ) in result.reason
        assert result.license_info.license_id == "UNKNOWN"

    def test_pair_level_violation_of_an_operand_is_a_violation(self):
        result = self._check("GPL-2.0-only", "Apache-2.0 AND Some Custom Terms")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "judged by its operands" in result.reason
        assert "GPLv2-incompatible" in result.reason
        # An exception that lifts the conflict leaves nothing to report.
        waived = self._check("GPL-2.0-only", "Apache-2.0 WITH LLVM-exception AND Some Custom Terms")
        assert waived.verdict == CompatibilityVerdict.UNKNOWN

    def test_value_with_no_operator_keeps_its_reading(self):
        # A declared value that says proprietary, and a pointer to a bundled
        # file, are ``Proprietary`` as before.
        for raw in ("Commercial License", "Internal use only", "SEE LICENSE IN LICENSE.txt"):
            result = self._check("MIT", raw)
            assert result.license_info.license_id == "Proprietary", raw
            assert result.verdict == CompatibilityVerdict.UNKNOWN
            assert result.reason == self._PROPRIETARY

    def test_dev_dependency_keeps_the_verdict_it_had(self):
        # The violation is downgraded for a dev dependency, which leaves the
        # string short of one.
        unknown = self._check(
            "MIT", "GPL-3.0-only AND Some Custom Terms", group=DependencyGroup.DEV
        )
        assert unknown.verdict == CompatibilityVerdict.UNKNOWN
        assert unknown.reason == self._PLAIN_UNKNOWN.format("GPL-3.0-only AND Some Custom Terms")
        proprietary = self._check(
            "MIT", "SEE LICENSE IN LICENSE.txt AND GPL-3.0-only", group=DependencyGroup.DEV
        )
        assert proprietary.verdict == CompatibilityVerdict.WARNING
        assert proprietary.reason.startswith(self._PROPRIETARY)

    def test_reviewed_license_is_judged_as_written(self):
        li = _make_license_info("UNKNOWN", name="dep")
        li.license_raw = "GPL-3.0-only AND Some Custom Terms"
        li.reviewed_license_id = "MIT"
        assert check_compatibility("MIT", li).verdict == CompatibilityVerdict.COMPATIBLE
        swallowed = _make_license_info("Proprietary", name="dep")
        swallowed.license_raw = "SEE LICENSE IN LICENSE.txt AND GPL-3.0-only"
        swallowed.reviewed_license_id = "Proprietary"
        result = check_compatibility("MIT", swallowed)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.reason == self._PROPRIETARY

    def test_string_longer_than_an_expression_is_not_read(self):
        raw = "GPL-3.0-only AND " + "Some Custom Terms " * 12
        assert len(raw.strip()) > 200
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_long_string_is_truncated_in_the_reason(self):
        raw = "GPL-3.0-only AND " + "Some Custom Terms " * 5
        assert 80 < len(raw.strip()) <= 200
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert f"declares '{raw.strip()[:79]}…', which is not" in result.reason


class TestListWithAnUnrecognizedEntry:
    """A comma- or slash-separated list with an entry that is not a
    recognized license reports ``UNKNOWN`` as its license, and is judged
    under both readings with that entry as an unresolved operand: a
    violation when both readings are one, unknown otherwise."""

    _STRONG = (
        "strong copyleft license — derivative works must be released under the same "
        "(or a compatible) license"
    )

    @staticmethod
    def _check(project: str, raw: str, group: DependencyGroup = DependencyGroup.PROD):
        li = _make_license_info(normalize_license(raw), name="dep", group=group)
        li.license_raw = raw
        return check_compatibility(project, li)

    @staticmethod
    def _prefix(raw: str) -> str:
        return (
            f"dep declares '{raw}', a license list with an entry that did not resolve to a "
            "recognized license; it is a violation whether its entries are alternatives or "
            "all apply — "
        )

    @pytest.mark.parametrize(
        "raw, choice",
        [
            ("GPL-3.0-only, acme internal license", "GPL-3.0-only OR UNKNOWN"),
            ("acme internal license, GPL-3.0-only", "GPL-3.0-only OR UNKNOWN"),
            ("GPL-3.0-only / acme internal license", "GPL-3.0-only OR UNKNOWN"),
            ("GNU General Public License v3, acme internal license", "GPL-3.0-only OR UNKNOWN"),
            ("GPL-3.0-only, acme internal license, other house terms", "GPL-3.0-only OR UNKNOWN"),
            # Every recognized entry is a violation.
            (
                "GPL-3.0-only, GPL-2.0-only, acme internal license",
                "GPL-2.0-only OR GPL-3.0-only OR UNKNOWN",
            ),
        ],
    )
    def test_list_whose_recognized_entries_are_violations_is_a_violation(self, raw, choice):
        for project in ("MIT", "Apache-2.0", "MPL-2.0", "Proprietary"):
            result = self._check(project, raw)
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            assert result.risk_level == RiskLevel.STRONG_COPYLEFT
            assert result.reason == self._prefix(raw) + (
                f"dep uses {choice} ({self._STRONG}), which is incompatible with your "
                f"{project} project license"
            )
            # The dependency still reports the license as it was detected.
            assert result.license_info.license_id == "UNKNOWN"
            assert result.license_info.license_raw == raw
            assert result.license_info.all_apply_license_id == ""

    @pytest.mark.parametrize(
        "project, raw",
        [
            # The readings differ: a recognized entry can be taken as a
            # choice, and the unrecognized one binds when all apply.
            ("MIT", "MIT, acme internal license"),
            ("MIT", "MIT / foobar"),
            ("MIT", "GPL-3.0-only, MIT, acme internal license"),
            ("MIT", "LGPL-2.1-only, acme internal license"),
            ("GPL-3.0-only", "GPL-3.0-only, acme internal license"),
            ("GPL-3.0-only", "AGPL-3.0-only, acme internal license"),
            # Both readings are unknown.
            ("MIT", "SSPL-1.0, acme internal license"),
            ("MIT", "see docs, acme internal license"),
            # No entry is recognized.
            ("MIT", "acme internal license, other house terms"),
        ],
    )
    def test_list_without_a_violation_under_both_readings_is_unknown(self, project, raw):
        result = self._check(project, raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN
        assert result.reason == (
            f"dep declares '{raw}' which did not resolve to a recognized license — "
            "manual review required"
        )

    def test_pair_level_violation_of_a_recognized_entry_is_a_violation(self):
        raw = "Apache-2.0, acme internal license"
        assert self._check("MIT", raw).verdict == CompatibilityVerdict.UNKNOWN
        result = self._check("GPL-2.0-only", raw)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.reason == self._prefix(raw) + (
            "dep uses Apache-2.0 OR UNKNOWN — the FSF documents Apache-2.0 as "
            "GPLv2-incompatible (patent-termination and indemnification terms), and a "
            "GPL-2.0-only project cannot upgrade to GPLv3 to resolve it"
        )
        weak = self._check("GPL-3.0-only", "EPL-1.0, acme internal license")
        assert weak.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert weak.risk_level == RiskLevel.WEAK_COPYLEFT

    @pytest.mark.parametrize(
        "raw",
        [
            # A list inside a list, and a separator beside a connector.
            "MIT, Apache-2.0/GPL-3.0-only",
            "GPL-3.0-only/acme terms, more",
            "GPL-3.0-only, acme terms and conditions",
            # A URL is never a list.
            "https://example.com/GPL-3.0-only, acme terms",
        ],
    )
    def test_string_that_is_not_a_list_stays_unknown(self, raw):
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "did not resolve to a recognized license" in result.reason

    def test_dev_dependency_stays_unknown(self):
        # As a choice the violation is downgraded to a warning; with every
        # entry applying the unrecognized one sends it to review.
        result = self._check(
            "MIT", "GPL-3.0-only, acme internal license", group=DependencyGroup.DEV
        )
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.risk_level == RiskLevel.UNKNOWN

    def test_reviewed_license_is_judged_as_written(self):
        li = _make_license_info("UNKNOWN", name="dep")
        li.license_raw = "GPL-3.0-only, acme internal license"
        li.reviewed_license_id = "MIT"
        assert check_compatibility("MIT", li).verdict == CompatibilityVerdict.COMPATIBLE

    def test_recognized_list_is_the_control(self):
        # With every entry recognized the list is a license, judged under
        # both readings as before.
        choice = self._check("MIT", "MIT, GPL-3.0-only")
        assert choice.license_info.license_id == "GPL-3.0-only OR MIT"
        assert choice.verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize("separator", [", ", "/", " / "])
    def test_list_of_any_length_is_judged_once(self, separator):
        # Joined with ``AND``, the entries are longer than one declared
        # expression may be.
        permissive = ["0BSD", "AFL-3.0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0"]
        permissive += ["CC0-1.0", "CC-BY-4.0", "ISC", "MIT", "NCSA", "OFL-1.1", "PostgreSQL"]
        permissive += ["PSF-2.0", "Unlicense", "Zlib", "MPL-2.0"]
        raw = separator.join([*permissive, "acme terms"])
        assert len(" AND ".join(permissive)) > 200
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "did not resolve to a recognized license" in result.reason
        # A violation in a list as long is still one.
        copyleft = ["AGPL-3.0-only", "AGPL-3.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later"]
        copyleft += ["GPL-3.0-only", "GPL-3.0-or-later", "OSL-1.0", "OSL-2.0", "OSL-2.1", "OSL-3.0"]
        copyleft += ["RPL-1.1", "RPL-1.5", "EUPL-1.0", "EUPL-1.1"]
        assert len(" AND ".join(copyleft)) > 200
        violation = self._check("MIT", separator.join([*copyleft, "acme terms"]))
        assert violation.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_short_list_whose_entries_are_names_of_several_licenses(self):
        # Under 70 characters as declared, and over 200 once each name is
        # written as the licenses it stands for.
        raw = "gpl, lgpl, agpl, mpl, epl, cddl+gpl, apache, bsd, psf, zpl, cc0, x y"
        result = self._check("MIT", raw)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.license_info.license_id == "UNKNOWN"

    @pytest.mark.parametrize(
        "declared, extra_args, exit_code, verdict, risk",
        [
            ("GPL-3.0-only, acme internal license", [], 1, "incompatible", "strong-copyleft"),
            (
                "AGPL-3.0-only, Acme EULA, house terms",
                ["--no-strict"],
                1,
                "incompatible",
                "network-copyleft",
            ),
            (
                "GPL-3.0-only, acme internal license",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            ("MIT, acme internal license", [], 1, "unknown", "unknown"),
            ("MIT, acme internal license", ["--no-strict"], 0, "unknown", "unknown"),
        ],
    )
    @respx.mock
    def test_check_exit_code(self, tmp_path, declared, extra_args, exit_code, verdict, risk):
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "license": "MIT", "dependencies": {"some-lib": "1.0.0"}})
        )
        respx.get("https://registry.npmjs.org/some-lib/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": "1.0.0", "license": declared})
        )

        result = CliRunner().invoke(
            main, ["check", "--path", str(tmp_path), "-f", "json", *extra_args]
        )
        assert result.exit_code == exit_code
        dependency = json.loads(result.output[result.output.index("{") :])["dependencies"][0]
        assert dependency["license"] == "UNKNOWN"
        assert dependency["license_raw"] == declared
        assert dependency["verdict"] == verdict
        assert dependency["risk"] == risk


class TestSourceAvailableProjectLicense:
    """When the *project's own* license is source-available (BUSL-1.1,
    SSPL-1.0, Elastic-2.0, ...) it should behave like a permissive license
    for compatibility-matrix purposes: the project's restrictive choice
    constrains downstream USE of the project, not what deps the project
    consumes. Without this rule, every dep ends up UNKNOWN with a reason like
    ``<dep> uses <license> — could not determine compatibility with BUSL-1.1`` — a project
    with thousands of correctly-licensed deps reports zero useful signal."""

    def _li(self, dep_license: str, name: str = "dep") -> LicenseInfo:
        return LicenseInfo(
            dependency=Dependency(
                name=name,
                version_constraint="",
                ecosystem=Ecosystem.NPM,
                group=DependencyGroup.PROD,
            ),
            license_id=dep_license,
            license_raw=dep_license,
        )

    def test_busl_project_with_permissive_deps_compatible(self):
        # The common case: BUSL-1.1 project consuming permissive deps
        # (Apache-2.0 / MIT / BSD). All should be COMPATIBLE.
        for dep_license in ("MIT", "Apache-2.0", "BSD-3-Clause", "ISC"):
            r = check_compatibility("BUSL-1.1", self._li(dep_license))
            assert r.verdict == CompatibilityVerdict.COMPATIBLE, (
                f"BUSL-1.1 project + {dep_license} dep should be COMPATIBLE, "
                f"got {r.verdict.value}: {r.reason}"
            )

    def test_busl_project_with_strong_copyleft_incompatible(self):
        # BUSL-1.1 project still can't safely incorporate GPL deps — same
        # rule as a permissive project. The project's distinct license
        # would be eclipsed by the GPL dep's viral terms.
        r = check_compatibility("BUSL-1.1", self._li("GPL-3.0-only"))
        assert r.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_other_source_available_project_licenses(self):
        # Same compatibility rule applies to the rest of the source-available
        # family — SSPL, Elastic, FSL, Parity, PolyForm. Includes FSL variants
        # that an earlier enumerated-set version of the project-side check
        # missed; prefix matching covers all version/license suffixes.
        for project_license in (
            "SSPL-1.0",
            "Elastic-2.0",
            "FSL-1.1-MIT",
            "FSL-1.1-ALv2",
            "FSL-1.0-Apache-2.0",
            "FSL-1.0-MIT",
            "FSL-1.1-Apache-2.0",
            "Parity-7.0.0",
            "PolyForm-Noncommercial-1.0.0",
            "PolyForm-Small-Business-1.0.0",
        ):
            r = check_compatibility(project_license, self._li("MIT"))
            assert r.verdict == CompatibilityVerdict.COMPATIBLE, (
                f"{project_license} project + MIT dep should be COMPATIBLE, got {r.verdict.value}"
            )

    def test_source_available_on_dep_side_still_unknown(self):
        # The override only applies project-side. A BUSL-1.1 DEPENDENCY in
        # an MIT project still warrants manual review — its commercial-use
        # restrictions apply to the consumer (us).
        r = check_compatibility("MIT", self._li("BUSL-1.1", name="some-busl-dep"))
        assert r.verdict == CompatibilityVerdict.UNKNOWN


class TestEcosystemAgnosticVerdicts:
    """Verdicts must depend only on (project_license, dep_license), never on
    the dep's ecosystem. An AGPL npm dep in an MIT Python project must be
    flagged identically to an AGPL Python dep; a GPL Rust dep in an MIT npm
    project must be flagged identically to a GPL npm dep. This invariant is
    load-bearing for polyglot projects (e.g. Python wheels with bundled JS,
    desktop apps mixing Rust+TS) where ecosystem-skipping would silently hide
    real copyleft contamination."""

    def _li(self, license_id: str, name: str, ecosystem: Ecosystem) -> LicenseInfo:
        return LicenseInfo(
            dependency=Dependency(
                name=name, version_constraint="", ecosystem=ecosystem, group=DependencyGroup.PROD
            ),
            license_id=license_id,
            license_raw=license_id,
        )

    def test_agpl_dep_is_violation_against_mit_regardless_of_ecosystem(self):
        py_dep = self._li("AGPL-3.0-only", "py-agpl", Ecosystem.PYTHON)
        npm_dep = self._li("AGPL-3.0-only", "npm-agpl", Ecosystem.NPM)
        rust_dep = self._li("AGPL-3.0-only", "rust-agpl", Ecosystem.RUST)
        for li in (py_dep, npm_dep, rust_dep):
            result = check_compatibility("MIT", li)
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, (
                f"AGPL dep from {li.dependency.ecosystem.value} must be incompatible with MIT"
            )

    def test_gpl_dep_is_violation_against_apache_regardless_of_ecosystem(self):
        for ecosystem in (Ecosystem.PYTHON, Ecosystem.NPM, Ecosystem.RUST):
            li = self._li("GPL-3.0-only", f"{ecosystem.value}-gpl", ecosystem)
            result = check_compatibility("Apache-2.0", li)
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_lgpl_dep_is_warning_regardless_of_ecosystem(self):
        for ecosystem in (Ecosystem.PYTHON, Ecosystem.NPM, Ecosystem.RUST):
            li = self._li("LGPL-3.0-only", f"{ecosystem.value}-lgpl", ecosystem)
            result = check_compatibility("MIT", li)
            assert result.verdict == CompatibilityVerdict.WARNING

    def test_permissive_dep_is_compatible_regardless_of_ecosystem(self):
        for ecosystem in (Ecosystem.PYTHON, Ecosystem.NPM, Ecosystem.RUST):
            li = self._li("MIT", f"{ecosystem.value}-mit", ecosystem)
            result = check_compatibility("Apache-2.0", li)
            assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_polyglot_mixed_tree_violations_aggregate_uniformly(self):
        # Project is MIT (Python); deps come from all three ecosystems; one
        # AGPL npm dep, one GPL Rust dep, one MIT Python dep. The aggregate
        # report must surface both violations, not just the Python-side ones.
        lis = [
            self._li("MIT", "py-ok", Ecosystem.PYTHON),
            self._li("AGPL-3.0-only", "npm-agpl", Ecosystem.NPM),
            self._li("GPL-3.0-only", "rust-gpl", Ecosystem.RUST),
        ]
        report = analyze("MIT", lis)
        violator_names = {r.license_info.dependency.name for r in report.violations}
        assert violator_names == {"npm-agpl", "rust-gpl"}


class TestAnalyze:
    def test_full_analysis(self):
        lis = [
            _make_license_info("MIT", name="requests"),
            _make_license_info("Apache-2.0", name="httpx"),
            _make_license_info("GPL-3.0-only", name="gpl-lib"),
            _make_license_info("UNKNOWN", name="mystery"),
        ]
        report = analyze("MIT", lis)
        assert report.project_license == "MIT"
        assert len(report.results) == 4
        assert len(report.ok) == 2
        assert len(report.violations) == 1
        assert len(report.unknown) == 1

    def test_reviewed_unknown_not_counted_as_unknown(self):
        reviewed = _make_license_info("UNKNOWN", name="mystery")
        reviewed.reviewed_license_id = "MIT"
        report = analyze("MIT", [reviewed])
        assert len(report.unknown) == 0
        assert len(report.reviewed) == 1

    def test_empty_analysis(self):
        report = analyze("MIT", [])
        assert len(report.results) == 0
        assert report.ok == []

    def test_project_license_is_normalized_at_storage(self):
        # Raw publisher strings ("Apache Software License", PSF classifier
        # forms) must round-trip into the canonical SPDX ID on the report.
        # Some real-world pyproject.toml files declare the classifier form
        # rather than the canonical SPDX ID, and we must normalize at ingest.
        report = analyze("Apache Software License", [])
        assert report.project_license == "Apache-2.0"

        report = analyze("MIT License", [])
        assert report.project_license == "MIT"

        report = analyze("Python Software Foundation License", [])
        assert report.project_license == "PSF-2.0"


class TestPairLevelOverrides:
    """Specific (project, dep) pairs the coarse matrix lands in a too-soft cell for."""

    @pytest.mark.parametrize(
        "project, dep, listed_dep",
        [
            ("GPL-2.0-only", "GPL-3", "GPL-3.0-only"),
            ("GPL-2.0-only", "GPL-v3", "GPL-3.0-only"),
            ("GPL-2.0-only", "GPL-3-or-later", "GPL-3.0-or-later"),
            ("GPL-2.0-only", "LGPL-3", "LGPL-3.0-only"),
            ("GPL-2.0-only", "AGPL-3", "AGPL-3.0-only"),
            ("GPL-2.0-only", "EPL-1", "EPL-1.0"),
            ("GPL-3.0-only", "GPL-2", "GPL-2.0-only"),
            ("GPL-3.0-only", "GPL, version 2", "GPL-2.0-only"),
            ("GPL-3.0-only", "CDDL-1", "CDDL-1.0"),
            ("GPL-3.0-only", "MIT AND GPL-2", "GPL-2.0-only AND MIT"),
        ],
    )
    def test_abbreviated_family_name_has_the_pair_rules_of_its_license(
        self, project, dep, listed_dep
    ):
        expected = check_compatibility(project, _make_license_info(listed_dep))
        assert expected.verdict == CompatibilityVerdict.INCOMPATIBLE
        result = check_compatibility(project, _make_license_info(normalize_license(dep)))
        assert (result.verdict, result.reason) == (expected.verdict, expected.reason)
        # The project side, against a license that conflicts with it.
        for conflicting in ("Apache-2.0", "GPL-3.0-only", "EPL-1.0"):
            result = check_compatibility("GPL-2", _make_license_info(conflicting))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    @pytest.mark.parametrize("license_id", ["GPL-4", "GPL-Custom", "AGPL-9", "EPL-7", "GPL-3.0.0"])
    def test_family_name_no_pair_rule_knows_is_never_compatible(self, license_id):
        for project in ("GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "MPL-2.0"):
            for dep in (license_id, f"MIT AND {license_id}", f"{license_id} OR SomeCustomLicense"):
                verdict = check_compatibility(project, _make_license_info(dep)).verdict
                assert verdict in (
                    CompatibilityVerdict.UNKNOWN,
                    CompatibilityVerdict.INCOMPATIBLE,
                ), (project, dep)
        # An arm that is a license is still a choice the project has.
        choice = check_compatibility("GPL-3.0-only", _make_license_info(f"{license_id} OR MIT"))
        assert choice.verdict == CompatibilityVerdict.COMPATIBLE
        # As the project license it gives no row to judge against.
        assert not is_recognised_project_license(license_id)
        assert not is_recognised_project_license(f"MIT AND {license_id}")
        result = check_compatibility(license_id, _make_license_info("GPL-3.0-only"))
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_unlisted_strong_copyleft_name_stays_a_violation(self):
        for dep in ("GPL-4", "MIT AND GPL-Custom"):
            result = check_compatibility("MIT", _make_license_info(dep))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_apache2_dep_in_gplv2_only_project_is_violation(self):
        li = _make_license_info("Apache-2.0")
        result = check_compatibility("GPL-2.0-only", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        # risk_level stays dep-intrinsic: the dep itself is permissive; the
        # conflict is pair-specific and lives in the verdict + reason.
        assert result.risk_level == RiskLevel.PERMISSIVE
        assert "GPLv2-incompatible" in result.reason

    def test_gplv3_family_dep_in_gplv2_only_project_is_violation(self):
        for dep_id in (
            "GPL-3.0-only",
            "GPL-3.0-or-later",
            "LGPL-3.0-only",
            "LGPL-3.0-or-later",
            "AGPL-3.0-only",
            "AGPL-3.0-or-later",
        ):
            result = check_compatibility("GPL-2.0-only", _make_license_info(dep_id))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, dep_id

    def test_gplv2_only_dep_in_gplv3_family_project_is_violation(self):
        for project in ("GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later"):
            result = check_compatibility(project, _make_license_info("GPL-2.0-only"))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            assert "upgrade clause" in result.reason

    @pytest.mark.parametrize(
        "project",
        [
            "GPL-2.0-only",
            "GPL-2.0-or-later",
            "GPL-3.0-only",
            "GPL-3.0-or-later",
            "AGPL-3.0-only",
            "AGPL-3.0-or-later",
        ],
    )
    def test_gplv1_only_dep_in_a_later_gpl_project_is_violation(self, project):
        result = check_compatibility(project, _make_license_info("GPL-1.0-only"))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "upgrade clause" in result.reason
        result = check_compatibility(project, _make_license_info("GPL-1.0-or-later"))
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "raw, project, verdict",
        [
            ("GPL (< 3)", "GPL-2.0-only", CompatibilityVerdict.COMPATIBLE),
            ("GPL (< 3)", "GPL-3.0-only", CompatibilityVerdict.INCOMPATIBLE),
            ("GPL (!= 3)", "GPL-3.0-or-later", CompatibilityVerdict.INCOMPATIBLE),
            ("MPL (>= 1.1)", "GPL-3.0-only", CompatibilityVerdict.INCOMPATIBLE),
            ("MPL (>= 2.0)", "GPL-3.0-only", CompatibilityVerdict.COMPATIBLE),
        ],
    )
    def test_r_version_range_offers_no_version_the_project_cannot_take(self, raw, project, verdict):
        result = check_compatibility(project, _make_license_info(normalize_r_license(raw)))
        assert result.verdict == verdict

    def test_gpl_incompatible_weak_copyleft_dep_is_violation(self):
        for dep_id in ("EPL-1.0", "CDDL-1.0", "CDDL-1.1", "MPL-1.1"):
            result = check_compatibility("GPL-3.0-only", _make_license_info(dep_id))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, dep_id
            assert result.risk_level == RiskLevel.WEAK_COPYLEFT
        result = check_compatibility("GPL-2.0-or-later", _make_license_info("EPL-1.0"))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_epl2_dep_in_gpl_project_warns_for_secondary_license(self):
        # EPL-2.0 is GPL-compatible only when the contributor designated the
        # GPL as a secondary license, which metadata can't reveal — so warn
        # instead of hard-failing.
        result = check_compatibility("GPL-3.0-only", _make_license_info("EPL-2.0"))
        assert result.verdict == CompatibilityVerdict.WARNING
        assert "secondary license" in result.reason

    def test_or_later_forms_are_exempt(self):
        # An upgrade clause on either side resolves the version conflict.
        for project, dep_id in (
            ("GPL-2.0-or-later", "GPL-3.0-only"),
            ("GPL-2.0-or-later", "Apache-2.0"),
            ("GPL-3.0-only", "GPL-2.0-or-later"),
            ("GPL-2.0-only", "GPL-2.0-or-later"),
        ):
            result = check_compatibility(project, _make_license_info(dep_id))
            assert result.verdict == CompatibilityVerdict.COMPATIBLE, (project, dep_id)

    def test_or_arm_election_clears_conflict(self):
        # The MIT arm is electable, so the GPL-3.0 arm's conflict is avoidable.
        li = _make_license_info("MIT OR GPL-3.0-only")
        assert check_compatibility("GPL-2.0-only", li).verdict == CompatibilityVerdict.COMPATIBLE

    def test_or_with_only_unresolved_escape_keeps_conflict(self):
        # The Proprietary arm classifies UNKNOWN and cannot clear the
        # expression — matching the dep-side convention that unresolvable
        # arms never relax a verdict.
        li = _make_license_info("GPL-3.0-only OR Proprietary")
        result = check_compatibility("GPL-2.0-only", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_and_arm_conflict_is_unavoidable(self):
        # An AND arm always binds; the definite conflict overrides even the
        # matrix's UNKNOWN verdict (it is the more actionable signal).
        li = _make_license_info("Apache-2.0 AND LicenseRef-custom")
        result = check_compatibility("GPL-2.0-only", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_parenthesized_expression_is_walked(self):
        li = _make_license_info("(GPL-3.0-only AND MIT)")
        result = check_compatibility("GPL-2.0-only", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_dev_pair_violation_downgrades_to_warning(self):
        li = _make_license_info("Apache-2.0", group=DependencyGroup.DEV)
        result = check_compatibility("GPL-2.0-only", li)
        assert result.verdict == CompatibilityVerdict.WARNING
        assert "dev-only" in result.reason

    def test_pair_warning_does_not_preempt_unknown(self):
        # EPL-2.0 inside an AND with an unresolved arm: the matrix verdict is
        # UNKNOWN (manual review), already at least as loud as the pair
        # WARNING — the override must not soften it.
        li = _make_license_info("EPL-2.0 AND LicenseRef-custom")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN

    def test_classpath_exception_dep_does_not_pair_conflict(self):
        # A WITH-bearing leaf must not match the bare GPL-3.0-only conflict
        # entry: the Classpath exception permits linking independent modules
        # regardless of their license.
        li = _make_license_info("GPL-3.0-only WITH Classpath-exception-2.0")
        result = check_compatibility("GPL-2.0-only", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_pair_conflict_checked_per_project_arm(self):
        # A dual-licensed project distributes under every arm; the GPLv2 arm
        # cannot consume Apache-2.0 even though the Proprietary arm could.
        li = _make_license_info("Apache-2.0")
        result = check_compatibility("GPL-2.0-only OR Proprietary", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_redundant_project_parens_keep_pair_conflicts(self):
        # Pair entries key on the exact project ID, so a wrap left on the
        # project license would switch the whole pair layer off.
        for depth in range(4):
            project = "(" * depth + "GPL-2.0-only" + ")" * depth
            result = check_compatibility(project, _make_license_info("Apache-2.0"))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            assert "GPLv2-incompatible" in result.reason

    def test_redundant_parens_on_a_project_arm_keep_pair_conflicts(self):
        for project in (
            "((GPL-2.0-only)) OR Proprietary",
            "((GPL-2.0-only OR Proprietary))",
            "(((GPL-2.0-only)) OR (Proprietary))",
        ):
            result = check_compatibility(project, _make_license_info("Apache-2.0"))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project

    def test_unrelated_pairs_unaffected(self):
        assert (
            check_compatibility("MIT", _make_license_info("Apache-2.0")).verdict
            == CompatibilityVerdict.COMPATIBLE
        )
        assert (
            check_compatibility("GPL-3.0-only", _make_license_info("MPL-2.0")).verdict
            == CompatibilityVerdict.COMPATIBLE
        )
        assert (
            check_compatibility("GPL-3.0-only", _make_license_info("LGPL-2.1-only")).verdict
            == CompatibilityVerdict.COMPATIBLE
        )


class TestGplIncompatibleLicense:
    """Licenses the FSF's license list names as GPL-incompatible, and the ones that hold
    the same terms as one of these."""

    _GPL_PROJECTS = (
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
    )
    _INCOMPATIBLE = (
        "AFL-1.1",
        "AFL-1.2",
        "AFL-2.0",
        "AFL-2.1",
        "AFL-3.0",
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
        "OLDAP-2.3",
        "OpenSSL",
        "PHP-3.01",
        "Python-2.0",
        "Zend-2.0",
        "ZPL-1.1",
    )
    # Of a strong or network copyleft family other than the GNU GPL's. The
    # list decides before the rule for two families does.
    _INCOMPATIBLE_COPYLEFT = (
        "AGPL-1.0-only",
        "ODbL-1.0",
        "OSL-1.0",
        "OSL-1.1",
        "OSL-2.0",
        "OSL-2.1",
        "OSL-3.0",
        "RPL-1.1",
        "RPL-1.5",
    )
    _SAME_TERMS = (
        ("Artistic-1.0-Perl", "Artistic-1.0"),
        ("Artistic-1.0-cl8", "Artistic-1.0"),
        ("Artistic-dist", "Artistic-1.0"),
        ("BSD-4-Clause-Shortened", "BSD-4-Clause"),
        ("BSD-4.3TAHOE", "BSD-4-Clause"),
        ("BSD-Advertising-Acknowledgement", "BSD-4-Clause"),
        ("BSD-Inferno-Nettverk", "BSD-4-Clause"),
        ("BSD-Systemics", "BSD-4-Clause"),
        ("LPPL-1.0", "LPPL-1.2"),
        ("LPPL-1.1", "LPPL-1.2"),
        ("LPPL-1.3c", "LPPL-1.3a"),
        ("MIT-advertising", "BSD-4-Clause"),
    )

    def test_every_license_of_the_rule_is_covered(self):
        assert {*self._INCOMPATIBLE, *self._INCOMPATIBLE_COPYLEFT} == _GPL_INCOMPATIBLE_DEP_IDS
        assert dict(self._SAME_TERMS) == _SAME_TERMS_AS_GPL_INCOMPATIBLE
        assert {named for _, named in self._SAME_TERMS} <= _GPL_INCOMPATIBLE_DEP_IDS

    @pytest.mark.parametrize("dep", _INCOMPATIBLE + _INCOMPATIBLE_COPYLEFT)
    @pytest.mark.parametrize("project", _GPL_PROJECTS)
    def test_is_a_violation_in_every_gpl_family_project(self, project, dep):
        result = check_compatibility(project, _make_license_info(dep))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == classify_risk(dep) != RiskLevel.UNKNOWN
        assert result.reason == (
            f"pkg uses {dep} — the FSF documents {dep} as GPL-incompatible, so it cannot be "
            f"combined into a {project} work"
        )

    @pytest.mark.parametrize(("dep", "named"), _SAME_TERMS)
    @pytest.mark.parametrize("project", _GPL_PROJECTS)
    def test_license_with_the_terms_of_a_named_one_is_judged_like_it(self, project, dep, named):
        result = check_compatibility(project, _make_license_info(dep))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.reason == (
            f"pkg uses {dep} — {dep} has the terms for which the FSF documents {named} as "
            f"GPL-incompatible, so it cannot be combined into a {project} work"
        )
        assert (
            check_compatibility("MIT", _make_license_info(dep)).verdict
            == CompatibilityVerdict.COMPATIBLE
        )

    def test_choice_of_the_gpl_beside_it_is_taken(self):
        # The license of Perl.
        info = _make_license_info("Artistic-1.0-Perl OR GPL-1.0-or-later")
        assert check_compatibility("GPL-3.0-only", info).verdict == CompatibilityVerdict.COMPATIBLE

    def test_upgrade_of_agpl_1_leads_to_a_license_only_gplv3_takes(self):
        info = _make_license_info("AGPL-1.0-or-later")
        for project in self._GPL_PROJECTS:
            result = check_compatibility(project, info)
            if project == "GPL-2.0-only":
                assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
                assert "cannot take its upgrade to AGPL-3.0" in result.reason
            else:
                assert result.verdict == CompatibilityVerdict.WARNING, project

    @pytest.mark.parametrize("dep", ["EUPL-1.0", "EUPL-1.1", "EUPL-1.2"])
    def test_eupl_is_a_warning(self, dep):
        # The list calls it GPL-incompatible by itself, and its appendix of
        # compatible licenses names the GPL.
        for project in self._GPL_PROJECTS:
            result = check_compatibility(project, _make_license_info(dep))
            assert result.verdict == CompatibilityVerdict.WARNING, project

    @pytest.mark.parametrize("dep", _INCOMPATIBLE)
    def test_is_judged_by_its_class_in_any_other_project(self, dep):
        info = _make_license_info(dep)
        assert check_compatibility("OSL-3.0", info).verdict == CompatibilityVerdict.COMPATIBLE
        assert check_compatibility("MPL-2.0", info).verdict == CompatibilityVerdict.COMPATIBLE
        assert check_compatibility("MIT", info).verdict in (
            CompatibilityVerdict.COMPATIBLE,
            CompatibilityVerdict.WARNING,
        )

    @pytest.mark.parametrize("dep", ["Apache-2.0", "ECL-2.0", "FTL"])
    def test_license_compatible_with_gplv3_alone_is_a_violation_under_gplv2_only(self, dep):
        info = _make_license_info(dep)
        result = check_compatibility("GPL-2.0-only", info)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert f"the FSF documents {dep} as GPLv2-incompatible" in result.reason
        for project in ("GPL-2.0-or-later", "GPL-3.0-only", "AGPL-3.0-only"):
            assert check_compatibility(project, info).verdict == CompatibilityVerdict.COMPATIBLE

    def test_llvm_exception_waives_the_terms_of_apache_alone(self):
        for dep, verdict in (
            ("Apache-2.0 WITH LLVM-exception", CompatibilityVerdict.COMPATIBLE),
            ("ECL-2.0 WITH LLVM-exception", CompatibilityVerdict.INCOMPATIBLE),
        ):
            result = check_compatibility("GPL-2.0-only", _make_license_info(dep))
            assert result.verdict == verdict, dep

    @pytest.mark.parametrize(
        "dep",
        [
            "BSD-3-Clause",
            # The university withdrew its advertising clause.
            "BSD-4-Clause-UC",
            "Artistic-2.0",
            "MPL-2.0",
            "OLDAP-2.7",
            "PSF-2.0",
            "Python-2.0.1",
            "ZPL-2.0",
            "ZPL-2.1",
        ],
    )
    def test_sibling_the_list_does_not_name_is_unaffected(self, dep):
        for project in self._GPL_PROJECTS:
            result = check_compatibility(project, _make_license_info(dep))
            assert result.verdict == CompatibilityVerdict.COMPATIBLE, project

    def test_a_compatible_arm_is_still_a_choice(self):
        result = check_compatibility("GPL-3.0-only", _make_license_info("MIT OR OpenSSL"))
        assert result.verdict == CompatibilityVerdict.COMPATIBLE
        result = check_compatibility("GPL-3.0-only", _make_license_info("ISC AND OpenSSL"))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE


class TestLicenseFamilyWithoutAVersion:
    """A license whose version no source states is judged at every version of
    it. The verdict they share is its own, and it is unknown where they differ."""

    @pytest.mark.parametrize(
        ("project", "family", "verdict", "dev_verdict"),
        [
            ("MIT", "GPL", CompatibilityVerdict.INCOMPATIBLE, CompatibilityVerdict.WARNING),
            ("MIT", "AGPL", CompatibilityVerdict.INCOMPATIBLE, CompatibilityVerdict.WARNING),
            ("MIT", "OSL", CompatibilityVerdict.INCOMPATIBLE, CompatibilityVerdict.WARNING),
            ("MIT", "LGPL", CompatibilityVerdict.WARNING, CompatibilityVerdict.WARNING),
            ("MIT", "MPL", CompatibilityVerdict.WARNING, CompatibilityVerdict.WARNING),
            ("MIT", "ZPL", CompatibilityVerdict.COMPATIBLE, CompatibilityVerdict.COMPATIBLE),
            ("MIT", "Artistic", CompatibilityVerdict.COMPATIBLE, CompatibilityVerdict.COMPATIBLE),
            # licenseal does not know the terms of any version.
            ("MIT", "CECILL", CompatibilityVerdict.UNKNOWN, CompatibilityVerdict.UNKNOWN),
            ("GPL-3.0-only", "GPL", CompatibilityVerdict.UNKNOWN, CompatibilityVerdict.UNKNOWN),
            ("GPL-2.0-only", "LGPL", CompatibilityVerdict.UNKNOWN, CompatibilityVerdict.UNKNOWN),
            (
                "GPL-3.0-only",
                "LGPL",
                CompatibilityVerdict.COMPATIBLE,
                CompatibilityVerdict.COMPATIBLE,
            ),
            ("GPL-3.0-only", "MPL", CompatibilityVerdict.UNKNOWN, CompatibilityVerdict.UNKNOWN),
            (
                "GPL-3.0-only",
                "Artistic",
                CompatibilityVerdict.UNKNOWN,
                CompatibilityVerdict.UNKNOWN,
            ),
            # The conflict is one of the pair, not of the risk classes.
            (
                "GPL-3.0-only",
                "OSL",
                CompatibilityVerdict.INCOMPATIBLE,
                CompatibilityVerdict.WARNING,
            ),
            ("GPL-3.0-only", "EUPL", CompatibilityVerdict.WARNING, CompatibilityVerdict.WARNING),
        ],
    )
    def test_verdict(self, project, family, verdict, dev_verdict):
        for group, expected in (
            (DependencyGroup.PROD, verdict),
            (DependencyGroup.DEV, dev_verdict),
        ):
            result = check_compatibility(project, _make_license_info(family, group=group))
            assert result.verdict == expected
            assert result.license_info.effective_license_id == family
            assert "metadata does not say which version" in result.reason

    @pytest.mark.parametrize(
        "project",
        [
            "MIT",
            "MPL-2.0",
            "GPL-2.0-only",
            "GPL-3.0-or-later",
            "AGPL-3.0-only",
            # The versions differ for one license of the project alone.
            "GPL-3.0-only AND EUPL-1.2",
            "MIT OR GPL-3.0-only",
        ],
    )
    @pytest.mark.parametrize("group", DependencyGroup)
    def test_verdict_and_risk_are_those_its_versions_share(self, project, group):
        def judge(license_id):
            return check_compatibility(project, _make_license_info(license_id, group=group))

        for family in _FAMILY_LICENSES:
            licenses = licenses_of_family(family)
            assert len(licenses) > 1
            judged = [judge(each) for each in licenses]
            result = judge(family)
            verdicts = {each.verdict for each in judged}
            shared = verdicts.pop() if len(verdicts) == 1 else CompatibilityVerdict.UNKNOWN
            assert result.verdict == shared, family
            assert {each.risk_level for each in judged} == {result.risk_level}

    @pytest.mark.parametrize(
        ("project", "license_id", "verdict"),
        [
            ("MIT", "GPL OR MIT", CompatibilityVerdict.COMPATIBLE),
            ("MIT", "Artistic OR GPL", CompatibilityVerdict.COMPATIBLE),
            ("MIT", "GPL WITH Classpath-exception-2.0", CompatibilityVerdict.WARNING),
            ("MIT", "GPL OR LGPL", CompatibilityVerdict.WARNING),
            ("MIT", "GPL AND LGPL", CompatibilityVerdict.INCOMPATIBLE),
            ("MIT", "LGPL AND MIT", CompatibilityVerdict.WARNING),
            ("GPL-3.0-only", "GPL AND MIT", CompatibilityVerdict.UNKNOWN),
            # The one arm that states its version stands when the versions differ.
            ("GPL-2.0-only", "GPL-3.0-only OR LGPL", CompatibilityVerdict.INCOMPATIBLE),
            ("GPL-3.0-only", "GPL AND OSL", CompatibilityVerdict.INCOMPATIBLE),
        ],
    )
    def test_operand_of_an_expression(self, project, license_id, verdict):
        assert check_compatibility(project, _make_license_info(license_id)).verdict == verdict

    def test_reason_says_that_no_version_is_stated(self):
        result = check_compatibility("MIT", _make_license_info("(GPL AND MIT) OR (GPL AND LGPL)"))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.reason.startswith(
            "pkg uses (GPL AND MIT) OR (GPL AND LGPL), and its metadata does not say which "
            "version; every version gets this verdict. For the newest: pkg uses "
            "(GPL-3.0-or-later AND MIT) OR (GPL-3.0-or-later AND LGPL-3.0-or-later) ("
        )

    def test_families_that_are_too_many_are_judged_as_written(self):
        info = _make_license_info("CDDL AND EPL AND LGPL")
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.WARNING
        info = _make_license_info("CDDL AND EPL AND LGPL AND MPL")
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.UNKNOWN
        info = _make_license_info("CDDL AND EPL AND GPL AND LGPL")
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_reviewed_family(self):
        info = _make_license_info("UNKNOWN")
        info.reviewed_license_id = "LGPL"
        result = check_compatibility("MIT", info)
        assert result.verdict == CompatibilityVerdict.WARNING
        assert result.license_info is info

    @pytest.mark.parametrize(
        ("family", "second", "verdict"),
        [
            ("LGPL", "AGPL-3.0-only", CompatibilityVerdict.INCOMPATIBLE),
            ("ZPL", "MPL-2.0", CompatibilityVerdict.WARNING),
            ("ZPL", "Proprietary", CompatibilityVerdict.UNKNOWN),
            ("LGPL", "MIT", CompatibilityVerdict.WARNING),
            ("LGPL", "LGPL", CompatibilityVerdict.WARNING),
            ("GPL", "MIT", CompatibilityVerdict.INCOMPATIBLE),
        ],
    )
    def test_license_of_a_second_source_makes_it_stricter(self, family, second, verdict):
        info = _make_license_info(family)
        info.second_readings = (second, "")
        result = check_compatibility("MIT", info)
        assert result.verdict == verdict
        assert (f" names {second}" in result.reason) == (second != family)

    @pytest.mark.parametrize(
        ("license_id", "declared"),
        [
            ("LGPL", "names a license family without a version"),
            ("LGPL AND MIT", "names a license family without a version"),
            ("LGPL WITH Classpath-exception-2.0", "names a license family without a version"),
            # Something else in it was not read.
            ("LGPL AND UNKNOWN", "did not resolve to a recognized license"),
            ("LGPL WITH Commons-Clause", "did not resolve to a recognized license"),
            ("UNKNOWN", "did not resolve to a recognized license"),
        ],
    )
    def test_reason_beside_a_second_source_says_what_is_declared(self, license_id, declared):
        info = _make_license_info(license_id)
        info.license_raw = "Declared Terms"
        info.second_readings = ("GPL-3.0-only", "")
        result = check_compatibility("GPL-2.0-only", info)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.reason.startswith(
            f"pkg declares 'Declared Terms', which {declared}, and a second source of its "
            "metadata (a classifier, a license URL or a license scan) names GPL-3.0-only — "
        )

    @pytest.mark.parametrize(
        ("license_id", "unavoidable"),
        [
            ("LGPL AND MIT", "LGPL, stated without a version"),
            ("GPL AND LGPL", "GPL, LGPL, stated without a version"),
            (
                "LGPL WITH Classpath-exception-2.0",
                "LGPL WITH Classpath-exception-2.0, stated without a version",
            ),
            (
                "GPL-2.0-only WITH Commons-Clause AND LGPL",
                "GPL-2.0-only WITH Commons-Clause, which did not resolve to a recognized "
                "license, nor LGPL, stated without a version",
            ),
            (
                "GPL-2.0-only AND LGPL WITH Commons-Clause",
                "LGPL WITH Commons-Clause, which did not resolve to a recognized license",
            ),
        ],
    )
    def test_reason_names_the_family_that_a_compound_binds(self, license_id, unavoidable):
        result = check_compatibility("GPL-2.0-only", _make_license_info(license_id))
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.reason == (
            f"pkg uses {license_id}; the consumer cannot avoid {unavoidable} — manual review "
            "required"
        )

    def test_is_no_project_license(self):
        assert not is_recognised_project_license("GPL")
        assert is_recognised_project_license("GPL-3.0")


class TestSecondReadings:
    """The license of a second source beside a declaration nobody can read."""

    @staticmethod
    def _check(
        project: str, second: tuple[str, str], declared: str = "UNKNOWN", *, reviewed: bool = False
    ):
        info = _make_license_info(declared, name="dep")
        info.license_raw = "Acme terms"
        info.second_readings = second
        if reviewed:
            info.reviewed_license_id = declared
        return check_compatibility(project, info)

    @pytest.mark.parametrize(
        ("project", "second", "verdict", "risk"),
        [
            (
                "MIT",
                ("GPL-3.0-only", ""),
                CompatibilityVerdict.INCOMPATIBLE,
                RiskLevel.STRONG_COPYLEFT,
            ),
            ("MIT", ("MPL-2.0", ""), CompatibilityVerdict.WARNING, RiskLevel.WEAK_COPYLEFT),
            # A pair rule applies to it as to a declared license.
            (
                "GPL-2.0-only",
                ("Apache-2.0", ""),
                CompatibilityVerdict.INCOMPATIBLE,
                RiskLevel.PERMISSIVE,
            ),
            ("MIT", ("Apache-2.0", ""), CompatibilityVerdict.UNKNOWN, RiskLevel.UNKNOWN),
            ("MIT", ("Proprietary", ""), CompatibilityVerdict.UNKNOWN, RiskLevel.UNKNOWN),
            ("MIT", ("UNKNOWN", ""), CompatibilityVerdict.UNKNOWN, RiskLevel.UNKNOWN),
            ("MIT", ("", ""), CompatibilityVerdict.UNKNOWN, RiskLevel.UNKNOWN),
            # Two readings of a list that differ settle nothing.
            (
                "MIT",
                ("GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT"),
                CompatibilityVerdict.UNKNOWN,
                RiskLevel.UNKNOWN,
            ),
        ],
    )
    def test_can_only_make_the_verdict_stricter(self, project, second, verdict, risk):
        result = self._check(project, second)
        assert (result.verdict, result.risk_level) == (verdict, risk)
        assert result.license_info.license_id == "UNKNOWN"
        assert result.reason.startswith("dep declares 'Acme terms'")
        if verdict != CompatibilityVerdict.UNKNOWN:
            assert f"license scan) names {second[0]} — dep uses {second[0]} " in result.reason
        elif second[0] not in ("", "UNKNOWN"):
            assert result.reason.endswith(f"; a second source of its metadata names {second[0]}")

    def test_violation_that_is_declared_keeps_its_own_reason(self):
        result = self._check("MIT", ("MIT", ""), "GPL-3.0-only")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "second source" not in result.reason

    def test_review_settles_it(self):
        result = self._check("MIT", ("GPL-3.0-only", ""), "Proprietary", reviewed=True)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "GPL" not in result.reason

    def test_dev_dependency_is_a_warning(self):
        info = _make_license_info("UNKNOWN", name="dep", group=DependencyGroup.DEV)
        info.license_raw = "Acme terms"
        info.second_readings = ("GPL-3.0-only", "")
        result = check_compatibility("MIT", info)
        assert result.verdict == CompatibilityVerdict.WARNING
        assert "names GPL-3.0-only — dep uses GPL-3.0-only" in result.reason
        assert "dev-only dependency" in result.reason


class TestCopyleftOfAnotherFamily:
    """A strong- or network-copyleft dependency in such a project of another license family."""

    _FAMILIES = (
        "AGPL-1.0-only",
        "CC-BY-SA-3.0",
        "CDLA-Sharing-1.0",
        "EUPL-1.2",
        "GFDL-1.3-only",
        "GPL-3.0-only",
        "ODbL-1.0",
        "OSL-3.0",
        "RPL-1.5",
        "Sleepycat",
    )

    @pytest.mark.parametrize("dep", _FAMILIES)
    @pytest.mark.parametrize("project", _FAMILIES)
    def test_two_families_need_review(self, project, dep):
        result = check_compatibility(project, _make_license_info(dep))
        if project == dep or (project, dep) == ("GPL-3.0-only", "Sleepycat"):
            assert result.verdict == CompatibilityVerdict.COMPATIBLE
            return
        if project == "GPL-3.0-only" and dep in _GPL_INCOMPATIBLE_DEP_IDS:
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
            return
        assert result.verdict == CompatibilityVerdict.WARNING
        assert result.reason == (
            f"pkg uses {dep} — {dep} and {project} are copyleft licenses of different families, "
            f"so the terms of both would apply to the combined work; their compatibility needs "
            f"review"
        )

    @pytest.mark.parametrize(
        "project, dep",
        [
            ("GPL-3.0-only", "GPL-3.0-or-later"),
            ("GPL-2.0-only", "GPL-2.0-or-later"),
            ("GPL-2.0-or-later", "GPL-3.0-only"),
            # Section 13 of both licenses.
            ("AGPL-3.0-only", "GPL-3.0-only"),
            ("CC-BY-SA-3.0", "CC-BY-SA-4.0"),
            ("CC-BY-SA-4.0", "CC-BY-SA-3.0-DE"),
            ("EUPL-1.2", "EUPL-1.1"),
            ("GFDL-1.3-only", "GFDL-1.2-no-invariants-or-later"),
            ("OSL-3.0", "OSL-2.1"),
            ("RPL-1.5", "RPL-1.1"),
        ],
    )
    def test_one_family_is_compatible(self, project, dep):
        result = check_compatibility(project, _make_license_info(dep))
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "project, verdict",
        [
            # Creative Commons names GPLv3, and no other license, as one that
            # adapted CC-BY-SA-4.0 material may be put under.
            ("GPL-3.0-only", CompatibilityVerdict.COMPATIBLE),
            ("GPL-3.0-or-later", CompatibilityVerdict.COMPATIBLE),
            ("GPL-2.0-or-later", CompatibilityVerdict.COMPATIBLE),
            ("GPL-2.0-only", CompatibilityVerdict.WARNING),
            ("AGPL-3.0-only", CompatibilityVerdict.WARNING),
            ("OSL-3.0", CompatibilityVerdict.WARNING),
        ],
    )
    def test_cc_by_sa_4_goes_into_a_gplv3_work(self, project, verdict):
        assert check_compatibility(project, _make_license_info("CC-BY-SA-4.0")).verdict == verdict

    def test_gplv3_does_not_go_into_a_cc_by_sa_4_work(self):
        result = check_compatibility("CC-BY-SA-4.0", _make_license_info("GPL-3.0-only"))
        assert result.verdict == CompatibilityVerdict.WARNING

    def test_sleepycat_is_compatible_with_every_gpl_family_project(self):
        for project in ("GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "AGPL-3.0-only"):
            result = check_compatibility(project, _make_license_info("Sleepycat"))
            assert result.verdict == CompatibilityVerdict.COMPATIBLE, project

    def test_the_family_conflict_is_the_reason_beside_a_network_copyleft_warning(self):
        result = check_compatibility("EUPL-1.2", _make_license_info("AGPL-3.0-only"))
        assert result.verdict == CompatibilityVerdict.WARNING
        assert result.risk_level == RiskLevel.NETWORK_COPYLEFT
        assert "different families" in result.reason
        # The arm it comes from may stand anywhere in the project license.
        for project in ("GPL-3.0-only OR OSL-3.0", "OSL-3.0 OR GPL-3.0-only"):
            result = check_compatibility(project, _make_license_info("AGPL-3.0-only"))
            assert result.verdict == CompatibilityVerdict.WARNING
            assert "AGPL-3.0-only and OSL-3.0 are copyleft licenses" in result.reason
        # GPL-3.0 and AGPL-3.0 keep the reason of their matrix cell.
        result = check_compatibility("GPL-3.0-only", _make_license_info("AGPL-3.0-only"))
        assert result.verdict == CompatibilityVerdict.WARNING
        assert "network copyleft license" in result.reason

    def test_documented_conflict_keeps_its_verdict(self):
        result = check_compatibility("GPL-2.0-only", _make_license_info("AGPL-3.0-only"))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_permissive_and_weak_licenses_are_unaffected(self):
        for project in ("OSL-3.0", "EUPL-1.2", "CC-BY-SA-4.0", "AGPL-3.0-only"):
            for dep in ("MIT", "Apache-2.0", "MPL-2.0", "LGPL-3.0-only"):
                result = check_compatibility(project, _make_license_info(dep))
                assert result.verdict == CompatibilityVerdict.COMPATIBLE, (project, dep)

    def test_exception_lifts_it_only_where_it_permits_the_combination(self):
        for dep, verdict in (
            ("GPL-2.0-only WITH Classpath-exception-2.0", CompatibilityVerdict.COMPATIBLE),
            ("GPL-3.0-only WITH GCC-exception-3.1", CompatibilityVerdict.WARNING),
        ):
            assert check_compatibility("OSL-3.0", _make_license_info(dep)).verdict == verdict, dep

    def test_choice_of_the_dependency_is_taken_where_it_fits(self):
        for dep, verdict in (
            ("GPL-3.0-only OR OSL-3.0", CompatibilityVerdict.COMPATIBLE),
            ("GPL-3.0-only AND EUPL-1.2", CompatibilityVerdict.WARNING),
            ("EUPL-1.2 OR OSL-3.0", CompatibilityVerdict.WARNING),
        ):
            result = check_compatibility("GPL-3.0-only", _make_license_info(dep))
            assert result.verdict == verdict, dep

    @pytest.mark.parametrize(
        "project, dep, verdict",
        [
            # A project already under both licenses takes on no other family.
            ("GPL-3.0-only AND EUPL-1.2", "GPL-3.0-only", CompatibilityVerdict.COMPATIBLE),
            ("GPL-3.0-only AND EUPL-1.2", "EUPL-1.1", CompatibilityVerdict.COMPATIBLE),
            ("GPL-3.0-only AND EUPL-1.2", "GFDL-1.3-only", CompatibilityVerdict.WARNING),
            (
                "(GPL-3.0-only AND EUPL-1.2) OR (GFDL-1.3-only AND GPL-3.0-only)",
                "GPL-3.0-only",
                CompatibilityVerdict.COMPATIBLE,
            ),
            (
                "(GPL-3.0-only AND EUPL-1.2) OR (GFDL-1.3-only AND GPL-3.0-only)",
                "EUPL-1.2",
                CompatibilityVerdict.WARNING,
            ),
            # One that offers a choice distributes under each arm.
            ("GPL-3.0-only OR OSL-3.0", "GPL-3.0-only", CompatibilityVerdict.WARNING),
            ("GPL-3.0-only OR MIT", "OSL-3.0", CompatibilityVerdict.INCOMPATIBLE),
            ("GPL-3.0-only AND MPL-2.0", "GPL-3.0-only", CompatibilityVerdict.COMPATIBLE),
        ],
    )
    def test_project_under_several_licenses(self, project, dep, verdict):
        assert check_compatibility(project, _make_license_info(dep)).verdict == verdict

    def test_unread_license_still_needs_its_own_review(self):
        for dep in ("OSL-9.9", "EUPL-1.2 WITH Commons-Clause", "EUPL-1.2 AND SomeCustomLicense"):
            result = check_compatibility("GPL-3.0-only", _make_license_info(dep))
            assert result.verdict == CompatibilityVerdict.UNKNOWN, dep

    def test_dev_dependency_is_a_warning_too(self):
        info = _make_license_info("EUPL-1.2", group=DependencyGroup.DEV)
        result = check_compatibility("GPL-3.0-only", info)
        assert result.verdict == CompatibilityVerdict.WARNING
        assert result.reason.endswith("(dev-only dependency; will not ship with your project)")


class TestWithExceptionVerdicts:
    """A ``WITH`` term is judged by its exception: one the rules recognize
    keeps its effect, one that only adds a permission leaves the license's own
    verdict, and any other makes the term its license together with an
    operand nobody read."""

    _NOT_JUDGED = (
        " — '{}' is not an exception licenseal recognizes, so the license is judged without it"
    )

    @staticmethod
    def _check(project: str, license_id: str, group: DependencyGroup = DependencyGroup.PROD):
        return check_compatibility(project, _make_license_info(license_id, name="dep", group=group))

    @pytest.mark.parametrize(
        "license_id, exception",
        [
            ("Apache-2.0 WITH Commons-Clause", "Commons-Clause"),
            ("MIT WITH NonCommercialRestriction", "NonCommercialRestriction"),
            ("MIT WITH GPL-3.0-only", "GPL-3.0-only"),
            ("LGPL-2.1-only WITH Qwt-exception-1.0", "Qwt-exception-1.0"),
        ],
    )
    def test_unrecognized_exception_on_a_license_that_would_pass_is_unknown(
        self, license_id, exception
    ):
        for project in ("MIT", "MPL-2.0", "GPL-3.0-only", "AGPL-3.0-only"):
            result = self._check(project, license_id)
            assert result.verdict == CompatibilityVerdict.UNKNOWN, project
            assert result.risk_level == RiskLevel.UNKNOWN
            assert result.reason == (
                f"dep uses {license_id} — '{exception}' is not an exception licenseal "
                "recognizes, so the terms it adds were not evaluated; manual review required"
            )

    @pytest.mark.parametrize(
        "license_id, exception",
        [
            ("GPL-3.0-only WITH Classpath-exception-evil", "Classpath-exception-evil"),
            ("GPL-3.0-only WITH Qt-GPL-exception-1.0", "Qt-GPL-exception-1.0"),
            ("GPL-2.0-or-later WITH Commons-Clause", "Commons-Clause"),
            ("AGPL-3.0-only WITH Commons-Clause", "Commons-Clause"),
        ],
    )
    def test_unrecognized_exception_does_not_lower_a_violation(self, license_id, exception):
        bare_license = license_id.split(" WITH ")[0]
        for project in ("MIT", "Apache-2.0", "MPL-2.0", "Proprietary"):
            bare = self._check(project, bare_license)
            assert bare.verdict == CompatibilityVerdict.INCOMPATIBLE
            result = self._check(project, license_id)
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            assert result.risk_level == bare.risk_level
            # The reason of the bare license, then the exception by name.
            assert result.reason == bare.reason.replace(
                f"uses {bare_license} ", f"uses {license_id} "
            ) + self._NOT_JUDGED.format(exception)

    def test_unrecognized_exception_on_a_copyleft_license_the_project_can_take_is_unknown(self):
        # The license alone would pass; the exception beside it was not read.
        for project in ("GPL-3.0-only", "AGPL-3.0-only"):
            assert self._check(project, "GPL-3.0-only").verdict == CompatibilityVerdict.COMPATIBLE
            result = self._check(project, "GPL-3.0-only WITH Qt-GPL-exception-1.0")
            assert result.verdict == CompatibilityVerdict.UNKNOWN, project
            assert result.risk_level == RiskLevel.STRONG_COPYLEFT
            assert result.reason == (
                "dep uses GPL-3.0-only WITH Qt-GPL-exception-1.0 — 'Qt-GPL-exception-1.0' is "
                "not an exception licenseal recognizes, so the terms it adds were not "
                "evaluated; manual review required"
            )
        # A warning for the bare license is not reported as one either.
        warning = self._check("GPL-3.0-only", "AGPL-3.0-only WITH Commons-Clause")
        assert self._check("GPL-3.0-only", "AGPL-3.0-only").verdict == (
            CompatibilityVerdict.WARNING
        )
        assert warning.verdict == CompatibilityVerdict.UNKNOWN

    def test_bare_licenses_are_the_control(self):
        assert self._check("MIT", "Apache-2.0").verdict == CompatibilityVerdict.COMPATIBLE
        assert self._check("MIT", "GPL-3.0-only").verdict == CompatibilityVerdict.INCOMPATIBLE
        recognized = self._check("MIT", "Apache-2.0 WITH LLVM-exception")
        assert recognized.verdict == CompatibilityVerdict.COMPATIBLE
        assert recognized.reason == "Apache-2.0 WITH LLVM-exception is permissive license"

    def test_unrecognized_exception_on_an_unrecognized_license_keeps_the_generic_reason(self):
        result = self._check("MIT", "SomeCustomLicense WITH Commons-Clause")
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.reason == (
            "dep uses SomeCustomLicense WITH Commons-Clause — could not determine "
            "compatibility with MIT"
        )

    def test_recognized_exception_under_an_unclassified_project_keeps_the_generic_reason(self):
        result = self._check("SomeUnrecognizedLicense", "Apache-2.0 WITH LLVM-exception")
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert result.reason == (
            "dep uses Apache-2.0 WITH LLVM-exception — could not determine compatibility "
            "with SomeUnrecognizedLicense"
        )

    def test_unrecognized_exception_is_an_unresolved_operand_in_a_compound(self):
        bound = self._check("MIT", "MIT AND Apache-2.0 WITH Commons-Clause")
        assert bound.verdict == CompatibilityVerdict.UNKNOWN
        # A definite violation beside it stands.
        violation = self._check("MIT", "GPL-3.0-only AND Apache-2.0 WITH Commons-Clause")
        assert violation.verdict == CompatibilityVerdict.INCOMPATIBLE
        # A fully resolved arm of a choice is still electable.
        electable = self._check("MIT", "MIT OR Apache-2.0 WITH Commons-Clause")
        assert electable.verdict == CompatibilityVerdict.COMPATIBLE
        # Under a project that can take the other operand, the term still binds.
        copyleft = self._check("GPL-3.0-only", "GPL-3.0-only AND Apache-2.0 WITH Commons-Clause")
        assert copyleft.verdict == CompatibilityVerdict.UNKNOWN
        assert "cannot avoid Apache-2.0 WITH Commons-Clause" in copyleft.reason

    _ONE_UNREAD = (
        "'{}' is not an exception licenseal recognizes, so the terms it adds were not "
        "evaluated; manual review required"
    )
    _SEVERAL_UNREAD = (
        "{} are not exceptions licenseal recognizes, so the terms they add were not "
        "evaluated; manual review required"
    )

    @pytest.mark.parametrize(
        "license_id, exceptions",
        [
            ("MIT AND Apache-2.0 WITH Commons-Clause", ["Commons-Clause"]),
            ("Apache-2.0 WITH Commons-Clause AND MIT", ["Commons-Clause"]),
            # On a weak-copyleft license, whose class the term does not keep.
            ("LGPL-2.1-only WITH Qwt-exception-1.0 AND MIT", ["Qwt-exception-1.0"]),
            # A choice with no arm that is fully read.
            (
                "Apache-2.0 WITH Commons-Clause OR MIT WITH Other-Rider",
                ["Commons-Clause", "Other-Rider"],
            ),
            (
                "MIT WITH Other-Rider AND Apache-2.0 WITH Commons-Clause AND BSD-3-Clause",
                ["Other-Rider", "Commons-Clause"],
            ),
            # One exception on two operands is named once.
            (
                "(Apache-2.0 WITH Commons-Clause AND MIT) OR BSD-3-Clause WITH Commons-Clause",
                ["Commons-Clause"],
            ),
            # Beside an operand that is not a recognized license at all.
            ("SomeCustomLicense AND Apache-2.0 WITH Commons-Clause", ["Commons-Clause"]),
        ],
    )
    def test_compound_names_the_exception_that_was_not_evaluated(self, license_id, exceptions):
        named = (
            self._ONE_UNREAD.format(exceptions[0])
            if len(exceptions) == 1
            else self._SEVERAL_UNREAD.format(", ".join(f"'{e}'" for e in exceptions))
        )
        for project in ("MIT", "MPL-2.0"):
            result = self._check(project, license_id)
            assert result.verdict == CompatibilityVerdict.UNKNOWN, project
            assert result.risk_level == RiskLevel.UNKNOWN
            assert result.reason == f"dep uses {license_id} — {named}"

    def test_compound_reasons_that_do_not_come_from_an_unread_exception_are_kept(self):
        # The license before ``WITH`` is itself unrecognized: nothing to name.
        unrecognized = self._check("MIT", "MIT AND SomeCustomLicense WITH Commons-Clause")
        assert unrecognized.verdict == CompatibilityVerdict.UNKNOWN
        assert unrecognized.reason == (
            "dep uses MIT AND SomeCustomLicense WITH Commons-Clause — could not determine "
            "compatibility with MIT"
        )
        # A violation beside the term is reported as the violation.
        violation = self._check("MIT", "GPL-3.0-only AND Apache-2.0 WITH Commons-Clause")
        assert violation.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert violation.reason == (
            "dep uses GPL-3.0-only AND Apache-2.0 WITH Commons-Clause (strong copyleft license "
            "— derivative works must be released under the same (or a compatible) license), "
            "which is incompatible with your MIT project license"
        )
        # A choice the project can take whole is taken.
        electable = self._check("MIT", "MIT OR Apache-2.0 WITH Commons-Clause")
        assert electable.verdict == CompatibilityVerdict.COMPATIBLE
        assert electable.reason == "MIT OR Apache-2.0 WITH Commons-Clause is permissive license"
        # The operand a copyleft project cannot avoid is named as before.
        bound = self._check("GPL-3.0-only", "GPL-3.0-only AND Apache-2.0 WITH Commons-Clause")
        assert bound.verdict == CompatibilityVerdict.UNKNOWN
        assert bound.reason == (
            "dep uses GPL-3.0-only AND Apache-2.0 WITH Commons-Clause; the consumer cannot "
            "avoid Apache-2.0 WITH Commons-Clause, which did not resolve to a recognized "
            "license — manual review required"
        )

    @pytest.mark.parametrize(
        "project, with_term, bare",
        [
            ("GPL-2.0-only", "Apache-2.0 WITH Swift-exception", "Apache-2.0"),
            ("GPL-2.0-only", "GPL-3.0-only WITH Autoconf-exception-3.0", "GPL-3.0-only"),
            # The one pair an exception lifts is Apache-2.0 under GPL-2.0-only;
            # the same exception on another license lifts nothing.
            ("GPL-2.0-only", "GPL-3.0-only WITH LLVM-exception", "GPL-3.0-only"),
            ("GPL-3.0-only", "GPL-2.0-only WITH LLVM-exception", "GPL-2.0-only"),
            ("GPL-2.0-only", "GPL-3.0-or-later WITH GCC-exception-3.1", "GPL-3.0-or-later"),
            ("GPL-2.0-only", "LGPL-3.0-only WITH OCaml-LGPL-linking-exception", "LGPL-3.0-only"),
            ("GPL-3.0-only", "GPL-2.0-only WITH Linux-syscall-note", "GPL-2.0-only"),
            ("AGPL-3.0-only", "GPL-2.0-only WITH Universal-FOSS-exception-1.0", "GPL-2.0-only"),
            # Deprecated spellings of the license are read first.
            ("GPL-2.0-only", "GPL-3.0 WITH GCC-exception-3.1", "GPL-3.0-only"),
            ("GPL-2.0-only", "GPL-3.0+ WITH GCC-exception-3.1", "GPL-3.0-or-later"),
            ("GPL-3.0-only", "GPL-2.0 WITH Bison-exception-2.2", "GPL-2.0-only"),
        ],
    )
    def test_added_permission_exception_keeps_the_pair_rules_of_its_license(
        self, project, with_term, bare
    ):
        control = self._check(project, bare)
        assert control.verdict == CompatibilityVerdict.INCOMPATIBLE
        result = self._check(project, with_term)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        # Same pair entry: the reasons differ only in the license they name.
        assert result.reason.split(" — ", 1)[1] == control.reason.split(" — ", 1)[1]
        assert result.risk_level == control.risk_level

    def test_llvm_exception_lifts_the_apache_conflict_with_a_gplv2_project(self):
        assert self._check("GPL-2.0-only", "Apache-2.0").verdict == (
            CompatibilityVerdict.INCOMPATIBLE
        )
        result = self._check("GPL-2.0-only", "Apache-2.0 WITH LLVM-exception")
        assert result.verdict == CompatibilityVerdict.COMPATIBLE
        assert result.risk_level == RiskLevel.PERMISSIVE
        assert result.reason == "Apache-2.0 WITH LLVM-exception is permissive license"
        # The same holds for each GPL-2.0-only arm of a multi-licensed
        # project, and as an operand or a choice of a larger expression.
        for project, license_id in (
            ("GPL-2.0-only OR MIT", "Apache-2.0 WITH LLVM-exception"),
            ("GPL-2.0-only", "Apache-2.0 WITH LLVM-exception AND MIT"),
            ("GPL-2.0-only", "Apache-2.0 WITH LLVM-exception OR GPL-3.0-only"),
        ):
            assert self._check(project, license_id).verdict == CompatibilityVerdict.COMPATIBLE

    def test_llvm_exception_does_not_cover_a_bare_apache_operand_beside_it(self):
        result = self._check("GPL-2.0-only", "Apache-2.0 AND Apache-2.0 WITH LLVM-exception")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "GPLv2-incompatible" in result.reason

    def test_only_the_llvm_exception_lifts_the_apache_conflict(self):
        others = sorted(_ADDED_PERMISSION_EXCEPTIONS - {"LLVM-exception"})
        assert len(others) == 13
        for exception in others:
            result = self._check("GPL-2.0-only", f"Apache-2.0 WITH {exception}")
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, exception
            assert "GPLv2-incompatible" in result.reason

    def test_or_later_license_with_an_exception_keeps_its_upgrade_clause(self):
        for project, with_term in (
            ("GPL-3.0-only", "GPL-2.0+ WITH GCC-exception-2.0"),
            ("GPL-3.0-only", "GPL-2.0-or-later WITH Bison-exception-2.2"),
            ("GPL-2.0-or-later", "Apache-2.0 WITH LLVM-exception"),
        ):
            assert self._check(project, with_term).verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "exception", ["Classpath-exception-2.0", "Classpath-exception-2.0-short"]
    )
    def test_linking_exception_on_a_gpl_license_has_no_pair_conflict(self, exception):
        for project, license_id in (
            ("GPL-2.0-only", "GPL-3.0-only"),
            ("GPL-2.0-only", "GPL-3.0-or-later"),
            ("GPL-3.0-only", "GPL-2.0-only"),
            ("AGPL-3.0-only", "GPL-2.0-only"),
        ):
            assert self._check(project, license_id).verdict == CompatibilityVerdict.INCOMPATIBLE
            result = self._check(project, f"{license_id} WITH {exception}")
            assert result.verdict == CompatibilityVerdict.COMPATIBLE, (project, license_id)
            assert result.risk_level == RiskLevel.WEAK_COPYLEFT

    def test_linking_exception_lifts_nothing_where_it_does_not_change_the_class(self):
        # The exception is modelled for a strong-copyleft license only; on
        # any other license the pair rules of that license stay in force.
        for license_id in ("Apache-2.0", "LGPL-3.0-only", "AGPL-3.0-only"):
            result = self._check("GPL-2.0-only", f"{license_id} WITH Classpath-exception-2.0")
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, license_id
        result = self._check("GPL-3.0-only", "EPL-1.0 WITH Classpath-exception-2.0")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    @pytest.mark.parametrize(
        "project, with_term, bare, exception",
        [
            ("GPL-2.0-only", "Apache-2.0 WITH Commons-Clause", "Apache-2.0", "Commons-Clause"),
            (
                "GPL-2.0-only",
                "GPL-3.0-only WITH Classpath-exception-evil",
                "GPL-3.0-only",
                "Classpath-exception-evil",
            ),
            (
                "GPL-3.0-only",
                "GPL-2.0-only WITH Classpath-exception",
                "GPL-2.0-only",
                "Classpath-exception",
            ),
            ("GPL-3.0-only", "EPL-1.0 WITH Commons-Clause", "EPL-1.0", "Commons-Clause"),
        ],
    )
    def test_unrecognized_exception_keeps_the_pair_conflicts_of_its_license(
        self, project, with_term, bare, exception
    ):
        control = self._check(project, bare)
        assert control.verdict == CompatibilityVerdict.INCOMPATIBLE
        result = self._check(project, with_term)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.reason == (
            f"dep uses {with_term} — "
            + control.reason.split(" — ", 1)[1]
            + self._NOT_JUDGED.format(exception)
        )

    def test_pair_warning_of_a_license_with_an_unrecognized_exception_is_unknown(self):
        # EPL-2.0 alone warns in a GPL project; the unread exception makes it
        # a term to review, not one to wave through with a warning.
        assert self._check("GPL-3.0-only", "EPL-2.0").verdict == CompatibilityVerdict.WARNING
        result = self._check("GPL-3.0-only", "EPL-2.0 WITH Commons-Clause")
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "'Commons-Clause' is not an exception licenseal recognizes" in result.reason

    def test_dev_dependency_with_an_unrecognized_exception_is_unknown(self):
        # A dev dependency's violation is downgraded, and the unread
        # exception then sends it to review.
        for project, license_id, exception in (
            ("MIT", "Apache-2.0 WITH Commons-Clause", "Commons-Clause"),
            ("MIT", "GPL-3.0-only WITH Qt-GPL-exception-1.0", "Qt-GPL-exception-1.0"),
            ("GPL-2.0-only", "Apache-2.0 WITH Commons-Clause", "Commons-Clause"),
        ):
            result = self._check(project, license_id, group=DependencyGroup.DEV)
            assert result.verdict == CompatibilityVerdict.UNKNOWN, (project, license_id)
            assert result.reason == (
                f"dep uses {license_id} — '{exception}' is not an exception licenseal "
                "recognizes, so the terms it adds were not evaluated; manual review required"
            )

    def test_dev_pair_conflict_under_an_unclassified_project_names_the_exception(self):
        # No matrix row: the pair-level violation of a dev dependency stops
        # at unknown, and its reason still says the exception was not judged.
        project = "(GPL-2.0-only OR MIT) AND SomeUnrecognizedLicense"
        result = self._check(project, "Apache-2.0 WITH Commons-Clause", group=DependencyGroup.DEV)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "GPLv2-incompatible" in result.reason
        assert result.reason.endswith(self._NOT_JUDGED.format("Commons-Clause"))

    def test_project_license_with_an_unrecognized_exception(self):
        # Read like ``<license> AND <unknown>``: a copyleft project keeps its
        # row, any other project license cannot be classified. A recognized
        # exception leaves the project's row in place.
        unknown = check_compatibility("MIT WITH Commons-Clause", _make_license_info("MIT"))
        assert unknown.verdict == CompatibilityVerdict.UNKNOWN
        copyleft = "GPL-3.0-only WITH Qt-GPL-exception-1.0"
        assert check_compatibility(copyleft, _make_license_info("MIT")).verdict == (
            CompatibilityVerdict.COMPATIBLE
        )
        assert check_compatibility(copyleft, _make_license_info("AGPL-3.0-only")).verdict == (
            CompatibilityVerdict.WARNING
        )
        known = check_compatibility(
            "GPL-3.0-or-later WITH GCC-exception-3.1", _make_license_info("MIT")
        )
        assert known.verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "project, dep_license",
        [
            ("GPL-2.0-only WITH Qt-GPL-exception-1.0", "Apache-2.0"),
            ("GPL-2.0-only WITH Qt-GPL-exception-1.0", "GPL-3.0-only"),
            ("GPL-3.0-only WITH Qt-GPL-exception-1.0", "GPL-2.0-only"),
            ("(GPL-3.0-only WITH Qt-GPL-exception-1.0) AND MIT", "EPL-1.0"),
        ],
    )
    def test_project_license_with_an_unrecognized_exception_keeps_its_pair_conflicts(
        self, project, dep_license
    ):
        bare_project = project.replace(" WITH Qt-GPL-exception-1.0", "")
        bare = check_compatibility(bare_project, _make_license_info(dep_license))
        assert bare.verdict == CompatibilityVerdict.INCOMPATIBLE
        result = check_compatibility(project, _make_license_info(dep_license))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.reason == bare.reason

    @pytest.mark.parametrize(
        "exception", sorted(_LINKING_EXCEPTIONS | _ADDED_PERMISSION_EXCEPTIONS)
    )
    def test_project_license_with_a_recognized_exception_keeps_its_pair_conflicts(self, exception):
        # The exception is a permission for those who use the project.
        for license_id, conflicting in (
            ("GPL-2.0-only", ("Apache-2.0", "GPL-3.0-only", "LGPL-3.0-only", "CDDL-1.0")),
            ("GPL-3.0-only", ("GPL-2.0-only", "CDDL-1.0", "EPL-1.0", "MPL-1.1")),
        ):
            project = f"{license_id} WITH {exception}"
            for dep_license in conflicting:
                li = _make_license_info(dep_license)
                assert check_compatibility(project, li).verdict == (
                    CompatibilityVerdict.INCOMPATIBLE
                ), (project, dep_license)
            warned = check_compatibility(project, _make_license_info("EPL-2.0"))
            assert warned.verdict == CompatibilityVerdict.WARNING
            assert check_compatibility(project, _make_license_info("MIT")).verdict == (
                CompatibilityVerdict.COMPATIBLE
            )

    @pytest.mark.parametrize("project", sorted(_DEPRECATED_WITH_IDS))
    def test_project_license_with_the_exception_in_its_id_keeps_its_pair_conflicts(self, project):
        for dep_license in ("EPL-1.0", "GPL-2.0-only" if "GPL-3.0" in project else "Apache-2.0"):
            result = check_compatibility(project, _make_license_info(dep_license))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, dep_license

    @pytest.mark.parametrize(
        "project, license_id, verdict",
        [
            ("GPL-3.0-only", "(GPL-2.0-only) WITH GCC-exception-2.0", "incompatible"),
            ("GPL-2.0-only", "((GPL-3.0-only)) WITH GCC-exception-3.1", "incompatible"),
            ("GPL-3.0-only", "MIT AND (EPL-1.0) WITH LLVM-exception", "incompatible"),
            ("MIT", "(GPL-2.0-only) WITH Classpath-exception-2.0", "warning"),
            # A group of several licenses takes no exception. It is judged as
            # every license it names applying.
            (
                "GPL-3.0-only",
                "(GPL-3.0-only AND LicenseRef-Acme-Terms) WITH Classpath-exception-2.0",
                "unknown",
            ),
            (
                "GPL-3.0-only",
                "(GPL-2.0-only OR MIT) WITH Classpath-exception-2.0",
                "incompatible",
            ),
        ],
    )
    def test_exception_after_a_group(self, project, license_id, verdict):
        li = _make_license_info(normalize_license(license_id))
        li.license_raw = license_id
        assert check_compatibility(project, li).verdict.value == verdict

    @pytest.mark.parametrize("license_id", ["OSL-3.0", "CC-BY-SA-4.0", "EUPL-1.2", "GFDL-1.3-only"])
    def test_linking_exception_on_a_license_it_was_not_written_for(self, license_id):
        for exception in _LINKING_EXCEPTIONS:
            result = self._check("MIT", f"{license_id} WITH {exception}")
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
            assert result.risk_level == RiskLevel.STRONG_COPYLEFT


class TestWithExceptionDrivesTheExitCode:
    """``licenseal check`` exits by the exception in a ``WITH`` term declared
    in a registry ``license`` field."""

    @pytest.mark.parametrize(
        "project, declared, extra_args, exit_code, verdict, risk",
        [
            ("MIT", "Apache-2.0 WITH Commons-Clause", [], 1, "unknown", "unknown"),
            ("MIT", "Apache-2.0 WITH Commons-Clause", ["--no-strict"], 0, "unknown", "unknown"),
            ("MIT", "MIT WITH GPL-3.0-only", [], 1, "unknown", "unknown"),
            # An unrecognized exception does not lower a violation.
            (
                "MIT",
                "GPL-3.0-only WITH Classpath-exception-evil",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            (
                "MIT",
                "GPL-3.0-only WITH Qt-GPL-exception-1.0",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            (
                "GPL-2.0-only",
                "Apache-2.0 WITH Commons-Clause",
                ["--no-strict"],
                1,
                "incompatible",
                "unknown",
            ),
            # Recognized exceptions: clean, a warning, a pair-level violation,
            # and the pair-level violation one exception lifts.
            ("MIT", "Apache-2.0 WITH LLVM-exception", [], 0, "compatible", "permissive"),
            (
                "MIT",
                "GPL-2.0-only WITH Classpath-exception-2.0",
                ["--no-strict"],
                0,
                "warning",
                "weak-copyleft",
            ),
            (
                "GPL-2.0-only",
                "Apache-2.0 WITH Swift-exception",
                ["--no-strict"],
                1,
                "incompatible",
                "permissive",
            ),
            ("GPL-2.0-only", "Apache-2.0 WITH LLVM-exception", [], 0, "compatible", "permissive"),
            (
                "GPL-2.0-only",
                "GPL-3.0-only WITH Classpath-exception-2.0",
                [],
                0,
                "compatible",
                "weak-copyleft",
            ),
        ],
    )
    @respx.mock
    def test_check_exit_code(
        self, tmp_path, project, declared, extra_args, exit_code, verdict, risk
    ):
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "license": project, "dependencies": {"some-lib": "1.0.0"}})
        )
        respx.get("https://registry.npmjs.org/some-lib/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": "1.0.0", "license": declared})
        )

        # The project has no lockfile; that is accepted here so that the
        # license alone decides the exit code.
        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "-f", "json", "--no-require-lockfile", *extra_args],
        )
        assert result.exit_code == exit_code
        data = json.loads(result.output[result.output.index("{") :])
        assert data["project_license"] == project
        dependency = data["dependencies"][0]
        assert dependency["license"] == declared
        assert dependency["verdict"] == verdict
        assert dependency["risk"] == risk

    @respx.mock
    def test_report_reason_names_the_exception_of_a_compound(self, tmp_path):
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "license": "MIT", "dependencies": {"some-lib": "1.0.0"}})
        )
        respx.get("https://registry.npmjs.org/some-lib/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={"version": "1.0.0", "license": "MIT AND Apache-2.0 WITH Commons-Clause"},
            )
        )
        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "-f", "json", "--no-require-lockfile"],
        )
        assert result.exit_code == 1
        dependency = json.loads(result.output[result.output.index("{") :])["dependencies"][0]
        assert (dependency["verdict"], dependency["risk"]) == ("unknown", "unknown")
        assert dependency["reason"] == (
            "some-lib uses Apache-2.0 WITH Commons-Clause AND MIT — 'Commons-Clause' is not an "
            "exception licenseal recognizes, so the terms it adds were not evaluated; manual "
            "review required"
        )


class TestDeprecatedIdBeforeWithInTheReport:
    """A deprecated GNU ID before ``WITH`` is reported as its current ID."""

    @respx.mock
    def test_dependency_review_and_project_license_show_the_current_id(self, tmp_path):
        (tmp_path / "package.json").write_text(
            json.dumps(
                {
                    "name": "app",
                    "license": "GPL-3.0+ WITH GCC-exception-3.1",
                    "dependencies": {"classpath-lib": "1.0.0", "custom-lib": "2.0.0"},
                }
            )
        )
        respx.get("https://registry.npmjs.org/classpath-lib/1.0.0").mock(
            return_value=httpx.Response(
                200, json={"version": "1.0.0", "license": "GPL-2.0 WITH Classpath-exception-2.0"}
            )
        )
        respx.get("https://registry.npmjs.org/custom-lib/2.0.0").mock(
            return_value=httpx.Response(
                200, json={"version": "2.0.0", "license": "SEE LICENSE IN terms.txt"}
            )
        )
        (tmp_path / "licenseal.review.toml").write_text(
            '[[review]]\necosystem = "npm"\npackage = "custom-lib"\nversion = "2.0.0"\n'
            'license = "LGPL-2.1+ WITH OCaml-LGPL-linking-exception"\n',
            encoding="utf-8",
        )
        result = CliRunner().invoke(
            main, ["check", "--path", str(tmp_path), "-f", "json", "--no-require-lockfile"]
        )
        assert result.exit_code == 0
        data = json.loads(result.output[result.output.index("{") :])
        assert data["project_license"] == "GPL-3.0-or-later WITH GCC-exception-3.1"
        rows = {dep["name"]: dep for dep in data["dependencies"]}
        declared = rows["classpath-lib"]
        assert declared["license"] == "GPL-2.0-only WITH Classpath-exception-2.0"
        # The declared string stays on record, and the row has a license page.
        assert declared["license_raw"] == "GPL-2.0 WITH Classpath-exception-2.0"
        assert declared["license_url"] == "https://spdx.org/licenses/GPL-2.0-only.html"
        assert (declared["verdict"], declared["risk"]) == ("compatible", "weak-copyleft")
        reviewed = rows["custom-lib"]
        assert reviewed["reviewed_license"] == "LGPL-2.1-or-later WITH OCaml-LGPL-linking-exception"
        assert reviewed["license_url"] == "https://spdx.org/licenses/LGPL-2.1-or-later.html"
        assert (reviewed["verdict"], reviewed["risk"]) == ("compatible", "weak-copyleft")


class TestDeprecatedIdPairConflicts:
    """Deprecated GNU spellings reach the pair-level rules as their current
    IDs — the bare ID as ``-only``, ``+`` as ``-or-later`` — on the
    dependency side and the project side."""

    @pytest.mark.parametrize(
        "project, deprecated, current",
        [
            ("GPL-3.0-only", "GPL-2.0 AND MIT", "GPL-2.0-only AND MIT"),
            ("GPL-3.0-only", "GPL-2.0", "GPL-2.0-only"),
            ("AGPL-3.0-only", "MIT AND GPL-2.0", "GPL-2.0-only AND MIT"),
            ("GPL-2.0-only", "GPL-3.0 AND MIT", "GPL-3.0-only AND MIT"),
            ("GPL-2.0-only", "GPL-3.0+ AND MIT", "GPL-3.0-or-later AND MIT"),
            ("GPL-2.0-only", "LGPL-3.0+", "LGPL-3.0-or-later"),
            ("GPL-2.0-only", "LGPL-3.0", "LGPL-3.0-only"),
            ("GPL-2.0-only", "AGPL-3.0", "AGPL-3.0-only"),
            (
                "GPL-2.0-only",
                "(GPL-3.0+ OR LGPL-3.0) AND MIT",
                "(GPL-3.0-or-later OR LGPL-3.0-only) AND MIT",
            ),
        ],
    )
    def test_deprecated_dep_id_conflicts_like_its_current_id(self, project, deprecated, current):
        assert normalize_license(deprecated) == current
        # As resolved, as the current ID was already handled, and as a raw
        # ``license_id`` that skipped normalization.
        for license_id in (normalize_license(deprecated), current, deprecated):
            result = check_compatibility(project, _make_license_info(license_id))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, license_id

    def test_plus_is_or_later_never_only(self):
        # ``GPL-2.0+`` carries an upgrade clause, so a GPLv3 project can take
        # it. Read as ``GPL-2.0-only`` it would be a false violation.
        for license_id in (
            "GPL-2.0+",
            "GPL-2.0+ AND MIT",
            normalize_license("GPL-2.0+"),
            normalize_license("GPL-2.0+ AND MIT"),
        ):
            result = check_compatibility("GPL-3.0-only", _make_license_info(license_id))
            assert result.verdict == CompatibilityVerdict.COMPATIBLE, license_id
        # Control: without the ``+`` the same ID is 'only' and conflicts.
        bare = check_compatibility("GPL-3.0-only", _make_license_info("GPL-2.0 AND MIT"))
        assert bare.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_or_arm_still_clears_a_deprecated_conflicting_arm(self):
        li = _make_license_info(normalize_license("MIT OR GPL-3.0"))
        assert check_compatibility("GPL-2.0-only", li).verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "project, dep",
        [
            ("GPL-2.0", "Apache-2.0"),
            ("GPL-2.0 OR MIT", "Apache-2.0"),
            ("MIT OR GPL-2.0", "Apache-2.0"),
            ("GPL-2.0", "GPL-3.0-only"),
            ("GPL-3.0", "GPL-2.0-only"),
            ("GPL-3.0+", "GPL-2.0-only"),
            ("AGPL-3.0", "GPL-2.0-only"),
            ("GPL-3.0", "EPL-1.0"),
        ],
    )
    def test_deprecated_project_id_conflicts_like_its_current_id(self, project, dep):
        result = check_compatibility(project, _make_license_info(dep))
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, (project, dep)

    @pytest.mark.parametrize(
        "project, dep",
        [
            ("GPL-2.0+", "Apache-2.0"),
            ("GPL-2.0+ OR MIT", "Apache-2.0"),
            ("GPL-2.0+", "GPL-3.0-only"),
        ],
    )
    def test_project_plus_is_or_later_never_only(self, project, dep):
        result = check_compatibility(project, _make_license_info(dep))
        assert result.verdict == CompatibilityVerdict.COMPATIBLE, (project, dep)

    def test_report_names_the_project_license_by_its_current_id(self):
        assert analyze("GPL-2.0", []).project_license == "GPL-2.0-only"
        assert analyze("GPL-2.0+ OR MIT", []).project_license == "GPL-2.0-or-later OR MIT"
        assert analyze("GPL-2.0 WITH Classpath-exception-2.0", []).project_license == (
            "GPL-2.0-only WITH Classpath-exception-2.0"
        )

    # Every spelling the rewrite touches: a bare ID whose ``-only`` form is a
    # listed license, and a ``+`` ID whose ``-or-later`` form is.
    _DEPRECATED_SPELLINGS = sorted(
        {i.removesuffix("-only") for i in KNOWN_SPDX_IDS if i.endswith("-only")}
        | {i.removesuffix("-or-later") + "+" for i in KNOWN_SPDX_IDS if i.endswith("-or-later")}
    )

    @pytest.mark.parametrize(
        "exception",
        ["GCC-exception-3.1", "Made-Up-exception", "Classpath-exception-2.0"],
        ids=["added-permission", "unrecognized", "classpath"],
    )
    @pytest.mark.parametrize("project", ["MIT", "GPL-2.0-only", "GPL-3.0-only"])
    def test_deprecated_id_before_with_is_judged_like_its_current_id(self, project, exception):
        # The term is shown with the current ID. Its verdict and risk class
        # are those of the deprecated spelling judged as declared.
        assert {"GPL-2.0", "GPL-2.0+", "GPL-3.0", "LGPL-2.1+", "AGPL-3.0", "GFDL-1.3"} <= set(
            self._DEPRECATED_SPELLINGS
        )
        verdicts = set()
        for deprecated in self._DEPRECATED_SPELLINGS:
            declared = f"{deprecated} WITH {exception}"
            current = f"{canonical_license_id(deprecated)} WITH {exception}"
            assert current != declared
            assert normalize_license(declared) == current
            as_declared = check_compatibility(project, _make_license_info(declared))
            as_shown = check_compatibility(project, _make_license_info(current))
            assert (as_shown.verdict, as_shown.risk_level) == (
                as_declared.verdict,
                as_declared.risk_level,
            ), declared
            verdicts.add(as_shown.verdict)
        # The licenses differ in class, so the comparison is not of one
        # verdict with itself throughout.
        assert len(verdicts) > 1

    @pytest.mark.parametrize(
        "project",
        [
            "GPL-2.0 WITH Classpath-exception-2.0",
            "GPL-3.0+ WITH GCC-exception-3.1",
            "GPL-2.0 WITH Made-Up-exception",
        ],
    )
    def test_deprecated_project_id_before_with_is_judged_like_its_current_id(self, project):
        # ``check_compatibility`` judges against the normalized project
        # license; the declared spelling is handed to the matrix directly for
        # the comparison.
        assert normalize_license(project) != project
        declared_risk = _project_compat_risk(project)
        verdicts = set()
        for dep in (
            "MIT",
            "Apache-2.0",
            "GPL-2.0-only",
            "GPL-3.0-only",
            "AGPL-3.0-only",
            "EPL-1.0",
        ):
            as_declared = _check_compat(project, declared_risk, _make_license_info(dep))
            as_shown = check_compatibility(project, _make_license_info(dep))
            assert (as_shown.verdict, as_shown.risk_level) == (
                as_declared.verdict,
                as_declared.risk_level,
            ), dep
            verdicts.add(as_shown.verdict)
        assert len(verdicts) > 1

    def test_survivor_of_a_collapsed_pair_conflicts_like_its_current_id(self):
        # In a deps.dev array, ``LGPL-3.0`` beside ``GPL-3.0`` collapses to
        # its LGPL entry, which a GPL-2.0-only project cannot take.
        entries = [normalize_license(entry) for entry in ("LGPL-3.0", "GPL-3.0")]
        li = _make_license_info(conjoin_licenses(collapse_bundled_license_pairs(entries)))
        assert li.license_id == "LGPL-3.0-only"
        assert check_compatibility("GPL-2.0-only", li).verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_written_conjunction_of_lgpl_and_gpl_binds_both(self):
        # The same two licenses in an expression a publisher wrote, or in a
        # review entry, are both binding: a violation for a permissive
        # project, where the LGPL alone is a warning.
        li = _make_license_info(normalize_license("GPL-3.0-only AND LGPL-3.0-only"))
        assert li.license_id == "GPL-3.0-only AND LGPL-3.0-only"
        assert check_compatibility("MIT", li).verdict == CompatibilityVerdict.INCOMPATIBLE
        reviewed = _make_license_info("UNKNOWN")
        reviewed.reviewed_license_id = normalize_license("GPL-3.0-only AND LGPL-3.0-only")
        assert check_compatibility("MIT", reviewed).verdict == CompatibilityVerdict.INCOMPATIBLE
        alone = _make_license_info("LGPL-3.0-only")
        assert check_compatibility("MIT", alone).verdict == CompatibilityVerdict.WARNING

    def test_written_cddl_gpl_classpath_conjunction_binds_both(self):
        # CDDL-1.0 is a pair-level violation in a GPL project. The dual
        # license escapes it through the GPL arm; a written AND does not.
        both = _make_license_info(
            normalize_license("CDDL-1.0 AND GPL-2.0-with-classpath-exception")
        )
        assert check_compatibility("GPL-3.0-only", both).verdict == (
            CompatibilityVerdict.INCOMPATIBLE
        )
        either = _make_license_info(
            normalize_license("CDDL-1.0 OR GPL-2.0-with-classpath-exception")
        )
        assert check_compatibility("GPL-3.0-only", either).verdict == (
            CompatibilityVerdict.COMPATIBLE
        )

    def test_permissive_project_verdicts_are_the_control(self):
        # The risk class comes from the ID's family prefix, so a permissive
        # project already judged the deprecated spellings correctly.
        for dep, expected in (
            ("GPL-2.0 AND MIT", CompatibilityVerdict.INCOMPATIBLE),
            ("LGPL-3.0+", CompatibilityVerdict.WARNING),
            ("AGPL-3.0", CompatibilityVerdict.INCOMPATIBLE),
        ):
            for license_id in (dep, normalize_license(dep)):
                result = check_compatibility("MIT", _make_license_info(license_id))
                assert result.verdict == expected, license_id


class TestDeprecatedWithIdVerdicts:
    """A deprecated ``<license>-with-<exception>`` ID is judged as the
    expression SPDX replaced it with: as a dependency's license, as an operand
    of an expression, and as the project license. It is shown as declared."""

    _ROWS = sorted(_DEPRECATED_WITH_IDS.items())

    def test_every_deprecated_with_id_has_a_row(self):
        assert [deprecated for deprecated, _ in self._ROWS] == [
            "GPL-2.0-with-GCC-exception",
            "GPL-2.0-with-autoconf-exception",
            "GPL-2.0-with-bison-exception",
            "GPL-2.0-with-classpath-exception",
            "GPL-2.0-with-font-exception",
            "GPL-3.0-with-GCC-exception",
            "GPL-3.0-with-autoconf-exception",
        ]

    @pytest.mark.parametrize("deprecated, current", _ROWS)
    def test_row_names_a_listed_license_and_a_recognized_exception(self, deprecated, current):
        license_id, _, exception = current.partition(" WITH ")
        assert deprecated not in KNOWN_SPDX_IDS
        assert license_id in KNOWN_SPDX_IDS
        assert exception in _LINKING_EXCEPTIONS | _ADDED_PERMISSION_EXCEPTIONS
        # The ID spells out both halves of the expression it stands for.
        gnu_license, _, exception_stem = deprecated.partition("-with-")
        assert license_id == f"{gnu_license}-only"
        assert exception.lower().startswith(exception_stem.lower())

    @pytest.mark.parametrize(
        "project",
        [
            "MIT",
            "Apache-2.0",
            "MPL-2.0",
            "GPL-2.0-only",
            "GPL-2.0-or-later",
            "GPL-3.0-only",
            "AGPL-3.0-only",
            "Proprietary",
            "GPL-2.0-only OR MIT",
        ],
    )
    def test_dependency_is_judged_like_its_current_spelling(self, project):
        verdicts = set()
        for deprecated, current in self._ROWS:
            for template in (
                "{}",
                "{} AND MIT",
                "MIT OR {}",
                "({} OR Apache-2.0) AND MIT",
                "{} AND CustomLicense",
            ):
                declared = normalize_license(template.format(deprecated))
                assert deprecated in declared
                control = normalize_license(template.format(current))
                got = check_compatibility(project, _make_license_info(declared))
                want = check_compatibility(project, _make_license_info(control))
                assert (got.verdict, got.risk_level) == (want.verdict, want.risk_level), declared
                # Same rule, same wording: only the license shown differs.
                assert got.reason == want.reason.replace(current, deprecated), declared
                verdicts.add(got.verdict)
        assert len(verdicts) > 1

    @pytest.mark.parametrize(
        "project, deprecated",
        [
            ("GPL-2.0-only", "GPL-3.0-with-GCC-exception"),
            ("GPL-2.0-only", "GPL-3.0-with-autoconf-exception"),
            ("GPL-3.0-only", "GPL-2.0-with-GCC-exception"),
            ("GPL-3.0-only", "GPL-2.0-with-autoconf-exception"),
            ("GPL-3.0-only", "GPL-2.0-with-bison-exception"),
            ("GPL-3.0-only", "GPL-2.0-with-font-exception"),
            ("AGPL-3.0-only", "GPL-2.0-with-GCC-exception"),
        ],
    )
    def test_version_conflict_of_the_license_is_a_violation(self, project, deprecated):
        for license_id in (deprecated, f"MIT AND {deprecated}", f"({deprecated})"):
            result = check_compatibility(project, _make_license_info(license_id))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, license_id
            assert result.risk_level == RiskLevel.STRONG_COPYLEFT
        # The conflict is that of the license the ID names.
        bare = _DEPRECATED_WITH_IDS[deprecated].partition(" WITH ")[0]
        assert check_compatibility(project, _make_license_info(bare)).verdict == (
            CompatibilityVerdict.INCOMPATIBLE
        )

    def test_classpath_id_keeps_its_linking_exception(self):
        # The one row whose exception changes the risk class and lifts the
        # conflicts of its license.
        for project, verdict in (
            ("MIT", CompatibilityVerdict.WARNING),
            ("GPL-3.0-only", CompatibilityVerdict.COMPATIBLE),
            ("AGPL-3.0-only", CompatibilityVerdict.COMPATIBLE),
        ):
            result = check_compatibility(
                project, _make_license_info("GPL-2.0-with-classpath-exception")
            )
            assert (result.verdict, result.risk_level) == (verdict, RiskLevel.WEAK_COPYLEFT)

    def test_plus_suffix_is_the_or_later_license(self):
        # ``+`` on the ID is the upgrade clause of its license, which a GPLv3
        # project can use and a GPL-2.0-only project gains nothing from.
        later = check_compatibility(
            "GPL-3.0-only", _make_license_info("GPL-2.0-with-GCC-exception+")
        )
        assert later.verdict == CompatibilityVerdict.COMPATIBLE
        only = check_compatibility("GPL-3.0-only", _make_license_info("GPL-2.0-with-GCC-exception"))
        assert only.verdict == CompatibilityVerdict.INCOMPATIBLE
        newer = check_compatibility(
            "GPL-2.0-only", _make_license_info("GPL-3.0-with-GCC-exception+")
        )
        assert newer.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert classify_risk("GPL-2.0-with-classpath-exception+") == RiskLevel.WEAK_COPYLEFT

    def test_exception_written_after_the_id_is_not_read(self):
        # The ID already carries its exception, so a second one is text nobody
        # evaluated: it lifts none of the license's conflicts.
        for declared in (
            "GPL-3.0-with-GCC-exception WITH Classpath-exception-2.0",
            "GPL-3.0-only WITH GCC-exception-3.1 WITH Classpath-exception-2.0",
        ):
            result = check_compatibility("GPL-2.0-only", _make_license_info(declared))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, declared
            assert result.risk_level == RiskLevel.STRONG_COPYLEFT

    @pytest.mark.parametrize("deprecated, current", _ROWS)
    def test_project_license_is_judged_like_its_current_spelling(self, deprecated, current):
        verdicts = set()
        for template in ("{}", "{} OR MIT", "{} AND MIT", "({})"):
            project, control = template.format(deprecated), template.format(current)
            # The project license is reported as declared.
            assert deprecated in analyze(project, []).project_license
            assert is_recognised_project_license(project)
            for dep in (
                "MIT",
                "Apache-2.0",
                "LGPL-3.0-only",
                "EPL-1.0",
                "GPL-2.0-only",
                "GPL-3.0-only",
                "AGPL-3.0-only",
                "MIT AND CustomLicense",
            ):
                got = check_compatibility(project, _make_license_info(dep))
                want = check_compatibility(control, _make_license_info(dep))
                assert (got.verdict, got.risk_level) == (want.verdict, want.risk_level), (
                    project,
                    dep,
                )
                assert got.reason == want.reason.replace(current, deprecated), (project, dep)
                verdicts.add(got.verdict)
        assert len(verdicts) > 1


class TestDeprecatedWithIdDrivesTheExitCode:
    """``licenseal check`` exits by the license and exception a deprecated
    ``-with-`` ID stands for, and reports the ID as the registry declared it."""

    @pytest.mark.parametrize(
        "project, declared, extra_args, exit_code, verdict, risk",
        [
            (
                "GPL-2.0-only",
                "GPL-3.0-with-GCC-exception",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            # The current spelling is the control.
            (
                "GPL-2.0-only",
                "GPL-3.0-only WITH GCC-exception-3.1",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            (
                "GPL-2.0-only",
                "GPL-3.0-with-autoconf-exception",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            (
                "GPL-3.0-only",
                "GPL-2.0-with-GCC-exception",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            (
                "GPL-3.0-only",
                "GPL-2.0-with-autoconf-exception",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            (
                "GPL-3.0-only",
                "GPL-2.0-with-bison-exception",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            (
                "GPL-3.0-only",
                "GPL-2.0-with-font-exception",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            # As an operand of an expression.
            (
                "GPL-2.0-only",
                "GPL-3.0-with-GCC-exception AND MIT",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
            # The license at the project's own version, and the one exception
            # that lifts the conflict, pass strict mode.
            ("GPL-2.0-only", "GPL-2.0-with-GCC-exception", [], 0, "compatible", "strong-copyleft"),
            (
                "GPL-3.0-only",
                "GPL-2.0-with-classpath-exception",
                [],
                0,
                "compatible",
                "weak-copyleft",
            ),
            # As the project license.
            ("GPL-3.0-with-GCC-exception", "MIT", [], 0, "compatible", "permissive"),
            (
                "GPL-3.0-with-GCC-exception",
                "AGPL-3.0-only",
                ["--no-strict"],
                0,
                "warning",
                "network-copyleft",
            ),
            (
                "GPL-2.0-with-classpath-exception",
                "GPL-3.0-only",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
            ),
        ],
    )
    @respx.mock
    def test_check_exit_code(
        self, tmp_path, project, declared, extra_args, exit_code, verdict, risk
    ):
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "license": project, "dependencies": {"some-lib": "1.0.0"}})
        )
        respx.get("https://registry.npmjs.org/some-lib/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": "1.0.0", "license": declared})
        )

        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "-f", "json", "--no-require-lockfile", *extra_args],
        )
        assert result.exit_code == exit_code
        data = json.loads(result.output[result.output.index("{") :])
        assert data["project_license"] == project
        dependency = data["dependencies"][0]
        assert dependency["license"] == dependency["detected_license"] == declared
        assert dependency["verdict"] == verdict
        assert dependency["risk"] == risk


class TestOrArmJudgedWhole:
    """An ``OR`` dependency takes the verdict of one arm judged as a whole —
    risk class, pair-level conflict and unresolved licenses together. Two arms
    cannot each supply the half of a clean verdict that the other lacks."""

    _STRICTNESS = {
        CompatibilityVerdict.COMPATIBLE: 0,
        CompatibilityVerdict.WARNING: 1,
        CompatibilityVerdict.UNKNOWN: 2,
        CompatibilityVerdict.INCOMPATIBLE: 3,
    }

    @staticmethod
    def _check(project: str, license_id: str, group: DependencyGroup = DependencyGroup.PROD):
        return check_compatibility(project, _make_license_info(license_id, name="dep", group=group))

    @pytest.mark.parametrize(
        "project, arms, expected",
        [
            (
                "GPL-2.0-only",
                {
                    "Apache-2.0": CompatibilityVerdict.INCOMPATIBLE,
                    "GPL-2.0-only AND CustomLicense": CompatibilityVerdict.UNKNOWN,
                },
                CompatibilityVerdict.INCOMPATIBLE,
            ),
            (
                "GPL-2.0-only",
                {
                    "Apache-2.0": CompatibilityVerdict.INCOMPATIBLE,
                    "EUPL-1.2": CompatibilityVerdict.WARNING,
                },
                CompatibilityVerdict.WARNING,
            ),
            (
                "GPL-3.0-only",
                {
                    "EPL-1.0": CompatibilityVerdict.INCOMPATIBLE,
                    "AGPL-3.0-only": CompatibilityVerdict.WARNING,
                },
                CompatibilityVerdict.WARNING,
            ),
            (
                "GPL-3.0-only",
                {
                    "GPL-2.0-only": CompatibilityVerdict.INCOMPATIBLE,
                    "AGPL-3.0-only": CompatibilityVerdict.WARNING,
                },
                CompatibilityVerdict.WARNING,
            ),
            (
                # No pair entry involved: the unresolved operand rules one arm
                # out, the matrix cell flags the other.
                "GPL-3.0-only",
                {
                    "AGPL-3.0-only": CompatibilityVerdict.WARNING,
                    "GPL-3.0-only AND CustomLicense": CompatibilityVerdict.UNKNOWN,
                },
                CompatibilityVerdict.WARNING,
            ),
            (
                "GPL-3.0-only",
                {
                    "EPL-2.0": CompatibilityVerdict.WARNING,
                    "GPL-3.0-only AND CustomLicense": CompatibilityVerdict.UNKNOWN,
                },
                CompatibilityVerdict.WARNING,
            ),
        ],
    )
    def test_no_arm_compatible_on_its_own_means_not_compatible(self, project, arms, expected):
        # Single-arm controls: neither arm is compatible when it is the whole
        # license.
        for arm, verdict in arms.items():
            assert self._check(project, arm).verdict == verdict, arm
        operands = [f"({arm})" if " " in arm else arm for arm in arms]
        for ordered in (operands, operands[::-1]):
            assert self._check(project, " OR ".join(ordered)).verdict == expected, ordered

    def test_arm_with_an_unresolved_operand_is_not_elected_over_a_resolved_one(self):
        # The resolved arm is a definite conflict and the other arm needs
        # review. The dependency stays a violation rather than dropping to a
        # verdict that --no-strict would pass.
        result = self._check("GPL-2.0-only", "Apache-2.0 OR (GPL-2.0-only AND CustomLicense)")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "GPLv2-incompatible" in result.reason

    def test_reason_names_the_risk_class_of_the_arm_taken(self):
        result = self._check("GPL-3.0-only", "Apache-1.1 OR AGPL-3.0-only")
        assert result.reason == (
            "dep uses Apache-1.1 OR AGPL-3.0-only — network copyleft license — "
            "copyleft extends to network use (SaaS). Review whether this is "
            "acceptable for your GPL-3.0-only project"
        )

    def test_reason_keeps_the_dependencys_own_class_where_it_gives_the_same_verdict(self):
        # The project takes the GPL arm, and a permissive dependency would be
        # compatible too, so the reason still names the dependency's own class.
        compatible = self._check("GPL-2.0-only", "Apache-2.0 OR GPL-2.0-only")
        assert compatible.verdict == CompatibilityVerdict.COMPATIBLE
        assert compatible.reason == "Apache-2.0 OR GPL-2.0-only is permissive license"
        # Under a permissive project either copyleft class is a violation.
        violation = self._check("MIT", "AGPL-1.0-only OR (GPL-2.0-only AND CustomLicense)")
        assert violation.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert violation.risk_level == RiskLevel.STRONG_COPYLEFT
        assert "(strong copyleft license" in violation.reason

    def test_risk_level_stays_the_dependencys_own(self):
        # The risk level is the dependency's least restrictive choice under
        # every project license, including one that cannot take that choice.
        for license_id, risk in (
            ("Apache-2.0 OR AGPL-1.0-only", RiskLevel.PERMISSIVE),
            ("Apache-2.0 OR (GPL-2.0-only AND CustomLicense)", RiskLevel.PERMISSIVE),
            ("EPL-1.0 OR AGPL-3.0-only", RiskLevel.WEAK_COPYLEFT),
            ("AGPL-3.0-only OR (GPL-3.0-only AND CustomLicense)", RiskLevel.STRONG_COPYLEFT),
        ):
            for project in ("MIT", "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"):
                assert self._check(project, license_id).risk_level == risk, (project, license_id)

    def test_or_nested_in_an_and_is_judged_the_same_way(self):
        nested = self._check("GPL-3.0-only", "(Apache-1.1 OR AGPL-3.0-only) AND MIT")
        assert nested.verdict == CompatibilityVerdict.WARNING
        assert "network copyleft license" in nested.reason
        electable = self._check("GPL-3.0-only", "(Apache-1.1 OR GPL-3.0-only) AND MIT")
        assert electable.verdict == CompatibilityVerdict.COMPATIBLE

    def test_dev_dependency_downgrade_applies_to_the_arm_taken(self):
        result = self._check(
            "GPL-2.0-only",
            "Apache-2.0 OR (GPL-2.0-only AND CustomLicense)",
            group=DependencyGroup.DEV,
        )
        assert result.verdict == CompatibilityVerdict.WARNING
        assert "dev-only" in result.reason

    def test_dev_downgrade_stops_at_unknown_under_an_unclassified_project_license(self):
        # The project license has no matrix row, so every verdict starts at
        # UNKNOWN. A pair violation raises a prod dependency to INCOMPATIBLE;
        # for a dev dependency the downgrade stops at UNKNOWN, level with a
        # dev dependency that has no conflict at all.
        project = "(GPL-2.0-only OR MIT) AND SomeUnrecognizedLicense"
        for license_id in ("Apache-2.0", "Apache-2.0 OR (GPL-2.0-only AND CustomLicense)"):
            prod = self._check(project, license_id)
            assert prod.verdict == CompatibilityVerdict.INCOMPATIBLE, license_id
            dev = self._check(project, license_id, group=DependencyGroup.DEV)
            assert dev.verdict == CompatibilityVerdict.UNKNOWN, license_id
            assert "GPLv2-incompatible" in dev.reason
        clean = self._check(project, "MIT", group=DependencyGroup.DEV)
        assert clean.verdict == CompatibilityVerdict.UNKNOWN

    @pytest.mark.parametrize(
        "project, violating_arm",
        [
            ("GPL-2.0-only", "Apache-2.0"),
            ("GPL-2.0-only", "GPL-3.0-only"),
            ("GPL-3.0-only", "GPL-2.0-only"),
            ("GPL-3.0-only", "CDDL-1.0"),
        ],
    )
    def test_arm_with_a_pair_warning_is_taken_over_one_with_a_pair_violation(
        self, project, violating_arm
    ):
        # Every arm has a pair-level conflict. The project can take the
        # EPL-2.0 arm, whose conflict is a warning, and the other arm's
        # violation does not follow it there.
        assert self._check(project, violating_arm).verdict == CompatibilityVerdict.INCOMPATIBLE
        alone = self._check(project, "EPL-2.0")
        assert alone.verdict == CompatibilityVerdict.WARNING
        for license_id in (f"{violating_arm} OR EPL-2.0", f"EPL-2.0 OR {violating_arm}"):
            result = self._check(project, license_id)
            assert result.verdict == CompatibilityVerdict.WARNING, license_id
            assert result.reason == alone.reason.replace("EPL-2.0 —", f"{license_id} —")

    def test_conflict_on_an_unresolved_arm_does_not_reach_the_arm_taken(self):
        for license_id in (
            "EPL-2.0 OR (Apache-2.0 AND CustomLicense)",
            "(Apache-2.0 AND CustomLicense) OR EPL-2.0",
        ):
            result = self._check("GPL-2.0-only", license_id)
            assert result.verdict == CompatibilityVerdict.WARNING, license_id
            assert "secondary license" in result.reason

    def test_no_fully_resolved_arm_routes_every_unresolved_license_to_review(self):
        # The GPL arm has a known risk class and no pair conflict, so the
        # other arm's conflict does not stand; both custom licenses do.
        result = self._check(
            "GPL-2.0-only",
            "(GPL-2.0-only AND CustomLicense) OR (Apache-2.0 AND OtherCustomLicense)",
        )
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "cannot avoid CustomLicense, OtherCustomLicense" in result.reason

    def test_no_fully_resolved_arm_keeps_a_conflict_no_known_arm_escapes(self):
        result = self._check("GPL-2.0-only", "(Apache-2.0 AND CustomLicense) OR OtherCustomLicense")
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert "GPLv2-incompatible" in result.reason

    def test_electable_arm_still_clears_the_dependency(self):
        for project, license_id in (
            ("GPL-2.0-only", "MIT OR GPL-3.0-only"),
            ("GPL-2.0-only", "Apache-2.0 OR GPL-2.0-only"),
            ("GPL-3.0-only", "GPL-2.0-only OR GPL-3.0-only"),
            ("GPL-3.0-only", "EPL-1.0 OR LGPL-2.1-only"),
            ("MIT", "MIT OR CustomLicense"),
        ):
            assert self._check(project, license_id).verdict == CompatibilityVerdict.COMPATIBLE

    def test_project_license_with_an_exception_elects_like_its_bare_license(self):
        for project in ("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only"):
            conflicting = self._check(project, "Apache-2.0")
            assert conflicting.verdict == CompatibilityVerdict.INCOMPATIBLE
            choice = self._check(project, "Apache-2.0 OR MIT")
            assert choice.verdict == CompatibilityVerdict.COMPATIBLE
            unresolved = self._check(project, "MIT AND CustomLicense")
            assert unresolved.verdict == CompatibilityVerdict.UNKNOWN

    _LEAVES = (
        "MIT",
        "Apache-2.0",
        "LGPL-2.1-only",
        "MPL-2.0",
        "EPL-1.0",
        "EPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "AGPL-1.0-only",
        "AGPL-3.0-only",
        "CustomLicense",
        "Proprietary",
        "GPL-3.0-only WITH Classpath-exception-2.0",
    )
    # Operands for the compound arms: each matrix column, both pair-level
    # verdicts, and an unresolved license.
    _BINDING = (
        "MIT",
        "Apache-2.0",
        "EPL-2.0",
        "GPL-2.0-only",
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "CustomLicense",
    )
    # Single-license projects from every matrix row, multi-licensed projects
    # with at most one GPL-family arm, and a license with a GPL-family arm
    # but no matrix row.
    _PROJECTS = (
        "MIT",
        "Apache-2.0",
        "MPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "Proprietary",
        "BUSL-1.1",
        "SomeUnrecognizedLicense",
        "MIT OR Apache-2.0",
        "GPL-2.0-only OR Proprietary",
        "AGPL-3.0-only OR Proprietary",
        "GPL-2.0-only WITH Classpath-exception-2.0",
        "(GPL-2.0-only OR MIT) AND SomeUnrecognizedLicense",
    )

    @pytest.mark.parametrize("project", _PROJECTS)
    @pytest.mark.parametrize("group", [DependencyGroup.PROD, DependencyGroup.DEV])
    def test_compound_is_never_more_lenient_than_its_best_arm(self, project, group):
        # Arms are single licenses and AND-compounds; each arm's own verdict
        # comes from the public function.
        conjunctions = [f"({a} AND {b})" for a, b in itertools.combinations(self._BINDING, 2)]
        own = {
            arm: self._STRICTNESS[self._check(project, arm, group).verdict]
            for arm in (*self._LEAVES, *conjunctions)
        }
        for a, b in itertools.combinations(own, 2):
            compound = self._check(project, f"{a} OR {b}", group)
            assert self._STRICTNESS[compound.verdict] >= min(own[a], own[b]), (a, b)
        for a, b, c in itertools.combinations(self._BINDING, 3):
            compound = self._check(project, f"{a} OR {b} OR {c}", group)
            assert self._STRICTNESS[compound.verdict] >= min(own[a], own[b], own[c]), (a, b, c)

    @pytest.mark.parametrize(
        "project",
        [
            "MIT",
            "Apache-2.0",
            "MPL-2.0",
            "GPL-2.0-only",
            "GPL-2.0-or-later",
            "GPL-3.0-only",
            "AGPL-3.0-only",
            "Proprietary",
        ],
    )
    def test_compound_is_never_stricter_than_its_best_arm_that_resolved(self, project):
        # The counterpart of the test above, for a project under one license:
        # the choice the project takes is judged as it is when it is the
        # whole license. An arm that is unknown on its own did not resolve
        # and is never the one taken. Production dependencies only: for a
        # dev dependency a lone ``Proprietary`` is a warning, not unknown.
        unknown = self._STRICTNESS[CompatibilityVerdict.UNKNOWN]
        conjunctions = [f"({a} AND {b})" for a, b in itertools.combinations(self._BINDING, 2)]
        own = {
            arm: self._STRICTNESS[self._check(project, arm).verdict]
            for arm in (*self._LEAVES, *conjunctions)
        }

        def best_resolved(*arms: str) -> int:
            return min((own[arm] for arm in arms if own[arm] != unknown), default=unknown)

        for a, b in itertools.combinations(own, 2):
            compound = self._check(project, f"{a} OR {b}")
            assert self._STRICTNESS[compound.verdict] <= best_resolved(a, b), (a, b)
        for a, b, c in itertools.combinations(self._BINDING, 3):
            compound = self._check(project, f"{a} OR {b} OR {c}")
            assert self._STRICTNESS[compound.verdict] <= best_resolved(a, b, c), (a, b, c)

    @pytest.mark.parametrize("project", _PROJECTS)
    def test_and_keeps_the_obligations_of_every_operand(self, project):
        # An OR operand of an AND is no more lenient inside the AND than on
        # its own, whatever it is combined with.
        choices = [f"({a} OR {b})" for a, b in itertools.combinations(self._LEAVES, 2)]
        own = {
            operand: self._STRICTNESS[self._check(project, operand).verdict]
            for operand in (*self._BINDING, *choices)
        }
        for choice in choices:
            for leaf in self._BINDING:
                compound = self._check(project, f"{choice} AND {leaf}")
                assert self._STRICTNESS[compound.verdict] >= max(own[choice], own[leaf]), (
                    choice,
                    leaf,
                )

    def test_project_with_two_gpl_family_arms_elects_per_project_arm(self):
        # A multi-licensed project distributes under each arm separately, and
        # the dependency is judged against each one: it can take its
        # GPL-2.0-only arm for the project's GPL-2.0-only arm and its
        # GPL-3.0-only arm for the other. Either dependency arm as the whole
        # license fails one project arm.
        project = "GPL-2.0-only OR GPL-3.0-only"
        for arm in ("GPL-2.0-only", "GPL-3.0-only"):
            assert self._check(project, arm).verdict == CompatibilityVerdict.INCOMPATIBLE, arm
        both = self._check(project, "GPL-2.0-only OR GPL-3.0-only")
        assert both.verdict == CompatibilityVerdict.COMPATIBLE
        # An arm that fails the same project arm either way is not rescued.
        neither = self._check(project, "GPL-3.0-only OR AGPL-3.0-only")
        assert neither.verdict == CompatibilityVerdict.INCOMPATIBLE


class TestOrArmVerdictDrivesTheExitCode:
    """``licenseal check`` on a GPL-2.0-only project exits by the verdict of
    the arm the project can take, not by a mix of two arms."""

    @pytest.mark.parametrize(
        "declared, extra_args, exit_code, verdict, risk",
        [
            # Strict mode fails on the warning from the only arm left.
            ("Apache-2.0 OR EUPL-1.2", [], 1, "warning", "permissive"),
            # Single-arm controls.
            ("Apache-2.0", [], 1, "incompatible", "permissive"),
            ("EUPL-1.2", [], 1, "warning", "strong-copyleft"),
            # --no-strict passes a warning and never a violation.
            ("Apache-2.0 OR EUPL-1.2", ["--no-strict"], 0, "warning", "permissive"),
            (
                "Apache-2.0 OR (GPL-2.0-only AND CustomLicense)",
                ["--no-strict"],
                1,
                "incompatible",
                "permissive",
            ),
            # An arm the project can take whole still clears the dependency.
            ("Apache-2.0 OR GPL-2.0-only", [], 0, "compatible", "permissive"),
        ],
    )
    @respx.mock
    def test_check_exit_code(self, tmp_path, declared, extra_args, exit_code, verdict, risk):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            license = "GPL-2.0-only"
            dependencies = ["some-lib"]
            """)
        )
        payload = {
            "info": {
                "license": declared,
                "version": "1.0.0",
                "classifiers": [],
                "requires_dist": [],
            }
        }
        for url in (
            "https://pypi.org/pypi/some-lib/json",
            "https://pypi.org/pypi/some-lib/1.0.0/json",
        ):
            respx.get(url).mock(return_value=httpx.Response(200, json=payload))

        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "--no-require-lockfile", "-f", "json", *extra_args],
        )
        assert result.exit_code == exit_code
        data = json.loads(result.output[result.output.index("{") :])
        assert data["project_license"] == "GPL-2.0-only"
        assert data["dependencies"][0]["verdict"] == verdict
        assert data["dependencies"][0]["risk"] == risk


class TestOrVerdictIsThatOfItsBestChoice:
    """``licenseal check`` gives a dependency under an ``OR`` expression the
    verdict of the choice that suits the project best. Each scan reports the
    expression and every one of its choices as a dependency of its own, and
    the verdict expected for the expression is computed from those rows."""

    # Project license -> the choices of each ``OR`` expression scanned under it.
    _CHOICES = {
        "GPL-2.0-only": [
            ("Apache-2.0", "EPL-2.0"),
            ("GPL-3.0-only", "EPL-2.0"),
            ("Apache-2.0", "GPL-2.0-only AND CustomLicense"),
            ("Apache-2.0", "AGPL-1.0-only"),
            ("GPL-3.0-only", "Proprietary"),
            ("Apache-2.0", "MIT"),
            ("Apache-2.0 AND MIT", "GPL-3.0-only"),
            ("Apache-2.0", "GPL-2.0-only"),
            ("Apache-2.0", "LGPL-2.1-only"),
            ("Apache-2.0", "CustomLicense"),
            ("GPL-3.0-only", "MIT AND CustomLicense"),
            ("Apache-2.0", "MPL-2.0"),
            ("Apache-2.0", "EPL-1.0"),
            ("Apache-2.0", "CDDL-1.0"),
            ("Apache-2.0", "LGPL-3.0-only"),
            ("Apache-2.0", "AGPL-3.0-only"),
            ("EPL-2.0", "MIT"),
            ("EPL-2.0", "Apache-2.0 AND CustomLicense"),
            ("Apache-2.0", "EPL-2.0", "GPL-3.0-only"),
        ],
        "GPL-3.0-only": [
            ("GPL-2.0-only", "EPL-2.0"),
            ("CDDL-1.0", "EPL-2.0"),
            ("EPL-1.0", "AGPL-3.0-only"),
            ("GPL-2.0-only", "AGPL-3.0-only"),
            ("AGPL-3.0-only", "GPL-3.0-only AND CustomLicense"),
            ("GPL-2.0-only", "MIT"),
            ("EPL-1.0", "CDDL-1.0"),
            ("GPL-2.0-only", "MPL-2.0"),
        ],
        "MIT": [
            ("AGPL-3.0-only", "Proprietary"),
            ("GPL-3.0-only", "MIT AND CustomLicense"),
            ("GPL-3.0-only", "LGPL-3.0-only"),
            ("GPL-3.0-only", "Apache-2.0"),
            ("GPL-3.0-only AND CustomLicense", "LGPL-3.0-only"),
            ("GPL-3.0-only AND CustomLicense", "Proprietary"),
            ("CustomLicense", "Proprietary"),
        ],
        "AGPL-3.0-only": [
            ("GPL-2.0-only", "Apache-2.0"),
            ("GPL-2.0-only", "Apache-2.0 AND CustomLicense"),
        ],
        "LGPL-2.1-only": [
            ("Apache-2.0", "GPL-3.0-only"),
            ("GPL-2.0-only", "MIT AND CustomLicense"),
        ],
        "LGPL-3.0-only": [
            ("GPL-2.0-only", "EPL-2.0"),
        ],
    }
    _MOST_LENIENT_FIRST = ("compatible", "warning", "incompatible")

    @classmethod
    def _expected(cls, choice_verdicts: list[str]) -> str:
        """The most lenient verdict among the choices that resolved.

        A choice that is unknown as a license of its own did not resolve,
        and is never the one taken; when none resolved the expression is
        unknown.
        """
        resolved = [verdict for verdict in choice_verdicts if verdict != "unknown"]
        return min(resolved, key=cls._MOST_LENIENT_FIRST.index, default="unknown")

    @staticmethod
    def _expression(choices: tuple[str, ...]) -> str:
        return " OR ".join(f"({choice})" if " " in choice else choice for choice in choices)

    @pytest.mark.parametrize("project", sorted(_CHOICES))
    @respx.mock
    def test_expression_has_the_verdict_of_its_best_choice(self, tmp_path, project):
        declared = list(
            dict.fromkeys(
                license_string
                for choices in self._CHOICES[project]
                for license_string in (
                    *choices,
                    self._expression(choices),
                    self._expression(choices[::-1]),
                )
            )
        )
        names = {license_string: f"dep-{index}" for index, license_string in enumerate(declared)}
        (tmp_path / "package.json").write_text(
            json.dumps(
                {
                    "name": "app",
                    "license": project,
                    "dependencies": dict.fromkeys(names.values(), "1.0.0"),
                }
            )
        )
        for license_string, name in names.items():
            respx.get(f"https://registry.npmjs.org/{name}/1.0.0").mock(
                return_value=httpx.Response(
                    200, json={"version": "1.0.0", "license": license_string}
                )
            )

        result = CliRunner().invoke(
            main,
            [
                "check",
                "--path",
                str(tmp_path),
                "-f",
                "json",
                "--no-require-lockfile",
                "--no-strict",
            ],
        )
        data = json.loads(result.output[result.output.index("{") :])
        assert data["project_license"] == project
        verdicts = {dep["name"]: dep["verdict"] for dep in data["dependencies"]}
        assert len(verdicts) == len(names)
        for choices in self._CHOICES[project]:
            expected = self._expected([verdicts[names[choice]] for choice in choices])
            for ordered in (choices, choices[::-1]):
                expression = self._expression(ordered)
                assert verdicts[names[expression]] == expected, expression
        # A violation fails the scan whatever the strictness; each project
        # here has a choice that is one.
        assert "incompatible" in verdicts.values()
        assert result.exit_code == 1

    def test_expected_verdicts_cover_every_outcome(self):
        # The rule the expectations are computed by, on its own.
        assert self._expected(["incompatible", "warning"]) == "warning"
        assert self._expected(["warning", "compatible", "incompatible"]) == "compatible"
        assert self._expected(["incompatible", "unknown"]) == "incompatible"
        assert self._expected(["unknown", "unknown"]) == "unknown"

    @pytest.mark.parametrize(
        "project, declared, extra_args, exit_code, verdict",
        [
            # The choice the project can take is a warning: it fails strict
            # mode only.
            ("GPL-2.0-only", "Apache-2.0 OR EPL-2.0", ["--no-strict"], 0, "warning"),
            ("GPL-2.0-only", "Apache-2.0 OR EPL-2.0", [], 1, "warning"),
            ("GPL-2.0-only", "GPL-3.0-only OR EPL-2.0", ["--no-strict"], 0, "warning"),
            ("GPL-3.0-only", "GPL-2.0-only OR EPL-2.0", ["--no-strict"], 0, "warning"),
            ("GPL-3.0-only", "CDDL-1.0 OR EPL-2.0", ["--no-strict"], 0, "warning"),
            # Single-choice controls.
            ("GPL-2.0-only", "EPL-2.0", ["--no-strict"], 0, "warning"),
            ("GPL-2.0-only", "Apache-2.0", ["--no-strict"], 1, "incompatible"),
            # Every choice a violation: so is the dependency.
            ("GPL-3.0-only", "CDDL-1.0 OR EPL-1.0", ["--no-strict"], 1, "incompatible"),
        ],
    )
    @respx.mock
    def test_check_exit_code(self, tmp_path, project, declared, extra_args, exit_code, verdict):
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "license": project, "dependencies": {"some-lib": "1.0.0"}})
        )
        respx.get("https://registry.npmjs.org/some-lib/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": "1.0.0", "license": declared})
        )
        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "-f", "json", "--no-require-lockfile", *extra_args],
        )
        assert result.exit_code == exit_code
        dependency = json.loads(result.output[result.output.index("{") :])["dependencies"][0]
        assert dependency["verdict"] == verdict


class TestListSeparatorInsideAnExpression:
    """A slash- or comma-joined operand in an SPDX expression names no
    license: the permissive IDs inside it are never elected."""

    @pytest.mark.parametrize(
        "raw", ["MIT/Apache-2.0 AND GPL-3.0-only", "MIT,Apache-2.0 AND GPL-3.0-only"]
    )
    def test_operand_with_a_separator_does_not_clear_the_expression(self, raw):
        li = _make_license_info(normalize_license(raw), name="dep")
        assert li.all_apply_license_id == ""
        # The copyleft operand is the only one that resolves.
        assert check_compatibility("MIT", li).verdict == CompatibilityVerdict.INCOMPATIBLE

    @pytest.mark.parametrize(
        "raw",
        [
            "MIT/Apache-2.0 OR GPL-3.0-only",
            "GPL-3.0-only/MIT OR ISC",
            "GPL-3.0-only,MIT OR ISC",
            "MIT/GPL-3.0-only,ISC",
            "MIT,GPL-3.0-only/ISC",
        ],
    )
    def test_list_with_no_reading_is_neither_a_choice_nor_a_violation(self, raw):
        li = _make_license_info(normalize_license(raw), name="dep")
        li.license_raw = raw
        for project in ("MIT", "GPL-2.0-only"):
            assert check_compatibility(project, li).verdict == CompatibilityVerdict.UNKNOWN

    def test_operand_with_a_separator_binds_in_a_conjunction(self):
        li = _make_license_info(normalize_license("MIT/Apache-2.0 AND GPL-3.0-only"), name="dep")
        result = check_compatibility("GPL-3.0-only", li)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "cannot avoid MIT/Apache-2.0" in result.reason


class TestMalformedExpressionDrivesTheExitCode:
    """``licenseal check`` on an MIT project: a malformed license expression
    in a registry field fails the check when a license it names is a
    violation, with or without ``--no-strict``."""

    @pytest.mark.parametrize(
        "declared, extra_args, exit_code, verdict, risk",
        [
            ("MIT AND GPL-3.0-only AND", [], 1, "incompatible", "strong-copyleft"),
            ("MIT AND GPL-3.0-only AND", ["--no-strict"], 1, "incompatible", "strong-copyleft"),
            ("MIT OR (GPL-3.0-only", ["--no-strict"], 1, "incompatible", "strong-copyleft"),
            # Well-formed controls.
            ("MIT AND GPL-3.0-only", ["--no-strict"], 1, "incompatible", "strong-copyleft"),
            ("MIT OR GPL-3.0-only", [], 0, "compatible", "permissive"),
            # Malformed without a violation: review, which --no-strict passes.
            ("MIT AND Apache-2.0 AND", [], 1, "unknown", "unknown"),
            ("MIT AND Apache-2.0 AND", ["--no-strict"], 0, "unknown", "unknown"),
            ("MIT OR (Apache-2.0", [], 1, "unknown", "unknown"),
        ],
    )
    @respx.mock
    def test_check_exit_code(self, tmp_path, declared, extra_args, exit_code, verdict, risk):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            license = "MIT"
            dependencies = ["some-lib"]
            """)
        )
        payload = {
            "info": {
                "license": declared,
                "version": "1.0.0",
                "classifiers": [],
                "requires_dist": [],
            }
        }
        for url in (
            "https://pypi.org/pypi/some-lib/json",
            "https://pypi.org/pypi/some-lib/1.0.0/json",
        ):
            respx.get(url).mock(return_value=httpx.Response(200, json=payload))

        # The project has no lockfile; that is accepted here so that the
        # license alone decides the exit code.
        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "-f", "json", "--no-require-lockfile", *extra_args],
        )
        assert result.exit_code == exit_code
        dependency = json.loads(result.output[result.output.index("{") :])["dependencies"][0]
        assert dependency["license_raw"] == declared
        assert dependency["verdict"] == verdict
        assert dependency["risk"] == risk
        if verdict != "compatible" and normalize_license(declared) == "UNKNOWN":
            # A malformed string is reported as the unknown license it is.
            assert dependency["license"] == "UNKNOWN"


class TestUnreadableOperandDrivesTheExitCode:
    """``licenseal check`` on an MIT project: a violating license beside text
    that cannot be read fails the check with or without ``--no-strict``, and
    the row keeps the license it was reported under."""

    @pytest.mark.parametrize(
        "declared, extra_args, exit_code, verdict, risk, reported",
        [
            (
                "AGPL-3.0-only AND Some Custom Terms",
                ["--no-strict"],
                1,
                "incompatible",
                "network-copyleft",
                "UNKNOWN",
            ),
            (
                "GPL-3.0-only AND MIT license",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
                "GPL-3.0-only AND MIT",
            ),
            (
                "GPL-3.0-only AND SEE LICENSE IN LICENSE.txt",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
                "GPL-3.0-only AND Proprietary",
            ),
            (
                "SEE LICENSE IN LICENSE.txt AND GPL-3.0-only",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
                "Proprietary",
            ),
            ("MIT GPL-3.0-only", ["--no-strict"], 1, "incompatible", "strong-copyleft", "UNKNOWN"),
            ("GPL-3.0-only MIT", ["--no-strict"], 1, "incompatible", "strong-copyleft", "UNKNOWN"),
            (
                "GPL-3.0-only and see the LICENSE file",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
                "UNKNOWN",
            ),
            # A choice beside text that cannot be read is not a definite
            # violation: review, which --no-strict passes.
            (
                "GPL-3.0-only OR Some Custom Terms",
                ["--no-strict"],
                0,
                "unknown",
                "unknown",
                "UNKNOWN",
            ),
            ("GPL-3.0-only OR Some Custom Terms", [], 1, "unknown", "unknown", "UNKNOWN"),
            # Not beside text that can: a later-version clause, and a custom
            # license, which is never the choice taken.
            (
                "GPLv3 or later",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
                "GPL-3.0-or-later",
            ),
            (
                "GPL or commercial license",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
                "GPL OR Proprietary",
            ),
            # A one-word operand is a well-formed expression: the control.
            (
                "GPL-3.0-only AND CustomLicense",
                ["--no-strict"],
                1,
                "incompatible",
                "strong-copyleft",
                "CustomLicense AND GPL-3.0-only",
            ),
            # No violating operand: review, which --no-strict passes.
            ("MIT AND Some Custom Terms", ["--no-strict"], 0, "unknown", "unknown", "UNKNOWN"),
            ("MIT AND Some Custom Terms", [], 1, "unknown", "unknown", "UNKNOWN"),
            ("MIT OR Some Custom Terms", ["--no-strict"], 0, "unknown", "unknown", "UNKNOWN"),
            ("Dual GPL-3.0-only", ["--no-strict"], 0, "unknown", "unknown", "UNKNOWN"),
            (
                "This software uses the GPL and may be redistributed",
                ["--no-strict"],
                0,
                "unknown",
                "unknown",
                "UNKNOWN",
            ),
            (
                "Free for personal and commercial use",
                ["--no-strict"],
                0,
                "unknown",
                "unknown",
                "Proprietary",
            ),
        ],
    )
    @respx.mock
    def test_check_exit_code(
        self, tmp_path, declared, extra_args, exit_code, verdict, risk, reported
    ):
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "license": "MIT", "dependencies": {"some-lib": "1.0.0"}})
        )
        respx.get("https://registry.npmjs.org/some-lib/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": "1.0.0", "license": declared})
        )

        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "-f", "json", "--no-require-lockfile", *extra_args],
        )
        assert result.exit_code == exit_code
        dependency = json.loads(result.output[result.output.index("{") :])["dependencies"][0]
        assert dependency["license_raw"] == declared
        assert dependency["license"] == dependency["detected_license"] == reported
        assert dependency["verdict"] == verdict
        assert dependency["risk"] == risk
        if verdict == "incompatible" and reported in ("UNKNOWN", "Proprietary"):
            assert f"declares '{declared}', which is not a well-formed" in dependency["reason"]


class TestDualLicensedProjectRow:
    """A dual-licensed project picks the strictest consumption row across arms."""

    def test_proprietary_arm_pins_permissive_row(self):
        # The open-core pattern: the commercial arm cannot absorb copyleft,
        # so copyleft deps flag even though the AGPL arm alone accepts them.
        li = _make_license_info("GPL-3.0-only")
        result = check_compatibility("AGPL-3.0-only OR Proprietary", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_licenseref_arm_pins_permissive_row(self):
        li = _make_license_info("GPL-3.0-only")
        result = check_compatibility("AGPL-3.0-only OR LicenseRef-Commercial", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_source_available_arm_pins_permissive_row(self):
        li = _make_license_info("GPL-3.0-only")
        result = check_compatibility("GPL-3.0-only OR BUSL-1.1", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    def test_permissive_dep_clears_dual_licensed_project(self):
        li = _make_license_info("MIT")
        result = check_compatibility("AGPL-3.0-only OR Proprietary", li)
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_all_open_arms_keep_least_severe_row(self):
        # Two permissive arms → PERMISSIVE row, same as the previous
        # dep-side aggregation; behavior unchanged for plain dual licensing.
        li = _make_license_info("LGPL-3.0-only")
        result = check_compatibility("MIT OR Apache-2.0", li)
        assert result.verdict == CompatibilityVerdict.WARNING

    def test_unrecognized_arm_pins_permissive_row(self):
        # The project distributes under the arm licenseal does not recognize
        # too, and nothing says that arm can absorb copyleft: it is the
        # strictest arm, not a dropped one.
        li = _make_license_info("GPL-3.0-only")
        result = check_compatibility("GPL-3.0-only OR SomeWeirdLicense", li)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE

    _UNRECOGNIZED_ARMS = (
        "Commercial",
        "SomeWeirdLicense",
        "Ruby",
        "UNKNOWN",
        "MIT WITH Commons-Clause",
        "(MIT AND SomeWeirdLicense)",
    )
    _DEPENDENCIES = (
        "MIT",
        "Apache-2.0",
        "MPL-2.0",
        "LGPL-3.0-only",
        "GPL-2.0-only",
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "Proprietary",
        "SomeCustomLicense",
        "MIT OR GPL-3.0-only",
        "GPL-3.0-only AND SomeCustomLicense",
    )

    @pytest.mark.parametrize("arm", _UNRECOGNIZED_ARMS)
    @pytest.mark.parametrize(
        "recognized", ["AGPL-3.0-only", "GPL-3.0-only", "GPL-2.0-only", "MPL-2.0", "MIT"]
    )
    def test_unrecognized_arm_is_judged_exactly_as_a_proprietary_arm(self, arm, recognized):
        for group in (DependencyGroup.PROD, DependencyGroup.DEV):
            for dep_license in self._DEPENDENCIES:
                expected = check_compatibility(
                    f"{recognized} OR Proprietary", _make_license_info(dep_license, group=group)
                )
                for project in (f"{recognized} OR {arm}", f"{arm} OR {recognized}"):
                    result = check_compatibility(
                        project, _make_license_info(dep_license, group=group)
                    )
                    assert result.verdict == expected.verdict, (project, dep_license, group)
                    assert result.risk_level == expected.risk_level

    def test_commercial_arm_flags_a_copyleft_dependency(self):
        for project in ("AGPL-3.0-only OR Commercial", "Commercial OR AGPL-3.0-only"):
            copyleft = check_compatibility(project, _make_license_info("GPL-3.0-only"))
            assert copyleft.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            permissive = check_compatibility(project, _make_license_info("MIT"))
            assert permissive.verdict == CompatibilityVerdict.COMPATIBLE, project
        assert analyze("AGPL-3.0-only OR Commercial", []).project_license == (
            "AGPL-3.0-only OR Commercial"
        )

    def test_project_arms_that_are_all_recognized_are_the_control(self):
        li = _make_license_info("GPL-3.0-only")
        assert check_compatibility("AGPL-3.0-only OR GPL-3.0-only", li).verdict == (
            CompatibilityVerdict.COMPATIBLE
        )

    def test_project_license_that_is_unrecognized_as_a_whole_is_unchanged(self):
        # No arm to fall back on: nothing is judged against an unknown row.
        for project in ("Commercial", "SomeWeirdLicense"):
            result = check_compatibility(project, _make_license_info("MIT"))
            assert result.verdict == CompatibilityVerdict.UNKNOWN, project

    @pytest.mark.parametrize(
        "project",
        [
            "(AGPL-3.0-only OR Proprietary) AND MIT",
            "MIT AND (AGPL-3.0-only OR Commercial)",
            "GPL-3.0-only OR (AGPL-3.0-only OR Proprietary) AND MIT",
        ],
    )
    def test_choice_inside_a_group_is_judged_by_its_strictest_arm(self, project):
        copyleft = check_compatibility(project, _make_license_info("GPL-3.0-only"))
        assert copyleft.verdict == CompatibilityVerdict.INCOMPATIBLE
        permissive = check_compatibility(project, _make_license_info("MIT"))
        assert permissive.verdict == CompatibilityVerdict.COMPATIBLE

    def test_operand_that_binds_every_arm_still_sets_the_row(self):
        # Whatever arm is taken, the work is under the GPL as well.
        project = "(MIT OR Proprietary) AND GPL-3.0-only"
        result = check_compatibility(project, _make_license_info("GPL-3.0-only"))
        assert result.verdict == CompatibilityVerdict.COMPATIBLE

    def test_redundant_project_parens_do_not_change_the_row(self):
        # The strictest-row selection splits the project license on its
        # top-level OR; a redundant wrap must not hide that operator and let
        # the copyleft arm alone pick the row.
        for depth in range(4):
            project = "(" * depth + "AGPL-3.0-only OR Proprietary" + ")" * depth
            copyleft = check_compatibility(project, _make_license_info("GPL-3.0-only"))
            assert copyleft.verdict == CompatibilityVerdict.INCOMPATIBLE, project
            permissive = check_compatibility(project, _make_license_info("MIT"))
            assert permissive.verdict == CompatibilityVerdict.COMPATIBLE, project

    def test_redundant_parens_on_mixed_project_arms_do_not_change_the_row(self):
        for project in (
            "((AGPL-3.0-only)) OR Proprietary",
            "(AGPL-3.0-only) OR ((Proprietary))",
            "((GPL-3.0-only) OR ((BUSL-1.1)))",
        ):
            result = check_compatibility(project, _make_license_info("GPL-3.0-only"))
            assert result.verdict == CompatibilityVerdict.INCOMPATIBLE, project

    def test_analyze_reports_the_unwrapped_project_license(self):
        report = analyze("((AGPL-3.0-only OR Proprietary))", [_make_license_info("GPL-3.0-only")])
        assert report.project_license == "AGPL-3.0-only OR Proprietary"
        assert len(report.violations) == 1


class TestRecognisedProjectLicense:
    """A project license is recognised when the check has a row to judge
    against, and not when every dependency would come out UNKNOWN under it."""

    @pytest.mark.parametrize(
        "project_license",
        [
            "MIT",
            "MIT License",
            "GPL-3.0",
            "Apache-2.0 WITH LLVM-exception",
            # The project's own restrictive choice still has a row.
            "Proprietary",
            "UNLICENSED",
            "LicenseRef-Internal",
            "BUSL-1.1",
            "AGPL-3.0-only OR Proprietary",
            # One arm the check can place is enough for an ``OR``.
            "MIT OR Custom",
        ],
    )
    def test_recognised(self, project_license):
        assert is_recognised_project_license(project_license) is True
        verdict = check_compatibility(project_license, _make_license_info("MIT")).verdict
        assert verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "project_license",
        [
            "-",
            "UNKNOWN",
            "NOASSERTION",
            "see the LICENSE file",
            "Unheard-Of",
            "MIT AND Custom",
            "",
            # Arms of which none is recognised.
            "Unheard-Of OR Never-Seen",
        ],
    )
    def test_not_recognised(self, project_license):
        assert is_recognised_project_license(project_license) is False
        # What judging against it would give: nothing can be decided.
        verdict = check_compatibility(project_license, _make_license_info("MIT")).verdict
        assert verdict == CompatibilityVerdict.UNKNOWN


class TestDeeplyNestedLicense:
    """Every walk over an expression stops at the nesting limit, also for a
    caller that hands one over without normalizing it."""

    _DEEP = "(GPL-3.0-only AND " * 5000 + "MIT" + ")" * 5000

    def test_dependency_license_is_unknown(self):
        for declared in (self._DEEP, "(" * 50_000 + "GPL-3.0-only" + ")" * 50_000):
            result = check_compatibility("MIT", _make_license_info(declared))
            assert result.verdict == CompatibilityVerdict.UNKNOWN
            assert result.risk_level == RiskLevel.UNKNOWN

    def test_project_license_is_not_recognised(self):
        assert is_recognised_project_license(self._DEEP) is False
        assert _project_compat_risk(self._DEEP) == RiskLevel.UNKNOWN
        assert _project_pair_leaves(self._DEEP) == ["UNKNOWN"]
        assert _project_copyleft_families(self._DEEP) == frozenset()

    def test_conjunction_of_a_nested_entry_is_unknown(self):
        assert conjoin_licenses(["(MIT OR " * 60 + "ISC" + ")" * 60, "Zlib"]) == "UNKNOWN"
