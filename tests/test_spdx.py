"""Tests for licenseal.analysis.spdx."""

from __future__ import annotations

import time

import pytest

from licenseal.analysis.risk import (
    _MAX_NESTING_DEPTH,
    DEPRECATED_SPDX_IDS,
    KNOWN_SPDX_IDS,
    unrecognized_exception,
)
from licenseal.analysis.spdx import (
    _ALTERNATIVES_BY_OWN_TERMS,
    _CLASSIFIER_MAP,
    _LICENSE_URL_PREFIXES,
    _MAX_ARRAY_ENTRIES,
    _MAX_CONJUNCTION_LENGTH,
    _MAX_DECLARATION_LENGTH,
    _MAX_EXPRESSION_LENGTH,
    _MAX_LICENSE_LENGTH,
    _NORMALIZATION_MAP,
    _looks_like_spdx,
    _name_key,
    all_apply_reading,
    and_join_licenses,
    canonical_license_id,
    collapse_bundled_license_pairs,
    conjoin_licenses,
    declares_proprietary,
    declares_unlisted_license,
    is_family_without_version,
    is_license_file_pointer,
    is_listed_license,
    license_list_items,
    malformed_expression_conjunction,
    names_only_listed_licenses,
    normalize_license,
    normalize_r_license,
    read_license_array,
    reads_as_license_list,
    spdx_from_license_url,
    unresolved_list_readings,
    unresolved_operand_expression,
    versions_stated_beside,
)


class TestNormalizeLicense:
    @pytest.mark.parametrize(
        "raw, expected",
        [
            # MIT variants
            ("MIT", "MIT"),
            ("mit", "MIT"),
            ("MIT License", "MIT"),
            ("The MIT License", "MIT"),
            ("The MIT License (MIT)", "MIT"),
            ("MIT License (MIT)", "MIT"),
            ("mit licence", "MIT"),
            ("Expat", "MIT"),
            # BSD variants
            ("BSD", "BSD-3-Clause"),
            ("BSD License", "BSD-3-Clause"),
            ("BSD-2-Clause", "BSD-2-Clause"),
            ("BSD 2-Clause", "BSD-2-Clause"),
            ("BSD 2 Clause", "BSD-2-Clause"),
            ("Simplified BSD", "BSD-2-Clause"),
            ("BSD-3-Clause", "BSD-3-Clause"),
            ("New BSD", "BSD-3-Clause"),
            ("New BSD License", "BSD-3-Clause"),
            ("BSD-3", "BSD-3-Clause"),
            # Apache variants
            ("Apache-2.0", "Apache-2.0"),
            ("Apache 2.0", "Apache-2.0"),
            ("Apache License 2.0", "Apache-2.0"),
            ("Apache License, Version 2.0", "Apache-2.0"),
            ("Apache Software License", "Apache-2.0"),
            ("Apache Software License 2.0", "Apache-2.0"),
            # ISC
            ("ISC", "ISC"),
            ("ISC License", "ISC"),
            ("ISC License (ISCL)", "ISC"),
            # GPL variants
            ("GPL-2.0", "GPL-2.0-only"),
            ("GPL-2.0-only", "GPL-2.0-only"),
            ("GPL-2.0-or-later", "GPL-2.0-or-later"),
            ("GPLv2", "GPL-2.0-only"),
            ("GPL-3.0", "GPL-3.0-only"),
            ("GPL-3.0-only", "GPL-3.0-only"),
            ("GPL-3.0-or-later", "GPL-3.0-or-later"),
            ("GPLv3", "GPL-3.0-only"),
            ("GPLv3+", "GPL-3.0-or-later"),
            ("GNU General Public License v3", "GPL-3.0-only"),
            ("GNU General Public License (GPL)", "GPL"),
            # GNU prose "version N" / "vN.0" forms — publishers use these
            # interchangeably with "vN"; the alias map must cover all three.
            ("GNU General Public License v2.0", "GPL-2.0-only"),
            ("GNU General Public License version 2", "GPL-2.0-only"),
            # LGPL
            ("LGPL-2.1", "LGPL-2.1-only"),
            ("LGPL-3.0", "LGPL-3.0-only"),
            ("LGPLv3", "LGPL-3.0-only"),
            ("GNU Lesser General Public License version 3", "LGPL-3.0-only"),
            ("GNU Lesser General Public License v3.0", "LGPL-3.0-only"),
            ("GNU Lesser General Public License version 2", "LGPL-2.0-only"),
            ("GNU Lesser General Public License version 2.1", "LGPL-2.1-only"),
            # AGPL
            ("AGPL-3.0", "AGPL-3.0-only"),
            ("AGPLv3", "AGPL-3.0-only"),
            ("AGPL-3.0+", "AGPL-3.0-or-later"),  # `+` canonicalizes like gpl-3.0+
            # Long-form GNU prose with "version N" instead of "vN" — common
            # in package.json/pyproject license fields of network-copyleft
            # SaaS projects. Previously normalized to UNKNOWN because only
            # the "v3" alias existed for AGPL while GPL already had both.
            ("GNU Affero General Public License version 3", "AGPL-3.0-only"),
            ("GNU Affero General Public License v3.0", "AGPL-3.0-only"),
            ("GNU Affero General Public License", "AGPL"),
            ("GNU AGPL v3", "AGPL-3.0-only"),
            ("GNU AGPL v3+", "AGPL-3.0-or-later"),
            ("AGPLv3+", "AGPL-3.0-or-later"),
            # MPL
            ("MPL-2.0", "MPL-2.0"),
            ("Mozilla Public License 2.0", "MPL-2.0"),
            # EPL
            ("EPL-2.0", "EPL-2.0"),
            ("EPL-1.0", "EPL-1.0"),
            # Public domain
            ("Unlicense", "Unlicense"),
            ("The Unlicense", "Unlicense"),
            ("Public Domain", "LicenseRef-Public-Domain"),
            ("CC0-1.0", "CC0-1.0"),
            ("CC0 1.0 Universal", "CC0-1.0"),
            # PSF
            ("PSF-2.0", "PSF-2.0"),
            ("Python Software Foundation License", "PSF-2.0"),
            # Others
            ("Artistic-2.0", "Artistic-2.0"),
            ("0BSD", "0BSD"),
            ("Zlib", "Zlib"),
            ("WTFPL", "WTFPL"),
            # Proprietary
            ("proprietary", "Proprietary"),
            # Unknown
            ("UNKNOWN", "UNKNOWN"),
            ("unknown", "UNKNOWN"),
            ("", "UNKNOWN"),
            ("License :: OSI Approved", "UNKNOWN"),
        ],
    )
    def test_normalization(self, raw: str, expected: str):
        assert normalize_license(raw) == expected

    @pytest.mark.parametrize(
        "classifier, expected",
        [
            ("License :: OSI Approved :: MIT License", "MIT"),
            ("License :: OSI Approved :: BSD License", "BSD-3-Clause"),
            ("License :: OSI Approved :: Apache Software License", "Apache-2.0"),
            (
                "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
                "GPL-3.0-only",
            ),
            (
                "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)",
                "MPL-2.0",
            ),
            ("License :: Public Domain", "LicenseRef-Public-Domain"),
        ],
    )
    def test_classifier_normalization(self, classifier: str, expected: str):
        assert normalize_license(classifier) == expected

    def test_eclipse_public_license_v_prefix(self):
        # Eclipse uses ``v2.0`` / ``v1.0`` (with v) in their canonical
        # license strings. Both the bare and the ``- v 2.0`` long forms
        # publishers actually ship must map to SPDX.
        assert normalize_license("Eclipse Public License v2.0") == "EPL-2.0"
        assert normalize_license("Eclipse Public License v1.0") == "EPL-1.0"
        assert normalize_license("Eclipse Public License - v 2.0") == "EPL-2.0"
        # Eclipse Distribution License IS BSD-3-Clause per Eclipse Foundation.
        assert normalize_license("Eclipse Distribution License v1.0") == "BSD-3-Clause"

    def test_slash_or_recurses_into_prose_names(self):
        # Cargo's slash-as-OR convention is also used by publishers writing
        # prose: ``"Eclipse Public License v2.0 / Eclipse Distribution
        # License v1.0"``. Before the recursive normalization, slash → OR
        # alone produced an unparseable string that classified as UNKNOWN.
        # Now each side normalizes first.
        result = normalize_license(
            "Eclipse Public License v2.0 / Eclipse Distribution License v1.0"
        )
        assert result == "BSD-3-Clause OR EPL-2.0"

    def test_lowercase_and_connector(self):
        # Some publishers write ``"MIT and ISC"`` instead of
        # SPDX's uppercase AND. Each side normalizes and the result becomes
        # a valid compound expression — without this, the lowercase ``and``
        # wasn't recognized as a keyword and the whole string flunked
        # _looks_like_spdx, landing the dep in UNKNOWN. Operand
        # canonicalization sorts the AND/OR children alphabetically.
        assert normalize_license("MIT and ISC") == "ISC AND MIT"
        # Apache-2.0 is multi-token through the alias map; the case-folded
        # connector still works.
        assert normalize_license("BSD or MIT") == "BSD-3-Clause OR MIT"

    def test_lowercase_connector_with_unrecognizable_side_returns_unknown(self):
        # Lowercase prose ``"some random text and MIT"`` — the left side
        # doesn't normalize to anything SPDX-shaped, so we shouldn't fabricate
        # a clean compound out of it.
        assert normalize_license("some random text and MIT") == "UNKNOWN"

    def test_bare_license_filename(self):
        # Publishers sometimes set ``license`` to the bundled filename. The
        # extension-suffixed form (``LICENSE.txt``) was already handled; the
        # bare form (``LICENSE``, ``COPYING``) wasn't, so they landed in
        # UNKNOWN instead of routing to Proprietary for manual review.
        assert normalize_license("LICENSE") == "Proprietary"
        assert normalize_license("LICENCE") == "Proprietary"
        assert normalize_license("license") == "Proprietary"
        assert normalize_license("COPYING") == "Proprietary"
        # Extension form still works.
        assert normalize_license("LICENSE.txt") == "Proprietary"
        assert normalize_license("LICENSE.md") == "Proprietary"

    def test_public_domain_hyphenated_variant(self):
        # The hyphenated publisher spelling must land on the same permissive
        # sentinel as the spaced form — a bare "Public-Domain" passes the
        # SPDX shape check unchanged and classifies UNKNOWN.
        assert normalize_license("Public-Domain") == "LicenseRef-Public-Domain"
        assert normalize_license("public domain") == "LicenseRef-Public-Domain"

    def test_url_input_canonical_apache(self):
        # Python ``setup.py`` / ``pyproject.toml`` sometimes set ``license``
        # to a URL pointing at the license text. Route through the URL-prefix
        # table so the project-license detector emits a real SPDX ID.
        assert normalize_license("https://www.apache.org/licenses/LICENSE-2.0") == "Apache-2.0"
        assert normalize_license("https://spdx.org/licenses/MIT") == "MIT"

    def test_url_input_unrecognized_falls_through(self):
        # An unrecognized URL falls through to UNKNOWN; we must NOT pretend
        # we recognized it (would corrupt downstream compat analysis).
        assert normalize_license("https://example.com/some-custom-license") == "UNKNOWN"

    @pytest.mark.parametrize(
        "raw",
        [
            # Lookalike host, user-info, and a canonical host/path embedded in
            # another site's path: none of these is the canonical URL.
            "https://not-unlicense.org/commercial",
            "https://unlicense.org.evil.example/terms",
            "https://unlicense.org@evil.example/terms",
            "https://example.org/apache.org/licenses/LICENSE-2.0",
            "https://example.org/spdx.org/licenses/MIT",
            # Right host, different document.
            "https://www.apache.org/licenses/LICENSE-2.0-with-additional-terms",
            # spdx.org page for an ID that does not exist.
            "https://spdx.org/licenses/NotARealLicense",
            # A URL followed by prose is not a URL.
            "https://unlicense.org/ but all rights reserved",
        ],
    )
    def test_url_input_naming_a_canonical_host_elsewhere_is_unknown(self, raw):
        assert normalize_license(raw) == "UNKNOWN"

    def test_url_input_canonical_variants_still_resolve(self):
        assert normalize_license("https://www.gnu.org/licenses/gpl-3.0.en.html") == "GPL-3.0-only"
        assert normalize_license("https://www.apache.org/licenses/LICENSE-2.0.txt") == "Apache-2.0"
        assert normalize_license("https://unlicense.org/") == "Unlicense"

    def test_slash_with_one_unrecognized_side_falls_through(self):
        # If only one side normalizes, fall through to the legacy slash-OR
        # rewrite (lets the existing _looks_like_spdx heuristic handle it).
        # ``"FrobnicateLicense / MIT"`` — frobnicate isn't a real license, so
        # we don't fabricate; either UNKNOWN or the rewritten string.
        result = normalize_license("FrobnicateLicense / MIT")
        # Should not be "FrobnicateLicense OR MIT" treated as valid (would
        # imply Frobnicate is SPDX-shaped — defensible either way; the key
        # behavior is that we don't fabricate a clean SPDX out of it).
        assert "Frobnicate" not in result or result == "UNKNOWN" or "OR" in result

    def test_long_string_not_spdx(self):
        long_text = (
            "This is a very long license text that definitely is not"
            " a valid SPDX identifier and should be classified as unknown"
        )
        assert normalize_license(long_text) == "UNKNOWN"

    def test_all_lowercase_not_spdx(self):
        assert normalize_license("some random text") == "UNKNOWN"


class TestProseAndNoiseGaps:
    """Free-form vendor prose and bundled-dependency noise that publishers put
    in the ``license`` field. Capitalized prose used to slip through
    ``_looks_like_spdx`` as a pseudo-identifier; a trailing non-license note
    used to sink a whole comma list of real SPDX IDs to UNKNOWN.
    """

    def test_capitalized_prose_is_not_a_pseudo_spdx_id(self):
        # Every word is individually "ID-shaped" (capitalized), but two ID
        # leaves with no operator between them is prose, not an expression.
        assert normalize_license("Dual Licensed - GNU AFFERO GPL 3.0") == "UNKNOWN"
        assert normalize_license("Some Vendor License Terms") == "UNKNOWN"

    def test_spelled_out_affero_gpl_version_normalizes(self):
        # Sibling of the existing "gnu affero gpl" / "...v3" aliases.
        assert normalize_license("GNU AFFERO GPL 3.0") == "AGPL-3.0-only"
        assert normalize_license("GNU AFFERO GPL 3") == "AGPL-3.0-only"

    def test_artifex_pymupdf_dual_license(self):
        # Artifex's free-form dual-license prose → structured dual expression,
        # so the AGPL arm reaches the risk engine instead of being lost.
        assert (
            normalize_license("Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License")
            == "AGPL-3.0-only OR Proprietary"
        )
        assert normalize_license("Artifex Commercial License") == "Proprietary"

    def test_comma_list_with_dependency_noise_keeps_real_ids(self):
        # The trailing "dependency licenses" note points at bundled deps, not a
        # license of the package; drop it and keep the two real SPDX IDs.
        assert (
            normalize_license("BSD-3-Clause, Apache-2.0, dependency licenses")
            == "Apache-2.0 OR BSD-3-Clause"
        )
        assert normalize_license("Apache-2.0, dependency licenses") == "Apache-2.0"
        assert normalize_license("MIT, dependencies") == "MIT"

    def test_comma_list_with_unrecognized_token_still_blocks(self):
        # Only *recognized* noise is dropped. A token that doesn't resolve to a
        # known license (and isn't recognized noise) must still block the
        # comma compound — we don't fabricate a verdict from the recognized
        # subset, since the unknown token might carry a real obligation.
        assert normalize_license("MIT, acme internal license") == "UNKNOWN"


class TestListThatCannotBeRead:
    """A string whose separators split it into something other than licenses
    is UNKNOWN: it is never read as a choice, nor as one license ID."""

    @pytest.mark.parametrize(
        "raw",
        [
            "MIT / foobar",
            "MIT/GPL-3.0-only/UNKNOWN",
            # A list inside a list, whatever the spacing.
            "MIT/GPL-3.0-only,ISC",
            "MIT,GPL-3.0-only/ISC",
            "MIT/GPL-3.0-only, ISC",
            "MIT, GPL-3.0-only/ISC",
            "MIT/(GPL-3.0-only/ISC)",
            "(MIT/GPL-3.0-only)/ISC",
            "MIT, (GPL-3.0-only, ISC)",
            # A list beside a choice: which of them binds tighter is a guess.
            "GPL-3.0-only/MIT OR ISC",
            "GPL-3.0-only,MIT OR ISC",
            "GPL-3.0-only, MIT OR ISC",
            "ISC OR MIT/GPL-3.0-only",
        ],
    )
    def test_it_is_unknown(self, raw):
        assert normalize_license(raw) == "UNKNOWN"
        assert license_list_items(raw) == ()
        assert all_apply_reading(raw) == ""

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("SEE LICENSE IN docs/MIT", "Proprietary"),
            ("see docs/MIT", "Proprietary"),
            ("SEE LICENSE IN docs/terms.txt", "Proprietary"),
        ],
    )
    def test_path_of_a_bundled_file_is_no_list(self, raw, expected):
        # ``MIT`` is the name of a file here, not a license.
        assert normalize_license(raw) == expected
        assert license_list_items(raw) == ()


class TestVersionAfterAComma:
    """The comma between a license name and its version separates nothing."""

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("GPL, version 2", "GPL-2.0-only"),
            ("GPL, v2", "GPL-2.0-only"),
            ("GPL, v. 2", "GPL-2.0-only"),
            ("GPL, 2", "GPL-2.0-only"),
            ("GPL,2.0", "GPL-2.0-only"),
            ("GPL, 2.0+", "GPL-2.0-or-later"),
            ("LGPL, version 2.1", "LGPL-2.1-only"),
            ("GNU LGPL, version 2.1", "LGPL-2.1-only"),
            ("GNU General Public License, version 2", "GPL-2.0-only"),
            ("GNU General Public License, v2", "GPL-2.0-only"),
            ("The GNU General Public License, v. 3", "GPL-3.0-only"),
            ("GNU Library General Public License, version 2", "LGPL-2.0-only"),
            ("GNU Affero General Public License, Version 3.0", "AGPL-3.0-only"),
            ("Mozilla Public License, v. 1.1", "MPL-1.1"),
            ("Eclipse Public License, Version 1.0", "EPL-1.0"),
            ("European Union Public Licence, 1.2", "EUPL-1.2"),
            ("Apache License, 2.0", "Apache-2.0"),
            # A name whose own version comma stands beside another comma.
            (
                "GNU General Public License, version 2, with the Classpath Exception",
                "GPL-2.0-with-classpath-exception",
            ),
            # Inside a list and an expression.
            ("Apache License, Version 2.0, MIT", "Apache-2.0 OR MIT"),
            ("GPL, version 2, MIT", "GPL-2.0-only OR MIT"),
            ("GPL, 2.0 / MIT", "GPL-2.0-only OR MIT"),
            ("MPL, 1.1, GPL, 2.0, LGPL, 2.1", "GPL-2.0-only OR LGPL-2.1-only OR MPL-1.1"),
            ("GPL, version 2 AND MIT", "GPL-2.0-only AND MIT"),
            # A version no license of that name has.
            ("GPL, version 4", "UNKNOWN"),
            ("Acme House License, version 2", "UNKNOWN"),
        ],
    )
    def test_version_belongs_to_the_name_before_it(self, raw, expected):
        assert normalize_license(raw) == expected

    def test_comma_after_a_version_still_separates(self):
        assert license_list_items("GPL 2, MIT") == ("GPL-2.0-only", "MIT")
        # What follows is no license, so the string stays a list with an
        # operand that did not resolve.
        assert license_list_items("GPL 2, 3") == ("3", "GPL-2.0-only")


class TestPublisherAliasGapsClosedByBench:
    """Aliases added after a head-to-head run against another license
    tool surfaced cases
    where a publisher's literal license name routed to Proprietary or
    UNKNOWN despite the underlying license being a well-known SPDX. Each
    entry traces back to a disagreement between the two tools on the
    same dependency.
    """

    def test_short_gplv2_classpath_exception_variants(self):
        # Used by Sun-licensed libraries / OpenJDK-derived projects.
        # Without these the comma-decompose path falls through to
        # Proprietary.
        cpe = "GPL-2.0-with-classpath-exception"
        assert normalize_license("GPLv2 with classpath exception") == cpe
        assert normalize_license("GPL v2 with classpath exception") == cpe
        assert normalize_license("GPL v2 with the Classpath exception") == cpe

    def test_short_cddl_or_gpl_dual_variants(self):
        # Short publisher phrasings. The first names the Sun/Oracle dual
        # license and states the choice itself, so the alias map reads it
        # as OR. The ``CDDL v1.1 / GPL v2`` variant (no classpath
        # exception) is not that dual license and stays as the literal
        # AND from the alias map.
        assert (
            normalize_license("CDDL or GPL 2 with Classpath Exception")
            == "CDDL-1.0 OR GPL-2.0-with-classpath-exception"
        )
        assert normalize_license("CDDL v1.1 / GPL v2 dual license") == "CDDL-1.1 AND GPL-2.0-only"

    def test_the_go_license_alias(self):
        # Go-to-Java port libraries. The bare
        # "go license" was already aliased; this adds the "the" prefix
        # variant that some of their POMs use verbatim.
        assert normalize_license("The Go license") == "BSD-3-Clause"

    def test_jai_imaging_nuclear_disclaimer_variant(self):
        # Publisher string from a JVM imaging library's POM —
        # the "w/nuclear disclaimer" suffix hits the proprietary-signal
        # regex without this alias.
        assert normalize_license("BSD 3-clause License w/nuclear disclaimer") == "BSD-3-Clause"

    def test_mysql_universal_foss_exception_routes_to_gpl(self):
        # Database-connector POMs. The Oracle/MySQL FOSS Exception
        # wraps a GPL-2.0 base; we map to GPL-2.0-only so the risk classifier
        # places it correctly (the exception is documented separately).
        assert (
            normalize_license(
                "The GNU General Public License, v2 with Universal FOSS Exception, v1.0"
            )
            == "GPL-2.0-only"
        )


class TestSpdxOperandCanonicalization:
    """Operand-canonicalization branch of :func:`normalize_license`.

    Sorts OR/AND children case-insensitively at every nesting level so
    semantically-identical expressions compare as equal strings. Verifies
    the basic sort, paren-aware top-level splitting, WITH-as-leaf
    semantics, paren wrapping when AND children contain OR, and that a
    string with unbalanced parens is not an expression.
    """

    def test_or_children_sorted_alphabetically(self):
        # The canonical case: MIT vs Apache-2.0 in either order produces
        # the same canonical form.
        assert normalize_license("MIT OR Apache-2.0") == "Apache-2.0 OR MIT"
        assert normalize_license("Apache-2.0 OR MIT") == "Apache-2.0 OR MIT"

    def test_and_children_sorted_alphabetically(self):
        assert normalize_license("MIT AND BSD-3-Clause") == "BSD-3-Clause AND MIT"

    def test_with_compound_treated_as_leaf(self):
        # WITH binds tighter than OR/AND and is not commutative — the WITH-
        # compound moves as a single unit when sorting the OR children.
        result = normalize_license("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT")
        assert result == "Apache-2.0 OR Apache-2.0 WITH LLVM-exception OR MIT"

    def test_paren_aware_top_level_split(self):
        # The inner OR is inside parens at depth 1; the AND-split must not
        # see it, and the OR-split at depth 0 must not see the AND.
        # Canonicalization recurses into the paren group and sorts the
        # AND/OR children at both levels. AND children that contain OR
        # get wrapped on the way out.
        result = normalize_license("Unicode-DFS-2016 AND (MIT OR Apache-2.0)")
        assert result == "(Apache-2.0 OR MIT) AND Unicode-DFS-2016"

    def test_redundant_outer_parens_stripped(self):
        # Outer parens that wrap the whole expression are stripped and
        # the contents are canonicalized. ``"(A) AND (B)"`` keeps both
        # paren groups (they're not the outermost wrap — the outer
        # ``(`` closes mid-string).
        assert normalize_license("(MIT OR Apache-2.0)") == "Apache-2.0 OR MIT"
        assert normalize_license("(MIT) AND (Apache-2.0)") == "Apache-2.0 AND MIT"

    def test_unbalanced_parens_are_unknown(self):
        # A group that is opened and never closed hides its operators from
        # every consumer that splits at paren depth 0, so the string is not
        # passed on as an expression.
        assert normalize_license("(MIT OR Apache-2.0") == "UNKNOWN"

    @pytest.mark.parametrize(
        "bare",
        [
            "MIT",
            "GPL-2.0-only",
            "MIT OR Apache-2.0",
            "AGPL-3.0-only OR Proprietary",
            "Unicode-DFS-2016 AND (MIT OR Apache-2.0)",
            "(MIT) AND (Apache-2.0)",
            "Apache-2.0 WITH LLVM-exception",
            "MIT/Apache-2.0",
        ],
    )
    def test_redundant_outer_parens_stripped_at_any_depth(self, bare):
        # The number of fully redundant wraps must never change the result:
        # a wrap that survives normalization hides the top-level operator
        # (or the bare ID) from every consumer that splits or compares the
        # normalized string.
        expected = normalize_license(bare)
        for depth in range(1, 4):
            wrapped = "(" * depth + bare + ")" * depth
            result = normalize_license(wrapped)
            assert result == expected, wrapped
            # Idempotent: normalizing the normalized form changes nothing.
            assert normalize_license(result) == result, wrapped

    def test_redundant_parens_around_a_nested_operand_stripped(self):
        # The same fixpoint applies one level down: a doubly wrapped operand
        # canonicalizes like the bare one, and an AND child that contains an
        # OR keeps exactly the one wrap precedence requires.
        assert normalize_license("MIT OR ((Apache-2.0))") == "Apache-2.0 OR MIT"
        result = normalize_license("MIT AND ((GPL-2.0-only OR ISC))")
        assert result == "(GPL-2.0-only OR ISC) AND MIT"
        assert normalize_license(result) == result

    def test_redundant_parens_with_inner_whitespace_stripped(self):
        assert normalize_license("( ( MIT OR Apache-2.0 ) )") == "Apache-2.0 OR MIT"

    def test_unbalanced_wrap_with_matching_ends_is_unknown(self):
        # Opens twice, closes once: the first and last characters look like
        # an outer wrap, but the parens don't balance — no side of it is
        # peeled, and the string is not an expression.
        assert normalize_license("((MIT)") == "UNKNOWN"

    def test_space_inside_a_paren_is_not_part_of_the_expression(self):
        assert normalize_license("( MIT OR ISC ) AND Zlib") == "(ISC OR MIT) AND Zlib"
        assert normalize_license("Zlib AND (\tMIT OR ISC  )") == "(ISC OR MIT) AND Zlib"

    def test_whitespace_collapsed_in_canonicalization(self):
        # Multiple spaces between operands should canonicalize the same
        # as single-spaced input.
        assert normalize_license("MIT  OR  Apache-2.0") == "Apache-2.0 OR MIT"

    def test_non_compound_passes_through(self):
        # Fast path: no OR/AND in the input means no canonicalization work.
        assert normalize_license("MIT") == "MIT"
        expr = "Apache-2.0 WITH LLVM-exception"
        assert normalize_license(expr) == expr


class TestDanglingOperators:
    """An operator with an operand missing is not an expression: the string is
    UNKNOWN rather than passed through for the classifier to salvage."""

    @pytest.mark.parametrize(
        "raw",
        [
            # Leading or trailing, alone.
            "MIT AND",
            "AND MIT",
            "MIT OR",
            "OR MIT",
            "MIT WITH",
            "WITH MIT",
            # Leading or trailing, next to a well-formed part.
            "MIT OR GPL-3.0-only AND",
            "AND GPL-3.0-only OR MIT",
            "MIT OR GPL-3.0-only OR",
            "OR GPL-3.0-only OR MIT",
            "MIT OR GPL-3.0-only WITH",
            "MIT AND GPL-3.0-only AND",
            # Two operators in a row.
            "MIT OR AND GPL-3.0-only",
            "GPL-3.0-only AND OR MIT",
            "MIT OR OR GPL-3.0-only",
            "MIT AND AND Apache-2.0",
            "GPL-2.0-only WITH AND MIT",
            # At the edge of a group.
            "MIT OR (AND)",
            "MIT OR (GPL-3.0-only AND)",
            "MIT OR (AND GPL-3.0-only)",
            "(MIT AND) OR Apache-2.0",
            # With an unbalanced paren as well.
            "MIT OR (GPL-3.0-only AND",
            # Left dangling by a prose separator.
            "MIT / AND",
            "MIT AND, Apache-2.0",
            # Operators only.
            "AND",
            "OR AND",
        ],
    )
    def test_dangling_operator_is_unknown(self, raw):
        assert normalize_license(raw) == "UNKNOWN"

    @pytest.mark.parametrize(
        "raw",
        [
            "(MIT AND ISC) WITH LLVM-exception",
            "(MIT OR ISC) WITH LLVM-exception",
            "((MIT) AND (ISC)) WITH LLVM-exception",
            "Zlib OR (MIT AND ISC) WITH LLVM-exception",
            "(MIT WITH LLVM-exception) WITH Swift-exception",
        ],
    )
    def test_exception_of_a_group_of_licenses_is_unknown(self, raw):
        assert normalize_license(raw) == "UNKNOWN"

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("(Apache-2.0) WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"),
            ("((Apache-2.0)) WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"),
            ("( Apache-2.0 ) WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"),
            ("((Apache-2.0) WITH LLVM-exception)", "Apache-2.0 WITH LLVM-exception"),
            ("MIT OR (GPL-2.0) WITH X-exception", "GPL-2.0-only WITH X-exception OR MIT"),
            ("(GPL v2) WITH X-exception", "GPL-2.0-only WITH X-exception"),
            ("(LicenseRef-custom) WITH X-exception", "Proprietary"),
        ],
    )
    def test_exception_of_one_license_in_parens_is_the_license_s(self, raw, expected):
        assert normalize_license(raw) == expected
        assert normalize_license(expected) == expected

    @pytest.mark.parametrize(
        "raw",
        [
            # A group that is never closed, or closed without being opened.
            "(MIT OR Apache-2.0",
            "MIT OR (GPL-3.0-only",
            "MIT OR Apache-2.0)",
            "MIT) OR (GPL-3.0-only",
            "((MIT OR ISC) AND Zlib",
            # A paren that is not at the edge of a leaf.
            "MIT OR X(AND)GPL-3.0-only",
            "MIT( OR )GPL-3.0-only",
            "MIT OR GPL(-3.0-only",
            # Nothing inside.
            "MIT OR ()",
        ],
    )
    def test_parens_that_do_not_pair_up_are_unknown(self, raw):
        assert normalize_license(raw) == "UNKNOWN"

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("MIT AND Apache-2.0", "Apache-2.0 AND MIT"),
            ("MIT OR GPL-3.0-only", "GPL-3.0-only OR MIT"),
            ("MIT OR GPL-3.0-only AND Apache-2.0", "Apache-2.0 AND GPL-3.0-only OR MIT"),
            ("(MIT) AND (Apache-2.0)", "Apache-2.0 AND MIT"),
            ("(MIT OR ISC) AND (Apache-2.0 OR Zlib)", "(Apache-2.0 OR Zlib) AND (ISC OR MIT)"),
            (
                "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT",
                "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT",
            ),
            # An unrecognized leaf in a well-formed expression is not dangling.
            ("MIT OR CustomLicense", "CustomLicense OR MIT"),
            # Nested groups that pair up.
            ("((MIT OR ISC) AND Zlib) OR 0BSD", "(ISC OR MIT) AND Zlib OR 0BSD"),
        ],
    )
    def test_well_formed_expression_is_the_control(self, raw, expected):
        assert normalize_license(raw) == expected


class TestMalformedExpressionConjunction:
    """A malformed expression is judged as every license it names applying
    together, plus one operand that could not be read."""

    @pytest.mark.parametrize(
        "raw, expected",
        [
            # Dangling operators: the operators are not trusted, so a choice
            # is not read out of them.
            ("MIT AND GPL-3.0-only AND", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("MIT OR GPL-3.0-only AND", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("AND GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("MIT OR AND GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("MIT OR OR GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("MIT AND", "MIT AND UNKNOWN"),
            ("OR MIT", "MIT AND UNKNOWN"),
            ("MIT OR (AND)", "MIT AND UNKNOWN"),
            ("(MIT AND) OR Apache-2.0", "Apache-2.0 AND MIT AND UNKNOWN"),
            # Parens that do not pair up.
            ("(MIT OR Apache-2.0", "Apache-2.0 AND MIT AND UNKNOWN"),
            ("MIT OR (GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("MIT) OR (GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("MIT OR (GPL-3.0-only AND", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("((MIT)", "MIT AND UNKNOWN"),
            ("MIT OR ()", "MIT AND UNKNOWN"),
            # A license with its exception is one operand.
            (
                "GPL-2.0-only WITH Classpath-exception-2.0 AND MIT AND",
                "GPL-2.0-only WITH Classpath-exception-2.0 AND MIT AND UNKNOWN",
            ),
            # A dangling WITH leaves its license unnamed: the exception is
            # the part that is missing.
            ("MIT OR GPL-3.0-only WITH", "MIT AND UNKNOWN"),
            ("MIT OR WITH GPL-3.0-only", "MIT AND UNKNOWN"),
            ("MIT OR GPL-3.0-only WITH AND Zlib", "MIT AND UNKNOWN AND Zlib"),
            ("MIT AND Apache-2.0 WITH LLVM-exception WITH", "MIT AND UNKNOWN"),
            # Each operand is rewritten like any other leaf.
            ("GPL-2.0 AND MIT AND", "GPL-2.0-only AND MIT AND UNKNOWN"),
            ("GPL-2.0+ OR MIT OR", "GPL-2.0-or-later AND MIT AND UNKNOWN"),
            ("LicenseRef-custom OR (MIT", "MIT AND Proprietary AND UNKNOWN"),
            # Repeated and unread operands are named once.
            ("MIT AND MIT AND", "MIT AND UNKNOWN"),
            ("MIT AND UNKNOWN AND", "MIT AND UNKNOWN"),
            # Whitespace does not matter.
            ("  MIT\tAND   GPL-3.0-only  AND ", "GPL-3.0-only AND MIT AND UNKNOWN"),
            # License IDs with no operator between them: each one is named.
            ("MIT GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("GPL-3.0-only MIT", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("GPL-2.0 MIT  Zlib", "GPL-2.0-only AND MIT AND UNKNOWN AND Zlib"),
            ("GPL-2.0+ MIT", "GPL-2.0-or-later AND MIT AND UNKNOWN"),
        ],
    )
    def test_malformed_expression_becomes_a_conjunction(self, raw, expected):
        assert normalize_license(raw) == "UNKNOWN"
        assert malformed_expression_conjunction(raw) == expected
        # The conjunction is itself a well-formed, canonical expression.
        assert normalize_license(expected) == expected
        assert malformed_expression_conjunction(expected) == ""

    @pytest.mark.parametrize(
        "raw",
        [
            # Well-formed expressions, recognized or not.
            "MIT",
            "MIT OR GPL-3.0-only",
            "(MIT OR ISC) AND Zlib",
            "( MIT OR ISC ) AND Zlib",
            "MIT OR CustomLicense",
            "Apache-2.0 WITH Commons-Clause",
            "UNKNOWN",
            "NOASSERTION",
            # Nothing declared.
            "",
            "   ",
            # Prose: a token that is not an ID, or two IDs side by side.
            "MIT AND see the license file AND",
            "MIT AND see AND",
            "MIT AND Foo_Bar AND",
            "MIT AND, Apache-2.0",
            "MIT / AND",
            "Dual Licensed - GNU AFFERO GPL 3.0 AND",
            "MIT Apache-2.0 AND",
            "MIT WITH Foo Bar AND",
            "MIT or GPL-3.0-only or",
            "(MIT) (Apache-2.0",
            # No operator, and a word that is not a listed license ID.
            "Dual GPL-3.0-only",
            "GPL-3.0-only license",
            "GPL-3.0-only CustomLicense",
            "GPL-3.0-only; MIT",
            "GPL-3.0-only & MIT",
            "GPL-3.0-only + MIT",
            "gpl-3.0-only mit",
            "MIT (GPL-3.0-only)",
            # Malformed, but no license is named.
            "AND",
            "OR AND",
            "()",
            "MIT WITH",
            "WITH MIT",
            "UNKNOWN AND",
            "NOASSERTION OR",
        ],
    )
    def test_anything_else_has_no_conjunction(self, raw):
        assert malformed_expression_conjunction(raw) == ""

    def test_expression_over_the_length_limit_has_no_conjunction(self):
        raw = " AND ".join(["MIT"] * 50) + " AND"
        assert len(raw) > 200
        assert normalize_license(raw) == "UNKNOWN"
        assert malformed_expression_conjunction(raw) == ""
        shorter = " AND ".join(["MIT"] * 5) + " AND"
        assert malformed_expression_conjunction(shorter) == "MIT AND UNKNOWN"


class TestUnresolvedOperandExpression:
    """A string that splits at its ``AND`` operators into operands, not all
    of them licenses, is judged as the conjunction those operands form, with
    ``UNKNOWN`` for each one that is not a license. A string with a choice
    at its top level is not read this way."""

    @pytest.mark.parametrize(
        "raw, expected",
        [
            # An operand of several words is one unresolved operand.
            ("AGPL-3.0-only AND Some Custom Terms", "AGPL-3.0-only AND UNKNOWN"),
            ("Some Custom Terms AND AGPL-3.0-only", "AGPL-3.0-only AND UNKNOWN"),
            ("MIT AND Some Custom Terms AND GPL-3.0-only", "GPL-3.0-only AND MIT AND UNKNOWN"),
            # So is a string that starts with a pointer to a bundled file.
            ("SEE LICENSE IN LICENSE.txt AND GPL-3.0-only", "GPL-3.0-only AND UNKNOWN"),
            # And a wording that says proprietary.
            ("GPL-3.0-only AND Commercial License", "GPL-3.0-only AND UNKNOWN"),
            ("Internal use only AND GPL-3.0-only", "GPL-3.0-only AND UNKNOWN"),
            # An operand that resolves as a whole is the license it resolves to.
            ("Some Custom Terms AND MIT license", "MIT AND UNKNOWN"),
            ("Some Custom Terms AND Apache License 2.0", "Apache-2.0 AND UNKNOWN"),
            (
                "Some Custom Terms AND cddl+gpl",
                "(CDDL-1.0 OR GPL-2.0-with-classpath-exception) AND UNKNOWN",
            ),
            (
                "Some Custom Terms AND https://www.gnu.org/licenses/gpl-3.0.html",
                "GPL-3.0-only AND UNKNOWN",
            ),
            # A URL nobody recognizes is an operand like any other text.
            ("GPL-3.0-only AND https://example.com/terms", "GPL-3.0-only AND UNKNOWN"),
            # Lowercase operators are operators.
            ("GPL-3.0-only and see the LICENSE file", "GPL-3.0-only AND UNKNOWN"),
            ("see license in LICENSE.txt and GPL-3.0-only", "GPL-3.0-only AND UNKNOWN"),
            ("GPL-3.0-only and Commercial License", "GPL-3.0-only AND UNKNOWN"),
            ("GPL-3.0-only And Some Custom Terms", "GPL-3.0-only AND UNKNOWN"),
            # A group of operands that all apply is read into; a group that
            # holds a choice is one operand that is not a license.
            ("( GPL-3.0-only AND Some Custom Terms )", "GPL-3.0-only AND UNKNOWN"),
            ("(GPL-3.0-only AND Some Custom Terms) AND MIT", "GPL-3.0-only AND MIT AND UNKNOWN"),
            ("GPL-3.0-only AND (MIT OR Some Custom Terms)", "GPL-3.0-only AND UNKNOWN"),
            ("GPL-3.0-only AND (MIT or Some Custom Terms)", "GPL-3.0-only AND UNKNOWN"),
            ("GPL-3.0-only AND (MIT OR ISC AND Some Custom Terms)", "GPL-3.0-only AND UNKNOWN"),
            # An operand that is an ID nobody recognizes stays as written.
            ("CustomLicense AND Some Custom Terms", "CustomLicense AND UNKNOWN"),
            # A dangling operator leaves an operand that is not a license.
            ("GPL-3.0-only AND Some Custom Terms AND", "GPL-3.0-only AND UNKNOWN"),
        ],
    )
    def test_operands_form_an_expression(self, raw, expected):
        assert normalize_license(raw) in ("UNKNOWN", "Proprietary")
        assert unresolved_operand_expression(raw) == expected
        # The result is a well-formed, canonical expression.
        assert normalize_license(expected) == expected
        assert unresolved_operand_expression(expected) == ""

    @pytest.mark.parametrize(
        "raw",
        [
            # Well-formed expressions, recognized or not.
            "MIT",
            "GPL-3.0-only AND CustomLicense",
            "GPL-3.0-only OR MIT",
            "UNKNOWN",
            # Operands of several words that all resolve.
            "GPL-3.0-only AND MIT license",
            "GPL-3.0-only AND see COPYING",
            # Nothing declared.
            "",
            "   ",
            # No operator: the string is one operand, whatever it names.
            "Some Custom Terms",
            "GPL-3.0-only license terms",
            "Dual GPL-3.0-only",
            "MIT GPL-3.0-only",
            "Commercial License",
            "SEE LICENSE IN LICENSE.txt",
            "GPL-3.0-only; MIT",
            "GPL-3.0-only & MIT",
            "GPL-3.0-only + MIT",
            "you can redistribute it and/or modify it under the GPL-3.0-only",
            # Operands, of which none resolves: a license inside one is not
            # looked for.
            "Some Custom Terms AND Other Custom Terms",
            "Free for personal and commercial use",
            "See the LICENSE and NOTICE files",
            "This software uses the GPL and may be redistributed",
            "Licensed under the GPL-3.0-only or any later version",
            "Proprietary and confidential",
            "AND",
            # A choice at the top level, in either case: the operand that is
            # not a license may be one the consumer could have taken.
            "GPL-3.0-only OR Some Custom Terms",
            "Some Custom Terms or GPL-3.0-only",
            "GPLv3 or later",
            "GPL or commercial license",
            "MIT OR GPL-3.0-only AND Some Custom Terms",
            "GPL-3.0-only AND Some Custom Terms OR MIT",
            "(GPL-3.0-only AND Some Custom Terms) OR MIT",
            "(GPL-3.0-only OR Some Custom Terms)",
            # A list separator beside an operator: which of the two binds
            # tighter is not known, so the string has no reading.
            "Some Custom Terms AND MIT/GPL-3.0-only",
            "Some Custom Terms AND MIT, GPL-3.0-only",
            "MIT/Apache-2.0 and GPL-3.0-only",
            "MIT, Apache-2.0 or GPL-3.0-only",
            "GPL-3.0-only AND (MIT OR Apache-2.0, see NOTICE)",
            # A group left open hides the operator inside it.
            "(GPL-3.0-only AND Some Custom Terms",
        ],
    )
    def test_anything_else_has_no_expression(self, raw):
        assert unresolved_operand_expression(raw) == ""

    def test_string_over_the_length_limit_has_no_expression(self):
        raw = "GPL-3.0-only AND " + "Some Custom Terms " * 12
        assert len(raw) > 200
        assert unresolved_operand_expression(raw) == ""
        assert unresolved_operand_expression(raw[:60]) == "GPL-3.0-only AND UNKNOWN"

    def test_whitespace_and_line_breaks_do_not_matter(self):
        assert unresolved_operand_expression(" GPL-3.0-only\tAND\n Some  Custom Terms ") == (
            "GPL-3.0-only AND UNKNOWN"
        )


class TestOversizedLicenseString:
    """A license string over the length cap is not normalized, so a hostile
    registry field cannot stall the scan."""

    def test_string_at_the_cap_is_still_normalized(self):
        raw = "MIT" + " " * (_MAX_LICENSE_LENGTH - 3)
        assert len(raw) == _MAX_LICENSE_LENGTH
        assert normalize_license(raw) == "MIT"

    def test_string_over_the_cap_is_unknown(self):
        raw = "MIT" + " " * (_MAX_LICENSE_LENGTH - 2)
        assert len(raw) == _MAX_LICENSE_LENGTH + 1
        assert normalize_license(raw) == "UNKNOWN"

    def test_expression_of_many_licenses_reads_like_a_short_one(self):
        licenses = ["0BSD", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause"]
        licenses += ["BSD-3-Clause-LBNL", "BSD-3-Clause-Open-MPI", "BSL-1.0", "GPL-3.0-only"]
        licenses += ["ISC", "libpng-2.0", "MIT", "MPL-2.0", "NCSA", "SomeVendor-1.0", "Zlib"]
        for joined in (" AND ".join(licenses), " OR ".join(licenses)):
            assert len(joined) > 200
            assert normalize_license(joined) == joined
        grouped = f"({' OR '.join(licenses)}) AND Unlicense"
        assert normalize_license(grouped) == grouped

    def test_long_recognizable_shapes_are_unknown_over_the_cap(self):
        padding = "x" * _MAX_LICENSE_LENGTH
        # Each would resolve if it were short (see the controls below).
        assert normalize_license(f"LicenseRef-{padding}") == "UNKNOWN"
        assert normalize_license(f"SEE LICENSE IN {padding}") == "UNKNOWN"
        assert normalize_license(f"proprietary {padding}") == "UNKNOWN"
        assert normalize_license(", ".join(["MIT"] * _MAX_LICENSE_LENGTH)) == "UNKNOWN"

    def test_short_recognizable_shapes_are_the_control(self):
        assert normalize_license("LicenseRef-x") == "Proprietary"
        assert normalize_license("SEE LICENSE IN x") == "Proprietary"
        assert normalize_license("proprietary x") == "Proprietary"
        assert normalize_license(", ".join(["MIT"] * 5)) == "MIT"

    @pytest.mark.parametrize(
        "raw",
        [
            # A slash, then a long whitespace run that is not next to it.
            pytest.param("/x" + " " * 50_000 + "y", id="slash-then-spaces"),
            pytest.param("MIT / Apache-2.0" + "\t" * 50_000 + "z", id="slash-list-then-tabs"),
            # Deeply nested redundant parens.
            pytest.param("(" * 8_000 + "MIT" + ")" * 8_000, id="nested-parens"),
            # Wording around a license name, left out one phrase at a time.
            pytest.param("license: " * 6_000, id="label"),
            pytest.param("GPL" + ". " * 25_000, id="full-stops"),
        ],
    )
    def test_quadratic_inputs_return_at_once(self, raw):
        # Without the cap each of these burns several seconds of CPU. CPU
        # time, not wall-clock, so a loaded machine cannot fail the bound.
        started = time.process_time()
        assert normalize_license(raw) == "UNKNOWN"
        assert declares_unlisted_license(raw)
        assert versions_stated_beside(raw, ["GPL-3.0-only"]) == []
        assert time.process_time() - started < 1.0

    def test_r_license_alternative_over_the_cap_is_dropped(self):
        oversized = "/x" + " " * 50_000 + "y"
        started = time.process_time()
        assert normalize_r_license(oversized) == "UNKNOWN"
        assert normalize_r_license(f"GPL-2 | {oversized}") == "GPL-2.0-only"
        assert time.process_time() - started < 1.0


class TestDeeplyNestedExpression:
    """An expression that nests deeper than published ones do is not read, so
    a hostile registry field cannot exhaust the stack."""

    @staticmethod
    def _nested(levels: int, connector: str) -> str:
        """``MIT`` in ``levels`` groups, each with an operand of its own."""
        return f"(X {connector} " * levels + "MIT" + ")" * levels

    @pytest.mark.parametrize("connector", ["OR", "AND", "or", "and"])
    def test_expression_over_the_nesting_limit_is_unknown(self, connector):
        # The outermost group encloses the whole expression and is dropped.
        assert normalize_license(self._nested(_MAX_NESTING_DEPTH + 2, connector)) == "UNKNOWN"
        assert normalize_license(self._nested(10, connector)) == f"MIT {connector.upper()} X"

    def test_redundant_parentheses_are_no_nesting(self):
        wraps = _MAX_NESTING_DEPTH * 2
        assert normalize_license("(" * wraps + "MIT" + ")" * wraps) == "MIT"


class TestNestedAndRepeatedOperands:
    """Grouping that does not change the meaning does not change the result."""

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("(MIT AND Zlib) AND Apache-2.0", "Apache-2.0 AND MIT AND Zlib"),
            ("(Apache-2.0 OR Zlib) OR MIT", "Apache-2.0 OR MIT OR Zlib"),
            ("Zlib AND (MIT AND (ISC AND Apache-2.0))", "Apache-2.0 AND ISC AND MIT AND Zlib"),
            ("Zlib OR (MIT OR (ISC OR Apache-2.0))", "Apache-2.0 OR ISC OR MIT OR Zlib"),
            (
                "(MIT OR ISC) AND (Apache-2.0 AND (Zlib OR 0BSD))",
                "(0BSD OR Zlib) AND (ISC OR MIT) AND Apache-2.0",
            ),
            (
                "(MIT AND Zlib) OR (Apache-2.0 AND (0BSD OR ISC))",
                "(0BSD OR ISC) AND Apache-2.0 OR MIT AND Zlib",
            ),
        ],
    )
    def test_group_of_the_same_operator_is_spliced_into_its_parent(self, raw, expected):
        assert normalize_license(raw) == expected

    def test_group_of_the_other_operator_keeps_its_meaning(self):
        # Control: an ``OR`` group under ``AND`` keeps its parens; an ``AND``
        # group under ``OR`` needs none (``AND`` binds tighter).
        assert normalize_license("(MIT OR Zlib) AND Apache-2.0") == "(MIT OR Zlib) AND Apache-2.0"
        assert normalize_license("(MIT AND Zlib) OR Apache-2.0") == "Apache-2.0 OR MIT AND Zlib"

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("MIT AND MIT", "MIT"),
            ("MIT OR MIT", "MIT"),
            ("MIT OR Apache-2.0 OR MIT", "Apache-2.0 OR MIT"),
            ("MIT AND (Apache-2.0 AND MIT)", "Apache-2.0 AND MIT"),
            # The two groups are the same choice: one remains, unwrapped.
            ("(MIT OR ISC) AND (ISC OR MIT)", "ISC OR MIT"),
            ("(MIT OR ISC) AND (ISC OR MIT) AND Zlib", "(ISC OR MIT) AND Zlib"),
        ],
    )
    def test_repeated_operand_is_dropped(self, raw, expected):
        assert normalize_license(raw) == expected

    def test_operands_that_differ_are_all_kept(self):
        # Control: a ``WITH`` leaf is not its bare license.
        expr = "Apache-2.0 OR Apache-2.0 WITH LLVM-exception"
        assert normalize_license(expr) == expr


class TestCanonicalLicenseIds:
    """A deprecated GNU-family ID is reported in its current SPDX spelling:
    the bare ID is ``-only`` and a ``+`` suffix is ``-or-later``."""

    @pytest.mark.parametrize(
        "deprecated, current",
        [
            ("GPL-1.0", "GPL-1.0-only"),
            ("GPL-2.0", "GPL-2.0-only"),
            ("GPL-3.0", "GPL-3.0-only"),
            ("LGPL-2.0", "LGPL-2.0-only"),
            ("LGPL-2.1", "LGPL-2.1-only"),
            ("LGPL-3.0", "LGPL-3.0-only"),
            ("AGPL-1.0", "AGPL-1.0-only"),
            ("AGPL-3.0", "AGPL-3.0-only"),
            ("GFDL-1.3", "GFDL-1.3-only"),
            ("GPL-1.0+", "GPL-1.0-or-later"),
            ("GPL-2.0+", "GPL-2.0-or-later"),
            ("GPL-3.0+", "GPL-3.0-or-later"),
            ("LGPL-2.0+", "LGPL-2.0-or-later"),
            ("LGPL-2.1+", "LGPL-2.1-or-later"),
            ("LGPL-3.0+", "LGPL-3.0-or-later"),
            ("AGPL-3.0+", "AGPL-3.0-or-later"),
        ],
    )
    def test_deprecated_gnu_id_becomes_its_current_id(self, deprecated, current):
        assert canonical_license_id(deprecated) == current
        assert normalize_license(deprecated) == current

    @pytest.mark.parametrize(
        "unchanged",
        [
            "MIT",
            "Apache-2.0",
            "GPL-2.0-only",
            "GPL-2.0-or-later",
            # ``+`` on a license that has no ``-or-later`` ID.
            "MPL-2.0+",
            "Apache-2.0+",
            # The deprecated compound ID has no current ID, and a whole
            # ``WITH`` term is not one license ID.
            "GPL-2.0-with-classpath-exception",
            "GPL-2.0 WITH Classpath-exception-2.0",
            "GPL-2.0+ WITH GCC-exception-2.0",
            # Not a listed ID once rewritten.
            "GPL-4.0",
            "gpl-2.0",
            "Proprietary",
            "UNKNOWN",
            "",
        ],
    )
    def test_anything_else_is_returned_unchanged(self, unchanged):
        assert canonical_license_id(unchanged) == unchanged

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("GPL-2.0 AND MIT", "GPL-2.0-only AND MIT"),
            ("MIT AND GPL-2.0", "GPL-2.0-only AND MIT"),
            ("GPL-3.0 AND MIT", "GPL-3.0-only AND MIT"),
            ("GPL-3.0+ AND MIT", "GPL-3.0-or-later AND MIT"),
            ("GPL-2.0+ OR MIT", "GPL-2.0-or-later OR MIT"),
            ("LGPL-3.0 OR AGPL-3.0", "AGPL-3.0-only OR LGPL-3.0-only"),
            ("(GPL-2.0+ OR MIT) AND LGPL-2.1", "(GPL-2.0-or-later OR MIT) AND LGPL-2.1-only"),
            ("MIT OR (Apache-2.0 AND GPL-3.0)", "Apache-2.0 AND GPL-3.0-only OR MIT"),
            ("GPL-2.0 or MIT", "GPL-2.0-only OR MIT"),
            ("GPL-2.0, MIT", "GPL-2.0-only OR MIT"),
            ("GPL-2.0+/MIT", "GPL-2.0-or-later OR MIT"),
            # The two spellings of one license are one operand.
            ("GPL-2.0 AND GPL-2.0-only", "GPL-2.0-only"),
        ],
    )
    def test_deprecated_id_inside_an_expression_is_rewritten(self, raw, expected):
        assert normalize_license(raw) == expected

    def test_current_ids_are_the_control(self):
        assert normalize_license("GPL-2.0-only AND MIT") == "GPL-2.0-only AND MIT"
        assert normalize_license("GPL-3.0-or-later AND MIT") == "GPL-3.0-or-later AND MIT"

    @pytest.mark.parametrize(
        "raw, expected",
        [
            (
                "GPL-2.0 WITH Classpath-exception-2.0",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            ),
            ("GPL-3.0+ WITH GCC-exception-3.1", "GPL-3.0-or-later WITH GCC-exception-3.1"),
            (
                "LGPL-2.1 WITH OCaml-LGPL-linking-exception",
                "LGPL-2.1-only WITH OCaml-LGPL-linking-exception",
            ),
            ("AGPL-3.0+ WITH Made-Up-exception", "AGPL-3.0-or-later WITH Made-Up-exception"),
            (
                "GPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0",
                "GPL-2.0-only OR GPL-2.0-only WITH Classpath-exception-2.0",
            ),
            (
                "MIT AND (GPL-2.0+ WITH Bison-exception-2.2 OR LGPL-3.0)",
                "(GPL-2.0-or-later WITH Bison-exception-2.2 OR LGPL-3.0-only) AND MIT",
            ),
            # The two spellings of one term are one operand.
            (
                "GPL-2.0 WITH Bison-exception-2.2 AND GPL-2.0-only WITH Bison-exception-2.2",
                "GPL-2.0-only WITH Bison-exception-2.2",
            ),
        ],
    )
    def test_license_id_before_with_is_rewritten(self, raw, expected):
        assert normalize_license(raw) == expected
        assert normalize_license(expected) == expected

    @pytest.mark.parametrize(
        "raw, expected",
        [
            # A deprecated license ID in the exception's place is not a license.
            ("GPL-2.0 WITH GPL-3.0", "GPL-2.0-only WITH GPL-3.0"),
            ("MIT WITH GPL-2.0+", "MIT WITH GPL-2.0+"),
            # So is an exception the rules do not recognize, in the case it has.
            ("GPL-2.0 WITH made-up-Exception", "GPL-2.0-only WITH made-up-Exception"),
        ],
    )
    def test_exception_after_with_is_kept_as_written(self, raw, expected):
        assert normalize_license(raw) == expected
        # Still not one of the exceptions the rules recognize.
        assert unrecognized_exception(expected) == expected.partition(" WITH ")[2]

    @pytest.mark.parametrize(
        "raw, expected",
        [
            (
                "GPL-2.0-only WITH classpath-exception-2.0",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            ),
            ("GPL-2.0 WITH CLASSPATH-EXCEPTION-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"),
            ("apache-2.0 WITH llvm-exception", "Apache-2.0 WITH LLVM-exception"),
            (
                "(gpl-3.0-or-later WITH gcc-exception-3.1)",
                "GPL-3.0-or-later WITH GCC-exception-3.1",
            ),
        ],
    )
    def test_exception_is_recognized_in_any_case(self, raw, expected):
        # As SPDX matches exception identifiers, like license identifiers.
        assert normalize_license(raw) == expected
        assert unrecognized_exception(expected) == ""

    def test_current_and_compound_ids_before_with_are_the_control(self):
        for expr in (
            "GPL-2.0-only WITH Classpath-exception-2.0",
            "GPL-3.0-or-later WITH GCC-exception-3.1",
            "Apache-2.0 WITH LLVM-exception",
            # No ``-or-later`` ID to rewrite to.
            "MPL-2.0+ WITH Made-Up-exception",
        ):
            assert normalize_license(expr) == expr
        assert (
            normalize_license("GPL-2.0-with-classpath-exception AND GPL-2.0")
            == "GPL-2.0-only AND GPL-2.0-with-classpath-exception"
        )

    def test_plus_on_a_license_without_an_or_later_id_is_kept(self):
        assert normalize_license("MPL-2.0+ OR Apache-2.0") == "Apache-2.0 OR MPL-2.0+"

    @pytest.mark.parametrize(
        "url, expected",
        [
            ("https://www.gnu.org/licenses/gpl-2.0.html", "GPL-2.0-only"),
            ("https://www.gnu.org/licenses/gpl-3.0.html", "GPL-3.0-only"),
            ("https://www.gnu.org/licenses/lgpl-2.1.html", "LGPL-2.1-only"),
            ("https://www.gnu.org/licenses/lgpl-3.0.html", "LGPL-3.0-only"),
            ("https://www.gnu.org/licenses/agpl-3.0.html", "AGPL-3.0-only"),
            ("https://spdx.org/licenses/GPL-3.0", "GPL-3.0-only"),
            ("https://spdx.org/licenses/GPL-2.0+", "GPL-2.0-or-later"),
        ],
    )
    def test_license_url_yields_the_current_id(self, url, expected):
        assert spdx_from_license_url(url) == expected
        assert normalize_license(url) == expected

    def test_every_license_url_table_id_is_already_normalized(self):
        for marker, spdx_id in _LICENSE_URL_PREFIXES:
            assert normalize_license(spdx_id) == spdx_id, marker


class TestLicenseRefLeaves:
    """``LicenseRef-*`` maps to ``Proprietary`` one parsed leaf at a time, so
    a reference never stands in for the operands around it."""

    @pytest.mark.parametrize(
        "leading, trailing, expected",
        [
            (
                "LicenseRef-custom AND GPL-3.0-only",
                "GPL-3.0-only AND LicenseRef-custom",
                "GPL-3.0-only AND Proprietary",
            ),
            ("LicenseRef-custom OR MIT", "MIT OR LicenseRef-custom", "MIT OR Proprietary"),
            (
                "LicenseRef-custom OR GPL-3.0-only",
                "GPL-3.0-only OR LicenseRef-custom",
                "GPL-3.0-only OR Proprietary",
            ),
            (
                "(LicenseRef-custom OR MIT) AND Apache-2.0",
                "Apache-2.0 AND (MIT OR LicenseRef-custom)",
                "(MIT OR Proprietary) AND Apache-2.0",
            ),
        ],
    )
    def test_reference_position_does_not_change_the_result(self, leading, trailing, expected):
        assert normalize_license(leading) == expected
        assert normalize_license(trailing) == expected

    def test_reference_alone_is_the_control(self):
        assert normalize_license("LicenseRef-custom") == "Proprietary"
        assert normalize_license("(LicenseRef-custom)") == "Proprietary"
        assert normalize_license("licenseref-custom") == "Proprietary"

    def test_operators_set_off_by_other_whitespace_are_still_operators(self):
        assert (
            normalize_license("LicenseRef-custom\tAND\tGPL-3.0-only")
            == "GPL-3.0-only AND Proprietary"
        )

    def test_public_domain_sentinel_is_not_a_custom_reference(self):
        assert (
            normalize_license("LicenseRef-Public-Domain OR GPL-3.0-only")
            == "GPL-3.0-only OR LicenseRef-Public-Domain"
        )

    def test_reference_with_an_exception_is_one_custom_leaf(self):
        assert normalize_license("LicenseRef-custom WITH Classpath-exception-2.0") == "Proprietary"
        assert (
            normalize_license("MIT AND LicenseRef-custom WITH Classpath-exception-2.0")
            == "MIT AND Proprietary"
        )

    def test_expression_of_references_only_is_proprietary(self):
        assert normalize_license("LicenseRef-a AND LicenseRef-b") == "Proprietary"
        assert normalize_license("LicenseRef-a OR LicenseRef-b") == "Proprietary"

    def test_reference_followed_by_prose_is_not_an_expression(self):
        assert normalize_license("LicenseRef-custom plus other terms") == "UNKNOWN"

    def test_unbalanced_expression_is_unknown(self):
        assert normalize_license("LicenseRef-custom OR (MIT") == "UNKNOWN"


class TestNormalizeIdempotence:
    """Normalizing a normalized license changes nothing."""

    @pytest.mark.parametrize(
        "raw",
        [
            # Sentinels, single IDs, aliases, classifiers, URLs.
            "",
            "UNKNOWN",
            "Proprietary",
            "MIT",
            "mit",
            "Apache License, Version 2.0",
            "GPLv3+",
            "Public Domain",
            "SEE LICENSE IN LICENSE.md",
            "LICENSE.txt",
            "License :: OSI Approved :: MIT License",
            "https://www.apache.org/licenses/LICENSE-2.0",
            "https://example.com/some-custom-license",
            "zlib-acknowledgement",
            "SomeCustomLicense",
            # Flat compounds in every operand order.
            "MIT OR Apache-2.0",
            "Apache-2.0 OR MIT",
            "MIT AND BSD-3-Clause",
            "BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0",
            "MIT OR GPL-3.0-only AND BSD-3-Clause",
            "GPL-3.0-only AND BSD-3-Clause OR MIT",
            # Grouping: required, redundant, nested, repeated.
            "(MIT OR Apache-2.0) AND Unicode-DFS-2016",
            "Unicode-DFS-2016 AND (MIT OR Apache-2.0)",
            "((MIT OR Apache-2.0))",
            "(MIT) AND (Apache-2.0)",
            "(MIT AND Zlib) AND Apache-2.0",
            "(Apache-2.0 OR Zlib) OR MIT",
            "(MIT OR ISC) AND (Apache-2.0 AND (Zlib OR 0BSD))",
            "((MIT OR ISC) AND Zlib) OR (Apache-2.0 AND (0BSD OR BSD-3-Clause))",
            "(MIT OR ISC) AND (ISC OR MIT)",
            "MIT AND MIT",
            # WITH leaves.
            "Apache-2.0 WITH LLVM-exception",
            "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
            "GPL-2.0-only WITH Classpath-exception-2.0 AND MIT",
            "GPL-2.0-with-classpath-exception",
            # Custom references in every position.
            "LicenseRef-custom",
            "LicenseRef-Public-Domain",
            "LicenseRef-custom AND GPL-3.0-only",
            "GPL-3.0-only AND LicenseRef-custom",
            "LicenseRef-custom OR MIT",
            "MIT OR LicenseRef-custom",
            "(LicenseRef-custom OR MIT) AND Apache-2.0",
            "LicenseRef-a AND LicenseRef-b",
            "LicenseRef-custom WITH Classpath-exception-2.0",
            "MIT OR LicenseRef-Vendor-Proprietary",
            # Prose separators and connectors.
            "MIT/Apache-2.0",
            "MIT, Apache-2.0, BSD-3-Clause",
            "BSD, Public Domain",
            "MIT -or- Apache License 2.0",
            "MIT and ISC",
            "BSD or MIT",
            "GPL-3.0-only or Apache-2.0 and AGPL-3.0-only",
            "(MIT or Apache-2.0) and GPL-3.0-only",
            "CDDL+GPL and MIT",
            "MIT, LicenseRef-custom",
            # The pairs the deps.dev join rewrites.
            "CDDL-1.0 AND GPL-2.0-with-classpath-exception",
            "Apache-2.0 AND CDDL-1.0 AND GPL-2.0-with-classpath-exception",
            "LGPL-3.0-only AND GPL-3.0-or-later",
            "Apache-2.0 AND GPL-3.0-only AND LGPL-3.0-only",
            # Deprecated GNU spellings: alone, in compounds, and from URLs.
            "GPL-2.0",
            "GPL-3.0+",
            "LGPL-3.0+",
            "GPL-2.0 AND MIT",
            "GPL-3.0+ AND MIT",
            "MIT OR (Apache-2.0 AND GPL-3.0)",
            "GPL-2.0 AND GPL-2.0-only",
            "LGPL-3.0 AND GPL-3.0",
            "LGPL-2.1 AND GPL-2.0 AND MIT",
            "CDDL-1.0 AND GPL-2.0",
            "CDDL v1.1 / GPL v2 dual license",
            "https://www.gnu.org/licenses/gpl-3.0.html",
            "https://www.gnu.org/licenses/lgpl-2.1.html",
            "https://spdx.org/licenses/GPL-2.0+",
            "GPL-2.0 WITH Classpath-exception-2.0",
            "MPL-2.0+ OR Apache-2.0",
            # Unbalanced parens.
            "(MIT OR Apache-2.0",
            "((MIT)",
            "LicenseRef-custom OR (MIT",
            # Whitespace.
            "  MIT   OR\tApache-2.0  ",
        ],
    )
    def test_normalizing_a_result_changes_nothing(self, raw):
        once = normalize_license(raw)
        assert normalize_license(once) == once

    def test_every_alias_and_classifier_result_is_stable(self):
        for raw in (*_NORMALIZATION_MAP, *_CLASSIFIER_MAP):
            once = normalize_license(raw)
            assert normalize_license(once) == once, raw


class TestAndJoinLicenses:
    """Composing independent license entries into one ``AND`` expression."""

    def test_simple_operands_join_bare(self):
        assert and_join_licenses(["MIT", "Apache-2.0"]) == "MIT AND Apache-2.0"
        assert and_join_licenses(["MIT", "Apache-2.0", "ISC"]) == "MIT AND Apache-2.0 AND ISC"

    @pytest.mark.parametrize(
        "operands, expected",
        [
            (
                ["Apache-2.0 OR GPL-2.0-only", "AGPL-3.0-only"],
                "(Apache-2.0 OR GPL-2.0-only) AND AGPL-3.0-only",
            ),
            (
                ["AGPL-3.0-only", "Apache-2.0 OR GPL-2.0-only"],
                "AGPL-3.0-only AND (Apache-2.0 OR GPL-2.0-only)",
            ),
            (["MIT OR ISC", "Apache-2.0 OR Zlib"], "(MIT OR ISC) AND (Apache-2.0 OR Zlib)"),
        ],
    )
    def test_operand_with_a_top_level_or_is_parenthesised(self, operands, expected):
        # Joined bare, ``A OR B`` and ``C`` would parse as ``A OR (B AND C)``.
        assert and_join_licenses(operands) == expected

    def test_operand_without_a_top_level_or_is_not_wrapped(self):
        # An ``AND`` chain, a ``WITH`` leaf and an ``OR`` already inside its
        # own group all keep their meaning when joined bare.
        assert and_join_licenses(["MIT AND ISC", "Zlib"]) == "MIT AND ISC AND Zlib"
        assert (
            and_join_licenses(["GPL-2.0-only WITH Classpath-exception-2.0", "MIT"])
            == "GPL-2.0-only WITH Classpath-exception-2.0 AND MIT"
        )
        assert (
            and_join_licenses(["(MIT OR ISC) AND Zlib", "0BSD"]) == "(MIT OR ISC) AND Zlib AND 0BSD"
        )

    @pytest.mark.parametrize("operand", ["MIT\tOR\tISC", "MIT  OR  ISC", " MIT OR\nISC "])
    def test_or_set_off_by_other_whitespace_is_still_grouped(self, operand):
        assert and_join_licenses([operand, "Zlib"]) == "(MIT OR ISC) AND Zlib"

    def test_grouped_join_normalizes_the_same_in_either_order(self):
        entries = ["Apache-2.0 OR GPL-2.0-only", "AGPL-3.0-only"]
        expected = "(Apache-2.0 OR GPL-2.0-only) AND AGPL-3.0-only"
        assert normalize_license(and_join_licenses(entries)) == expected
        assert normalize_license(and_join_licenses(entries[::-1])) == expected


class TestLowercaseConnectorPrecedence:
    """A string mixing lowercase ``and`` / ``or`` reads with SPDX precedence."""

    def test_or_binds_looser_than_and(self):
        expected = "AGPL-3.0-only AND Apache-2.0 OR GPL-3.0-only"
        assert normalize_license("GPL-3.0-only or Apache-2.0 and AGPL-3.0-only") == expected
        assert normalize_license("Apache-2.0 and AGPL-3.0-only or GPL-3.0-only") == expected
        assert normalize_license("AGPL-3.0-only and Apache-2.0 or GPL-3.0-only") == expected

    @pytest.mark.parametrize(
        "lowercase, uppercase",
        [
            (
                "GPL-3.0-only or Apache-2.0 and AGPL-3.0-only",
                "GPL-3.0-only OR Apache-2.0 AND AGPL-3.0-only",
            ),
            (
                "Apache-2.0 and AGPL-3.0-only or GPL-3.0-only",
                "Apache-2.0 AND AGPL-3.0-only OR GPL-3.0-only",
            ),
            ("MIT or Apache-2.0 and GPL-3.0-only", "MIT OR Apache-2.0 AND GPL-3.0-only"),
            ("MIT and ISC or Apache-2.0 and Zlib", "MIT AND ISC OR Apache-2.0 AND Zlib"),
            ("MIT or ISC or Apache-2.0 and Zlib", "MIT OR ISC OR Apache-2.0 AND Zlib"),
            ("MIT And ISC Or Apache-2.0", "MIT AND ISC OR Apache-2.0"),
            # Explicit grouping survives the connector split.
            ("(MIT or Apache-2.0) and GPL-3.0-only", "(MIT OR Apache-2.0) AND GPL-3.0-only"),
            ("GPL-3.0-only and (MIT or Apache-2.0)", "GPL-3.0-only AND (MIT OR Apache-2.0)"),
            ("MIT and (Apache-2.0 or GPL-3.0-only)", "MIT AND (Apache-2.0 OR GPL-3.0-only)"),
            (
                "(MIT or Apache-2.0) and (GPL-3.0-only or ISC)",
                "(MIT OR Apache-2.0) AND (GPL-3.0-only OR ISC)",
            ),
            # Single-connector controls.
            ("MIT and ISC", "MIT AND ISC"),
            ("MIT or ISC", "MIT OR ISC"),
        ],
    )
    def test_lowercase_connectors_normalize_like_uppercase_operators(self, lowercase, uppercase):
        assert normalize_license(lowercase) == normalize_license(uppercase)

    def test_and_operand_that_expands_to_an_or_keeps_its_group(self):
        # The left side resolves through the alias map to a two-arm ``OR``;
        # the right side must stay binding on both arms.
        assert (
            normalize_license("CDDL+GPL and MIT")
            == "(CDDL-1.0 OR GPL-2.0-with-classpath-exception) AND MIT"
        )

    def test_mixing_lowercase_connectors_with_uppercase_operators_is_unknown(self):
        assert normalize_license("MIT or Apache-2.0 AND GPL-3.0-only") == "UNKNOWN"
        assert normalize_license("GPL v3 or MIT AND ISC License") == "UNKNOWN"


class TestLicenseNames:
    """A license has one spelling in the result, wherever its name stands and
    whatever the case of the operators beside it."""

    def test_every_listed_id_is_recognized_in_any_case(self):
        for license_id in KNOWN_SPDX_IDS | DEPRECATED_SPDX_IDS:
            current = canonical_license_id(license_id)
            for spelling in (license_id, license_id.lower(), license_id.upper()):
                assert normalize_license(spelling) == current, spelling

    @pytest.mark.parametrize(
        "name, license_id",
        [
            ("GPL-3", "GPL-3.0-only"),
            ("gpl-3", "GPL-3.0-only"),
            ("GPL-v3", "GPL-3.0-only"),
            ("GPL_3", "GPL-3.0-only"),
            ("GPL 3", "GPL-3.0-only"),
            ("GNU GPL 3", "GPL-3.0-only"),
            ("GPL-3+", "GPL-3.0-or-later"),
            ("GPL-3-or-later", "GPL-3.0-or-later"),
            ("GPL version 2", "GPL-2.0-only"),
            ("LGPL version 2.1", "LGPL-2.1-only"),
            ("LGPL-3", "LGPL-3.0-only"),
            ("AGPL-3", "AGPL-3.0-only"),
            ("EPL-1", "EPL-1.0"),
            ("CDDL-1", "CDDL-1.0"),
            ("MPL-1", "MPL-1.0"),
            ("CC-BY-SA 4", "CC-BY-SA-4.0"),
            ("Apache-2", "Apache-2.0"),
        ],
    )
    def test_abbreviation_with_a_version_is_the_listed_id(self, name, license_id):
        assert normalize_license(name) == license_id
        for operator in ("AND", "OR", "and", "or"):
            assert normalize_license(f"{name} {operator} Zlib") == normalize_license(
                f"{license_id} {operator.upper()} Zlib"
            )
        assert normalize_license(f"{name} WITH LLVM-exception") == (
            f"{license_id} WITH LLVM-exception"
        )

    @pytest.mark.parametrize("name", ["GPL-4", "GPL-2.5", "MPL-3", "GPL-Custom", "BSD-5"])
    def test_version_no_listed_license_has_stands_for_nothing(self, name):
        assert normalize_license(name) == name
        assert not is_listed_license(name)

    @pytest.mark.parametrize(
        "operands",
        [
            ("GPLv3", "MIT"),
            ("GPL v3", "MIT"),
            ("gpl-3.0-only", "MIT"),
            ("AGPLv3", "MIT License"),
            ("Apache License 2.0", "BSD"),
            ("mit", "apache-2.0"),
            ("CDDL+GPL", "MIT"),
            ("Custom", "GPL-3.0-only"),
        ],
    )
    def test_case_of_the_operator_does_not_matter(self, operands):
        for operator in ("AND", "OR"):
            upper = normalize_license(f" {operator} ".join(operands))
            assert upper != "UNKNOWN"
            assert normalize_license(f" {operator.lower()} ".join(operands)) == upper
            assert normalize_license(upper) == upper

    def test_name_of_a_dual_license_keeps_its_group(self):
        assert normalize_license("CDDL+GPL AND MIT") == (
            "(CDDL-1.0 OR GPL-2.0-with-classpath-exception) AND MIT"
        )
        # Which of the two an exception is for is not said.
        assert normalize_license("CDDL+GPL WITH LLVM-exception") == "CDDL+GPL WITH LLVM-exception"

    def test_connector_inside_a_license_name_does_not_split_it(self):
        assert normalize_license('BSD 3-Clause "New" or "Revised" License AND MIT') == (
            "BSD-3-Clause AND MIT"
        )

    def test_nested_connectors_do_not_multiply_the_work(self):
        # An operand that does not resolve is not split and read a second time.
        raw = " or ".join(["MIT and Some Custom Terms"] * 30)
        start = time.perf_counter()
        assert normalize_license(raw) == "UNKNOWN"
        assert time.perf_counter() - start < 2.0


# Names that license fields, POMs and trove classifiers write licenses under,
# by the license each one states.
_NAMES_IN_USE: dict[str, tuple[str, ...]] = {
    "0BSD": ("BSD Zero Clause License", "Zero-Clause BSD (0BSD)"),
    "AFL-3.0": (
        "Academic Free License v3.0",
        "Academic Free License 3.0",
        "Academic Free License (AFL) v. 3.0",
    ),
    "AGPL-3.0-only": (
        "GNU Affero General Public License v3 (AGPLv3)",
        "GNU Affero General Public License (AGPL) version 3.0",
        "AGPL-3.0 license",
        "License :: OSI Approved :: GNU Affero General Public License v3",
    ),
    "AGPL-3.0-or-later": ("GNU Affero General Public License v3.0 or later", "AGPLv3 or later"),
    "Apache-1.1": ("The Apache Software License, Version 1.1", "Apache License 1.1"),
    "Apache-2.0": (
        "Apache License, Version 2.0",
        "Apache License - Version 2.0",
        "Apache License, 2.0",
        "Apache License 2.0 (Apache-2.0)",
        "Apache License (ASL), Version 2.0",
        "Apache Licence 2.0",
        "Apache Public License 2.0",
        "Apache Software License (ASL)",
        "Apache Software Licenses",
        "The Apache 2.0 License",
        "The Apache License 2.0",
        "Apache License (Version 2.0)",
        "Apache 2.0 Licensed",
        # What stands beside the name in the license's own heading and notice.
        "Apache License Version 2.0, January 2004",
        'Apache License, Version 2.0 (the "License")',
        "Licensed under the Apache License, Version 2.0",
        "This project is licensed under the terms of the Apache License 2.0.",
        "Apache License 2.0 http://www.apache.org/licenses/LICENSE-2.0",
        "Apache 2.0 - see LICENSE for details",
    ),
    "Apache-2.0+": ("Apache License 2.0 or later",),
    "BSD-2-Clause": (
        "2-clause BSD",
        "2-clause BSDL",
        "2 Clause BSD License",
        "BSD License (2-clause)",
        'BSD 2-Clause "Simplified" License',
        "FreeBSD License",
        "The Simplified BSD License",
        "Two-Clause BSD License",
    ),
    "BSD-3-Clause": (
        "3 Clause BSD License",
        "BSD-3 Clause",
        "BSD (3-clause) License",
        "BSD 3 Clause License",
        "BSD New",
        "BSD New license",
        "BSD 3-clause New License",
        "BSD 3-Clause New or Revised License",
        "OSI Approved :: BSD License",
        "The BSD 3-Clause License (BSD3)",
        "The New BSD License",
        "The Revised BSD License",
        "Eclipse Distribution License",
        "Eclipse Distribution License v. 1.0",
        "Eclipse Distribution License - v 1.0",
        "Eclipse Distribution License, Version 1.0",
        "Eclipse Distribution License (New BSD License)",
        # ``2.0`` is the revised license in the numbering that calls the
        # original one 1.0, not a clause count.
        "BSD License 2.0",
        "BSD (see LICENSE)",
        "three-clause BSD",
        "Modified BSD (3-clause)",
        "BSD-3-Clause, see the LICENSE file",
    ),
    "BSD-3-Clause-Clear": ("BSD 3-Clause Clear License",),
    "BSD-4-Clause": (
        "BSD 4-Clause License",
        'BSD 4-Clause "Original" or "Old" License',
        "Original BSD License",
    ),
    "BSL-1.0": (
        "Boost License",
        "Boost Software License - Version 1.0",
        "Boost Software License, Version 1.0",
        "The Boost Software License, Version 1.0",
        "License :: OSI Approved :: Boost Software License 1.0 (BSL-1.0)",
    ),
    "BlueOak-1.0.0": (
        "Blue Oak Model License 1.0.0",
        "License :: OSI Approved :: Blue Oak Model License (BlueOak-1.0.0)",
    ),
    "CC-BY-3.0": (
        "CC BY 3.0",
        "Creative Commons Attribution 3.0",
        "Creative Commons Attribution 3.0 Unported",
    ),
    "CC-BY-4.0": (
        "CC BY 4.0",
        "Creative Commons Attribution 4.0 International",
        "Creative Commons Attribution 4.0 International License",
        "Creative Commons Attribution 4.0 International (CC BY 4.0)",
    ),
    "CC-BY-SA-3.0": (
        "Creative Commons Attribution-ShareAlike 3.0 Unported",
        "Creative Commons Attribution Share Alike 3.0 Unported",
    ),
    "CC-BY-SA-4.0": (
        "CC BY-SA 4.0",
        "Creative Commons Attribution-ShareAlike 4.0 International",
        "Creative Commons Attribution Share Alike 4.0 International",
    ),
    "CC0-1.0": (
        "CC0-1.0 license",
        "CC0 1.0 Universal (CC0 1.0) Public Domain Dedication",
        "Creative Commons CC0",
        "Creative Commons Zero",
        "Creative Commons Zero v1.0 Universal",
        "Public Domain, per Creative Commons CC0",
    ),
    "CDDL-1.0": (
        "Common Development and Distribution License (CDDL), Version 1.0",
        "License :: OSI Approved :: Common Development and Distribution License 1.0 (CDDL-1.0)",
    ),
    "CDDL-1.0 OR GPL-2.0-with-classpath-exception": ("CDDL + GPLv2 with the Classpath Exception",),
    "CECILL-2.1": (
        "CeCILL Free Software License Agreement v2.1",
        "License :: OSI Approved :: "
        "CEA CNRS Inria Logiciel Libre License, version 2.1 (CeCILL-2.1)",
    ),
    "CECILL-B": ("License :: CeCILL-B Free Software License Agreement (CECILL-B)",),
    "CECILL-C": ("License :: CeCILL-C Free Software License Agreement (CECILL-C)",),
    "CPL-1.0": ("Common Public License (CPL) 1.0", "Common Public License, Version 1.0"),
    "ECL-2.0": (
        "Educational Community License, Version 2.0",
        "License :: OSI Approved :: Educational Community License, Version 2.0 (ECL-2.0)",
    ),
    "EPL-1.0": (
        "Eclipse Public License (EPL) 1.0",
        "Eclipse Public License (EPL), Version 1.0",
        "Eclipse Public License 1.0 (EPL-1.0)",
        "The Eclipse Public License, Version 1.0",
    ),
    "EPL-1.0 OR MPL-2.0": ("MPL 2.0 or EPL 1.0",),
    "EPL-2.0": ("Eclipse Public License (EPL) v. 2.0", "Eclipse Public License v2.0"),
    "EUPL-1.1": ("License :: OSI Approved :: European Union Public Licence 1.1 (EUPL 1.1)",),
    "EUPL-1.2": (
        "European Union Public Licence v. 1.2",
        "European Union Public License (EUPL), Version 1.2",
        "License :: OSI Approved :: European Union Public Licence 1.2 (EUPL 1.2)",
    ),
    "Elastic-2.0": ("Elastic License 2.0", "Elastic License v2", "Elastic License 2.0 (ELv2)"),
    "GPL-2.0-only": (
        "GNU General Public License v2.0 only",
        "The GNU General Public License, Version 2",
        "GNU GPL https://www.gnu.org/licenses/old-licenses/gpl-2.0.html",
        "The GNU General Public License, v2 with FOSS exception",
    ),
    "GPL-2.0-or-later": (
        "GNU General Public License v2 or later (GPLv2+)",
        "GNU GPL, version 2 or later",
        "GPL 2 or any later version",
        "GPL (>= 2)",
    ),
    "GPL-2.0-with-classpath-exception": (
        "GNU General Public License, version 2 (GPL2), with the classpath exception",
        "GNU General Public License (GPL), version 2, with the Classpath exception",
        "The GNU General Public License (GPL), Version 2, With Classpath Exception",
        "GNU General Public License v2.0 w/Classpath exception",
        "GNU General Public License v2.0 only, with Classpath exception",
        "GPL-2.0 with the GNU Classpath Exception",
    ),
    "GPL-3.0-only": (
        "GNU General Public License (GPL) v3",
        "GNU General Public License (GPLv3)",
        "GPL-3.0 license",
        "GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007",
    ),
    "GPL-3.0-or-later": (
        "GNU General Public License v3 or later",
        "GNU General Public License v3.0 or later",
        "GPLv3 or later",
        "GPL-3.0 or later",
        "GPL v3, or (at your option) any later version",
        "GNU GPL v3 or newer",
        "GPL version 3 and above",
    ),
    "HPND": (
        "Historical Permission Notice and Disclaimer",
        "Standard PIL License",
        "License :: OSI Approved :: Historical Permission Notice and Disclaimer (HPND)",
    ),
    "ISC": ("ISC Licence", "The ISC License", "The ISC License (ISC)"),
    "JSON": ("JSON License", "The JSON License"),
    "LGPL-2.0-only": ("GNU Library General Public License v2 (LGPLv2)",),
    "LGPL-2.1-only": (
        "GNU Lesser General Public License (LGPL), Version 2.1",
        "LGPL, version 2.1",
    ),
    "LGPL-2.1-or-later": (
        "GNU Library General Public License v2.1 or later",
        "GNU Lesser General Public License, Version 2.1 or later",
        "GNU Lesser General Public License v2.1 or later (LGPLv2.1+)",
        "LGPL (>= 2.1)",
        "LGPL >= 2.1",
    ),
    "LGPL-3.0-only": (
        "GNU Lesser General Public License (LGPL), Version 3",
        "LGPLv3 License",
        "The GNU Lesser General Public Licence, Version 3.0",
    ),
    "MIT": (
        "MIT License (Expat)",
        "MIT Licenses",
        "OSI Approved :: MIT License",
        "The MIT Licence",
        "The MIT License(MIT)",
        "mit-license",
        "MIT Licensed",
        "MIT (X11)",
        "MIT Open Source License",
        "Open source, MIT",
        "OSI Approved: MIT",
        "License: MIT",
        "Licensed under MIT",
        "Released under the MIT License.",
        "MIT License (see LICENSE)",
        "MIT - see LICENSE",
        "MIT, see LICENSE.txt for the full license text",
        "MIT License, Copyright (c) 2020 Jane Doe",
        "Copyright (c) 2020 Jane Doe\nMIT License",
        "MIT License\n\nCopyright 2019-2024 Example Inc. All rights reserved.",
    ),
    "MIT OR MPL-2.0": ("MPLv2.0, MIT Licences",),
    "MIT-0": ("License :: OSI Approved :: MIT No Attribution License (MIT-0)",),
    "MIT-CMU": ("License :: OSI Approved :: CMU License (MIT-CMU)",),
    "MPL-1.0": ("License :: OSI Approved :: Mozilla Public License 1.0 (MPL)",),
    "MPL-1.1": (
        "Mozilla Public License (MPL) 1.1",
        "Mozilla Public License 1.1 (MPL 1.1)",
        "Mozilla Public License, Version 1.1",
    ),
    "MPL-2.0": (
        "MPL 2.0 License",
        "Mozilla Public License (MPL 2.0)",
        "Mozilla Public License, version 2.0 (MPL-2.0)",
    ),
    "MS-PL": ("Microsoft Public License", "Microsoft Public License (Ms-PL)"),
    "MS-RL": ("Microsoft Reciprocal License", "Microsoft Reciprocal License (Ms-RL)"),
    "MulanPSL-2.0": (
        "Mulan Permissive Software License, Version 2",
        "License :: OSI Approved :: Mulan Permissive Software License v2 (MulanPSL-2.0)",
    ),
    "NCSA": ("NCSA License", "University of Illinois/NCSA Open Source License (NCSA)"),
    "OFL-1.1": (
        "SIL OFL 1.1",
        "SIL Open Font License, Version 1.1",
        "License :: OSI Approved :: SIL Open Font License 1.1 (OFL-1.1)",
    ),
    "OSL-3.0": (
        "Open Software License (OSL) 3.0",
        "License :: OSI Approved :: Open Software License 3.0 (OSL-3.0)",
    ),
    "OpenSSL": ("OpenSSL License",),
    "PSF-2.0": (
        "Python Software Foundation License (PSF)",
        "Python Software Foundation License 2.0",
        "PSF License v2",
    ),
    "PostgreSQL": ("PostgreSQL License", "The PostgreSQL License"),
    "Ruby": ("Ruby License",),
    "SSPL-1.0": (
        "Server Side Public License",
        "Server Side Public License, v 1",
        "Server Side Public License (SSPL), Version 1",
    ),
    "Sleepycat": ("License :: OSI Approved :: Sleepycat License",),
    "UPL-1.0": (
        "Universal Permissive License",
        "The Universal Permissive License (UPL), Version 1.0",
        "License :: OSI Approved :: Universal Permissive License (UPL)",
    ),
    "Unicode-3.0": ("Unicode License v3",),
    "Unlicense": ("The Unlicense (Unlicense)", "Unlicense License"),
    "Vim": ("Vim License",),
    "W3C": (
        "The W3C License",
        "The W3C Software License",
        "W3C License",
        "W3C Software Notice and License",
    ),
    "WTFPL": (
        "Do What The F*ck You Want To Public License",
        "Do What The Fuck You Want To Public License",
        "WTFPL License",
    ),
    "X11": ("X11 License",),
    "ZPL-2.1": (
        "Zope Public License (ZPL) Version 2.1",
        "Zope Public License 2.1",
    ),
    "Zlib": ("The zlib License", "The zlib/libpng License", "zlib/libpng License"),
}


class TestNamesInUse:
    """A widely used name of a license reads by itself, in each of its
    wordings. A name with anything more in it than that does not."""

    @pytest.mark.parametrize(
        "name, license_id",
        [(name, license_id) for license_id, names in _NAMES_IN_USE.items() for name in names],
    )
    def test_name_is_its_license(self, name, license_id):
        assert normalize_license(name) == license_id
        assert normalize_license(name.upper()) == license_id
        assert not declares_unlisted_license(name)

    @pytest.mark.parametrize(
        "name",
        [
            # What the license resembles is not the license.
            "BSD style",
            "BSD-style license",
            "MIT-style license",
            "Similar to Apache License but with the acknowledgment clause removed",
            "HSQLDB License, a BSD open source license",
            "H2 License",
            "jQuery license",
            # Another condition beside the name.
            "Apache 2.0 with Commons Clause",
            "Apache 2.0 with Commons Clause License",
            "Apache License, Version 2.0 (with Commons Clause)",
            "The Apache License 2.0 (modified)",
            "MIT (non-commercial use only)",
            "MIT License (non-commercial use only)",
            "MIT License (MIT) with Commons Clause",
            "MIT License (MIT), non-commercial use only",
            "GNU Affero General Public License, Version 3 (AGPLv3) with the Commons Clause",
            "LGPL with exceptions",
            "Public Domain, per the author",
            # The parentheses do not restate the name.
            "Apache License (GPL)",
            "GNU General Public License v2 (GPLv3)",
            "GNU Lesser General Public License (GPLv3)",
            "GNU General Public License (GPLv3) with exceptions",
            "Mozilla Public License 1.1 (MPL 2.0)",
            "Mozilla Public License 1.1 (MPL)",
            "Python License (CNRI Python License)",
            "MIT License (MIT) (Expat)",
            "Modified (modified) BSD",
            "Dual license (other) consisting of the CDDL v1.1 and GPL v2",
            # A version no such license has, or none, where the versions
            # differ in what they ask for.
            "BSD License v2",
            "GNU General Public License v4 or later",
            "GNU General Public License v2.1 only",
            "Mozilla Public License 3.0",
            "Elastic License",
            # Neutral words around a name, and more than the name.
            "MIT style, see LICENSE",
            "Licensed under the MIT License with the Commons Clause",
            "MIT License (see LICENSE for additional restrictions)",
            "MIT, see LICENSE for additional terms",
            "Not licensed under MIT",
            "Apache License 2.0 http://example.com/terms",
            "Apache License 2.0 https://www.gnu.org/licenses/gpl-3.0.html",
            "MIT License, Copyright (c) 2020 Example, non-commercial use only",
            "MIT License\nnon-commercial use only",
            "MIT, All rights reserved, no redistribution",
            "or later",
            "GPL or later",
            # A word that is a listed ID as well as part of other names.
            "Intel License",
            # A placeholder is no license with ``license`` behind it either.
            "Custom License",
            "Other License",
            "License :: Freeware",
            "License :: Free for non-commercial use",
        ],
    )
    def test_anything_else_is_left_to_review(self, name):
        assert normalize_license(name) in ("UNKNOWN", "Proprietary")
        assert declares_unlisted_license(name)

    @pytest.mark.parametrize(
        ("name", "family"),
        [
            ("GPL", "GPL"),
            ("GPL License", "GPL"),
            ("GPL-License", "GPL"),
            ("GNU GPL", "GPL"),
            ("The GNU General Public License", "GPL"),
            ("Licensed under the GNU General Public License.", "GPL"),
            ("GNU Affero General Public License", "AGPL"),
            ("Affero GPL", "AGPL"),
            ("GNU Lesser General Public License (LGPL)", "LGPL"),
            ("GNU Library or Lesser General Public License (LGPL)", "LGPL"),
            ("GNU Free Documentation License", "GFDL"),
            ("Mozilla Public License", "MPL"),
            ("Eclipse Public License (EPL)", "EPL"),
            ("Common Development and Distribution License", "CDDL"),
            ("Open Software License (OSL)", "OSL"),
            ("European Union Public Licence", "EUPL"),
            ("Creative Commons Attribution", "CC-BY"),
            ("Creative Commons Attribution-ShareAlike", "CC-BY-SA"),
            ("Artistic License", "Artistic"),
            ("License :: OSI Approved :: Zope Public License", "ZPL"),
            ("License :: OSI Approved :: Academic Free License (AFL)", "AFL"),
        ],
    )
    def test_family_without_a_version_is_given_none(self, name, family):
        # Its versions have different terms, so it is reported as the family;
        # a source that states the version answers.
        assert normalize_license(name) == family
        assert normalize_license(family) == family
        assert is_family_without_version(family)
        assert not is_listed_license(family)
        assert not names_only_listed_licenses(f"MIT OR {family}")

    @pytest.mark.parametrize(
        ("name", "others", "stated"),
        [
            ("GPL", ["GPL-2.0-only"], ["GPL-2.0-only"]),
            ("GPL", ["MIT", "GPL-3.0-or-later"], ["GPL-3.0-or-later"]),
            (
                "License :: OSI Approved :: GNU General Public License (GPL)",
                ["License :: OSI Approved :: GNU General Public License v2 (GPLv2)"],
                ["License :: OSI Approved :: GNU General Public License v2 (GPLv2)"],
            ),
            ("Mozilla Public License (see LICENSE)", ["MPL-1.1"], ["MPL-1.1"]),
            ("Apache License", ["Apache-1.1"], ["Apache-1.1"]),
            # Of another family, or of the same one without a version.
            ("GPL", ["LGPL-2.1-only", "AGPL-3.0-only", "GPL"], []),
            ("Mozilla Public License", ["EPL-2.0", ""], []),
            # A name that says more than the family, a version included.
            ("GPL-3.0-only", ["GPL-2.0-only"], []),
            ("GPL, academic use only", ["GPL-2.0-only"], []),
            ("MIT License", ["MIT"], []),
            ("", ["GPL-2.0-only"], []),
        ],
    )
    def test_version_comes_from_a_source_of_the_same_family(self, name, others, stated):
        assert versions_stated_beside(name, others) == stated

    def test_wordings_of_one_name_have_one_license(self):
        licenses: dict[str, set[str]] = {}
        for alias, license_id in _NORMALIZATION_MAP.items():
            licenses.setdefault(_name_key(alias), set()).add(license_id)
        assert {key: found for key, found in licenses.items() if len(found) > 1} == {}

    def test_every_classifier_agrees_with_the_name_in_it(self):
        for classifier, license_id in _CLASSIFIER_MAP.items():
            name = classifier.rpartition(" :: ")[2]
            assert normalize_license(name) in (license_id, "UNKNOWN"), classifier

    def test_separators_do_not_multiply_the_work(self):
        start = time.perf_counter()
        for raw in (
            "- " * 499,
            "v-" * 499,
            "(" + " -" * 498 + ")",
            "1 clause " * 110,
            "1" + " license" * 120,
            "see the " * 124,
            "x" + " ,:(-" * 199,
            "licensed under " * 66,
            "open source " * 83,
            "1 or later " * 90,
            "1 or" + " " * 990,
            ">= 1" * 249,
            "a " * 490 + "http://",
            "copyright " * 99,
            "(c) A " * 160,
            "1, 1 january 2004" * 58,
        ):
            assert normalize_license(raw) == "UNKNOWN", raw[:20]
        assert time.perf_counter() - start < 2.0


class TestBundledLicensePairs:
    """The two pairs a multi-entry deps.dev ``licenses`` array is rewritten
    for: a GPL text listed beside the LGPL that refers to it, and the
    Sun/Oracle CDDL + GPL-with-Classpath dual license listed as two entries.

    :func:`collapse_bundled_license_pairs` takes the normalized entries, as
    the deps.dev resolver hands them over.
    """

    @staticmethod
    def _collapsed(*entries: str) -> list[str]:
        return collapse_bundled_license_pairs([normalize_license(entry) for entry in entries])

    def test_lgpl_and_gpl_same_version_collapses_to_lgpl(self):
        # An LGPL package that also ships the GPL text. The surviving LGPL
        # entry is in its current spelling.
        assert self._collapsed("LGPL-3.0", "GPL-3.0") == ["LGPL-3.0-only"]
        assert self._collapsed("GPL-3.0", "LGPL-3.0") == ["LGPL-3.0-only"]
        assert self._collapsed("GPL-3.0", "GPL-3.0-or-later", "LGPL-3.0") == ["LGPL-3.0-only"]
        assert self._collapsed("GPL-3.0+", "LGPL-3.0+") == ["LGPL-3.0-or-later"]

    def test_lgpl_2_1_and_gpl_2_0_collapses(self):
        # LGPL-2.1 explicitly references GPL-2.0 in its text — same
        # inclusion relationship as the matching-X.Y case.
        assert self._collapsed("LGPL-2.1", "GPL-2.0") == ["LGPL-2.1-only"]
        assert self._collapsed("GPL-2.0-only", "LGPL-2.1-only") == ["LGPL-2.1-only"]

    def test_lgpl_only_and_gpl_or_later_variants_collapse(self):
        # ``-only`` / ``-or-later`` SPDX suffixes shouldn't block the
        # match — the inclusion relation is per license family, not
        # per exact identifier string.
        assert self._collapsed("LGPL-3.0-only", "GPL-3.0-or-later") == ["LGPL-3.0-only"]

    @pytest.mark.parametrize(
        "entries",
        [
            # The inclusion only goes one way.
            ["LGPL-3.0-only"],
            ["LGPL-3.0-only", "MIT"],
            ["GPL-3.0-only"],
            ["GPL-2.0-only", "GPL-3.0-only"],
            # LGPL-3.0 references GPL-3.0, not GPL-2.0.
            ["LGPL-3.0-only", "GPL-2.0-only"],
            # An entry that is an expression is what somebody wrote, not two
            # texts found side by side.
            ["GPL-2.0-only AND LGPL-2.1-only", "MIT"],
            ["GPL-3.0-only AND MIT", "LGPL-3.0-only"],
            ["LGPL-3.0-only AND MIT", "GPL-3.0-only"],
            ["CDDL-1.0 AND GPL-2.0-with-classpath-exception", "MIT"],
            ["GPL-3.0-only OR LGPL-3.0-only", "MIT"],
            # A longer array might genuinely be all-apply.
            ["Apache-2.0", "CDDL-1.0", "GPL-2.0-with-classpath-exception"],
            ["CDDL-1.0", "CDDL-1.1", "GPL-2.0-with-classpath-exception"],
        ],
    )
    def test_any_other_array_is_left_alone(self, entries):
        assert self._collapsed(*entries) == entries

    def test_lgpl_and_gpl_beside_other_licenses(self):
        # Drop the GPL (LGPL subsumes it), keep Apache.
        assert self._collapsed("Apache-2.0", "GPL-3.0", "LGPL-3.0") == [
            "Apache-2.0",
            "LGPL-3.0-only",
        ]

    @pytest.mark.parametrize("cddl", ["CDDL-1.0", "CDDL-1.1"])
    def test_cddl_and_gpl_classpath_exception_becomes_or(self, cddl):
        # The Sun/Oracle javax.* dual license, listed as two entries.
        choice = f"{cddl} OR GPL-2.0-with-classpath-exception"
        assert self._collapsed(cddl, "GPL-2.0-with-classpath-exception") == [choice]
        reversed_entries = self._collapsed("GPL-2.0-with-classpath-exception", cddl)
        assert [normalize_license(entry) for entry in reversed_entries] == [choice]


class TestConjoinLicenses:
    """The conjunction of the entries of a license list, each normalized."""

    def test_entry_that_is_an_expression_stays_one_operand(self):
        assert conjoin_licenses(["MIT OR ISC", "Zlib"]) == "(ISC OR MIT) AND Zlib"
        assert conjoin_licenses(["MIT AND ISC", "Zlib", "MIT"]) == "ISC AND MIT AND Zlib"
        assert conjoin_licenses(["MIT"]) == "MIT"

    def test_list_longer_than_a_declared_string_is_read(self):
        licenses = sorted(KNOWN_SPDX_IDS, key=str.lower)[:200]
        conjunction = conjoin_licenses(licenses)
        assert _MAX_LICENSE_LENGTH < len(conjunction) < _MAX_CONJUNCTION_LENGTH
        assert len(conjunction.split(" AND ")) == len(licenses)

    def test_list_of_a_hostile_length_is_not(self):
        assert conjoin_licenses(["MIT"] * _MAX_CONJUNCTION_LENGTH) == "UNKNOWN"


class TestLicenseLists:
    """A comma- or slash-separated list of licenses does not say whether its
    entries are alternatives. ``normalize_license`` reads it as a choice;
    ``license_list_items`` and ``all_apply_reading`` give a caller whose
    source does not define the separator the other reading."""

    @pytest.mark.parametrize(
        "raw, items, choice, all_apply",
        [
            (
                "MIT, GPL-3.0-only",
                ("GPL-3.0-only", "MIT"),
                "GPL-3.0-only OR MIT",
                "GPL-3.0-only AND MIT",
            ),
            ("MIT/Apache-2.0", ("Apache-2.0", "MIT"), "Apache-2.0 OR MIT", "Apache-2.0 AND MIT"),
            (
                "MIT / Apache-2.0 / ISC",
                ("Apache-2.0", "ISC", "MIT"),
                "Apache-2.0 OR ISC OR MIT",
                "Apache-2.0 AND ISC AND MIT",
            ),
            # Entries are normalized like any license string.
            (
                "Eclipse Public License v2.0 / Eclipse Distribution License v1.0",
                ("BSD-3-Clause", "EPL-2.0"),
                "BSD-3-Clause OR EPL-2.0",
                "BSD-3-Clause AND EPL-2.0",
            ),
            (
                "GPL-2.0+/MIT",
                ("GPL-2.0-or-later", "MIT"),
                "GPL-2.0-or-later OR MIT",
                "GPL-2.0-or-later AND MIT",
            ),
            (
                "MIT, LicenseRef-custom",
                ("MIT", "Proprietary"),
                "MIT OR Proprietary",
                "MIT AND Proprietary",
            ),
            # A recognized note about bundled dependencies is not an entry.
            (
                "BSD-3-Clause, Apache-2.0, dependency licenses",
                ("Apache-2.0", "BSD-3-Clause"),
                "Apache-2.0 OR BSD-3-Clause",
                "Apache-2.0 AND BSD-3-Clause",
            ),
            # An entry that is itself a choice stays one entry.
            (
                "CDDL+GPL, MIT",
                ("CDDL-1.0 OR GPL-2.0-with-classpath-exception", "MIT"),
                "CDDL-1.0 OR GPL-2.0-with-classpath-exception OR MIT",
                "(CDDL-1.0 OR GPL-2.0-with-classpath-exception) AND MIT",
            ),
            (
                "MIT -or- Apache-2.0 / GPL-3.0-only",
                ("Apache-2.0 OR MIT", "GPL-3.0-only"),
                "Apache-2.0 OR GPL-3.0-only OR MIT",
                "(Apache-2.0 OR MIT) AND GPL-3.0-only",
            ),
            # An entry that only looks like an identifier is still an entry.
            (
                "FrobnicateLicense / MIT",
                ("FrobnicateLicense", "MIT"),
                "FrobnicateLicense OR MIT",
                "FrobnicateLicense AND MIT",
            ),
        ],
    )
    def test_list_has_two_readings(self, raw, items, choice, all_apply):
        assert license_list_items(raw) == items
        assert normalize_license(raw) == choice
        assert all_apply_reading(raw) == all_apply
        # Both readings are normalized expressions with one reading each.
        for reading in (choice, all_apply):
            assert normalize_license(reading) == reading
            assert license_list_items(reading) == ()

    @pytest.mark.parametrize(
        "raw",
        [
            # One license, an expression, or a connector the publisher wrote.
            "MIT",
            "MIT OR GPL-3.0-only",
            "MIT AND GPL-3.0-only",
            "MIT -or- Apache License 2.0",
            "MIT or GPL-3.0-only",
            "MIT and ISC",
            # License names that contain the separator.
            "Apache License, Version 2.0",
            "University of Illinois/NCSA Open Source License",
            "GNU General Public License, version 2, with the Classpath Exception",
            "CDDL/GPLv2+CE",
            # A list of one license.
            "MIT, MIT License",
            "Apache-2.0, dependency licenses",
            # Not a license at all.
            "",
            "UNKNOWN",
            "MIT, acme internal license",
            "MIT / foobar",
            "x" * (_MAX_LICENSE_LENGTH + 1),
        ],
    )
    def test_anything_else_has_one_reading(self, raw):
        assert license_list_items(raw) == ()
        assert all_apply_reading(raw) == ""

    def test_slash_a_source_defines_as_a_choice_has_one_reading(self):
        assert license_list_items("MIT/Apache-2.0", slash_is_choice=True) == ()
        assert all_apply_reading("MIT/GPL-3.0-only", slash_is_choice=True) == ""
        # The comma is still undefined there.
        assert license_list_items("MIT, GPL-3.0-only", slash_is_choice=True) == (
            "GPL-3.0-only",
            "MIT",
        )
        assert all_apply_reading("MIT, GPL-3.0-only", slash_is_choice=True) == (
            "GPL-3.0-only AND MIT"
        )

    @pytest.mark.parametrize(
        "raw",
        ["Ruby/BSD-2-Clause", "BSD-2-Clause, Ruby", "Ruby, Simplified BSD License"],
    )
    def test_ruby_with_its_bsd_alternative_is_a_choice_by_its_own_terms(self, raw):
        assert normalize_license(raw) == "BSD-2-Clause OR Ruby"
        assert license_list_items(raw) == ()
        assert all_apply_reading(raw) == ""

    def test_the_own_terms_table_holds_exactly_the_ruby_pair(self):
        assert frozenset({frozenset({"BSD-2-Clause", "Ruby"})}) == _ALTERNATIVES_BY_OWN_TERMS

    @pytest.mark.parametrize(
        "raw, items",
        [
            ("Ruby, MIT", ("MIT", "Ruby")),
            ("Ruby, BSD-2-Clause, MIT", ("BSD-2-Clause", "MIT", "Ruby")),
            ("Ruby/BSD-3-Clause", ("BSD-3-Clause", "Ruby")),
            ("BSD-2-Clause, MIT", ("BSD-2-Clause", "MIT")),
        ],
    )
    def test_any_other_list_with_one_of_the_pair_has_two_readings(self, raw, items):
        assert license_list_items(raw) == items

    @pytest.mark.parametrize(
        "raw",
        [
            # A separator and a connector: which binds tighter is a guess.
            "MIT/Apache-2.0 and GPL-3.0-only",
            "GPL-3.0-only and MIT/Apache-2.0",
            "MIT/Apache-2.0 And GPL-3.0-only",
            "MIT, Apache-2.0 or GPL-3.0-only",
            "MIT or Apache-2.0, GPL-3.0-only",
            "BSD or MIT/X11",
            # A list inside a list.
            "MIT, Apache-2.0/GPL-3.0-only",
            "MIT/Apache-2.0, GPL-3.0-only",
        ],
    )
    def test_list_mixed_with_a_connector_or_another_list_is_unknown(self, raw):
        assert normalize_license(raw) == "UNKNOWN"
        assert license_list_items(raw) == ()

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("MIT/Apache-2.0 AND GPL-3.0-only", "GPL-3.0-only AND MIT/Apache-2.0"),
            ("MIT,Apache-2.0 AND GPL-3.0-only", "GPL-3.0-only AND MIT,Apache-2.0"),
        ],
    )
    def test_separator_beside_and_is_not_split(self, raw, expected):
        # The operators stand as written; the operand with the separator is
        # one token that names no license.
        assert normalize_license(raw) == expected
        assert license_list_items(raw) == ()

    @pytest.mark.parametrize(
        "raw",
        [
            "https://example.com/licenses/MIT",
            "HTTPS://example.com/licenses/MIT",
            "HTTP://Example.com/MIT/Apache-2.0",
            "https://Example.com/MIT",
            "https://Example.com/MIT OR Apache-2.0",
            "FTP://Example.com/MIT",
            "git+https://Example.com/MIT",
            "MIT (https://Example.com/licenses/MIT)",
        ],
    )
    def test_url_is_never_a_license_list(self, raw):
        # A path segment that spells a permissive license is not an entry.
        assert normalize_license(raw) == "UNKNOWN"
        assert license_list_items(raw) == ()

    def test_recognized_license_url_with_an_uppercase_scheme_still_resolves(self):
        assert normalize_license("HTTPS://www.apache.org/licenses/LICENSE-2.0") == "Apache-2.0"
        assert normalize_license("HTTP://opensource.org/licenses/MIT") == "MIT"

    def test_file_pointer_to_a_url_keeps_its_routing(self):
        for raw in (
            "SEE LICENSE IN https://example.com/license.txt",
            "see https://Example.com/licenses/MIT",
        ):
            assert normalize_license(raw) == "Proprietary"
            assert license_list_items(raw) == ()

    @pytest.mark.parametrize("operator", ["AND", "OR", "and", "or"])
    def test_url_as_an_operand(self, operator):
        gpl = "https://www.gnu.org/licenses/gpl-3.0.html"
        expected = f"GPL-3.0-only {operator.upper()} MIT"
        assert normalize_license(f"MIT {operator} {gpl}") == expected

    def test_unrecognized_url_as_an_operand_names_no_license(self):
        assert normalize_license("MIT OR https://example.com/Foo") == (
            "https://example.com/Foo OR MIT"
        )

    @pytest.mark.parametrize(
        "raw, is_list",
        [
            ("MIT, GPL-3.0-only", True),
            ("MIT/Apache-2.0", True),
            ("(MIT, GPL-3.0-only)", True),
            # A list is a list whatever its entries are.
            ("MIT, MIT", True),
            ("GPL-3.0-only, acme internal license", True),
            # One license whose own name or URL holds a separator.
            ("Apache License, Version 2.0", False),
            ("University of Illinois/NCSA Open Source License", False),
            ("https://opensource.org/licenses/MIT", False),
            # No separator.
            ("MIT", False),
            ("MIT OR GPL-3.0-only", False),
            ("", False),
        ],
    )
    def test_reads_as_license_list(self, raw, is_list):
        assert reads_as_license_list(raw) is is_list


class TestUnresolvedListReadings:
    """A list with an entry that is not a recognized license normalizes to
    ``UNKNOWN``; ``unresolved_list_readings`` gives the two expressions it is
    judged as, with one ``UNKNOWN`` operand for the unrecognized entries."""

    @pytest.mark.parametrize(
        "raw, choice, all_apply",
        [
            (
                "GPL-3.0-only, acme internal license",
                "GPL-3.0-only OR UNKNOWN",
                "GPL-3.0-only AND UNKNOWN",
            ),
            ("acme internal license, MIT", "MIT OR UNKNOWN", "MIT AND UNKNOWN"),
            ("MIT / foobar", "MIT OR UNKNOWN", "MIT AND UNKNOWN"),
            # Entries are normalized like any license string, and every
            # unrecognized one is the same operand.
            (
                "GNU General Public License v3, acme internal license, other house terms",
                "GPL-3.0-only OR UNKNOWN",
                "GPL-3.0-only AND UNKNOWN",
            ),
            (
                "GPL-3.0-only, MIT, acme internal license",
                "GPL-3.0-only OR MIT OR UNKNOWN",
                "GPL-3.0-only AND MIT AND UNKNOWN",
            ),
            # A recognized note about bundled dependencies is not an entry.
            (
                "GPL-3.0-only, dependency licenses, acme internal license",
                "GPL-3.0-only OR UNKNOWN",
                "GPL-3.0-only AND UNKNOWN",
            ),
            # A recognized license name that contains the separator.
            (
                "Apache License, Version 2.0 / acme internal license",
                "Apache-2.0 OR UNKNOWN",
                "Apache-2.0 AND UNKNOWN",
            ),
            # An entry that is itself a choice stays one entry.
            (
                "MIT -or- Apache-2.0, acme internal license",
                "Apache-2.0 OR MIT OR UNKNOWN",
                "(Apache-2.0 OR MIT) AND UNKNOWN",
            ),
            ("MIT, UNKNOWN", "MIT OR UNKNOWN", "MIT AND UNKNOWN"),
        ],
    )
    def test_list_with_an_unrecognized_entry(self, raw, choice, all_apply):
        assert normalize_license(raw) == "UNKNOWN"
        assert unresolved_list_readings(raw) == (choice, all_apply)
        # It is not a list with two recognized readings.
        assert license_list_items(raw) == ()
        assert all_apply_reading(raw) == ""
        # Both readings are normalized expressions.
        for reading in (choice, all_apply):
            assert normalize_license(reading) == reading
            assert unresolved_list_readings(reading) == ("", "")

    @pytest.mark.parametrize(
        "raw",
        [
            # A license, a recognized list, or an expression.
            "MIT",
            "MIT, GPL-3.0-only",
            "MIT/Apache-2.0",
            "MIT, MIT License",
            "MIT OR GPL-3.0-only",
            "GPL-3.0-only AND",
            # No entry is recognized.
            "",
            "UNKNOWN",
            "acme internal license",
            "acme internal license, other house terms",
            "acme internal license / other house terms",
            "dependency licenses, bundled dependencies",
            # A list inside a list, and a separator beside a connector.
            "MIT, Apache-2.0/GPL-3.0-only",
            "MIT/Apache-2.0, GPL-3.0-only",
            "GPL-3.0-only/acme terms, more",
            "GPL-3.0-only, acme terms and conditions",
            "GPL-3.0-only/acme terms or conditions",
            # A URL is never a list.
            "https://example.com/GPL-3.0-only, acme terms",
            "x" * (_MAX_LICENSE_LENGTH + 1),
        ],
    )
    def test_anything_else_has_no_such_readings(self, raw):
        assert unresolved_list_readings(raw) == ("", "")

    def test_string_a_later_rule_resolves_is_not_such_a_list(self):
        # The string as a whole is a choice the publisher spelled out, or it
        # names no license beside the wording that says proprietary.
        for raw, normalized in (
            ("Apache License, Version 2.0 -or- MIT", "Apache-2.0 OR MIT"),
            ("Acme, Inc. Software License Agreement", "Proprietary"),
            ("Acme, commercial license", "Proprietary"),
            ("SEE LICENSE IN LICENSE.txt, house terms", "Proprietary"),
        ):
            assert normalize_license(raw) == normalized
            assert unresolved_list_readings(raw) == ("", "")
            assert license_list_items(raw) == ()

    @pytest.mark.parametrize(
        "raw, choice, all_apply",
        [
            (
                "AGPL-3.0-only, Proprietary",
                "AGPL-3.0-only OR Proprietary",
                "AGPL-3.0-only AND Proprietary",
            ),
            (
                "GPL-3.0-only, proprietary license for commercial use",
                "GPL-3.0-only OR Proprietary",
                "GPL-3.0-only AND Proprietary",
            ),
            ("MIT, Acme EULA", "MIT OR Proprietary", "MIT AND Proprietary"),
            (
                "SEE LICENSE IN LICENSE.txt, GPL-3.0-only",
                "GPL-3.0-only OR Proprietary",
                "GPL-3.0-only AND Proprietary",
            ),
            (
                "GPL-3.0-only / Acme Software License, Inc.",
                "GPL-3.0-only OR Proprietary",
                "GPL-3.0-only AND Proprietary",
            ),
            # A license whose risk class is unknown is still a license.
            ("SSPL-1.0, Proprietary", "Proprietary OR SSPL-1.0", "Proprietary AND SSPL-1.0"),
        ],
    )
    def test_wording_that_says_proprietary_is_one_entry(self, raw, choice, all_apply):
        assert normalize_license(raw) == choice
        assert all_apply_reading(raw) == all_apply

    @pytest.mark.parametrize(
        "raw", ["GPL-3.0-only, Acme EULA, house terms", "GPL-3.0-only, see LICENSE, house terms"]
    )
    def test_wording_that_says_proprietary_beside_an_unrecognized_entry(self, raw):
        assert normalize_license(raw) == "UNKNOWN"
        choice, all_apply = unresolved_list_readings(raw)
        assert choice == "GPL-3.0-only OR Proprietary OR UNKNOWN"
        assert all_apply == "GPL-3.0-only AND Proprietary AND UNKNOWN"

    def test_proprietary_wording_in_a_list_inside_a_list_does_not_hide_a_license(self):
        for raw in ("MIT / GPL-3.0-only, proprietary terms", "GPL-3.0-only, Acme EULA / MIT"):
            assert normalize_license(raw) == "UNKNOWN"
            assert license_list_items(raw) == ()
            assert unresolved_list_readings(raw) == ("", "")


class TestLicenseFilePointer:
    """A value that names a bundled license file is told apart from one that
    declares a license, proprietary ones included."""

    @pytest.mark.parametrize(
        "raw",
        [
            "LICENSE",
            "LICENCE",
            "license",
            "COPYING",
            "LICENSE.txt",
            "LICENSE.md",
            "(LICENSE)",
            "  LICENSE.txt  ",
            "See COPYING",
            "SEE LICENSE IN LICENSE.md",
            "SEE LICENSE IN https://example.com/license.txt",
        ],
    )
    def test_file_pointer(self, raw):
        assert is_license_file_pointer(raw) is True
        assert normalize_license(raw) == "Proprietary"

    @pytest.mark.parametrize(
        "raw",
        [
            "Proprietary",
            "proprietary",
            "Proprietary License",
            "LicenseRef-custom",
            "custom",
            "License :: Other/Proprietary License",
        ],
    )
    def test_proprietary_declaration_is_not_a_pointer(self, raw):
        assert is_license_file_pointer(raw) is False
        assert normalize_license(raw) == "Proprietary"

    def test_license_and_empty_value_are_not_pointers(self):
        for raw in ("MIT", "MIT License", "", "see the license file for details"):
            assert is_license_file_pointer(raw) is False


class TestProprietaryDeclaration:
    """A short declared value that says the package is proprietary, commercial,
    closed-source, or for internal use only reads as ``Proprietary``."""

    @pytest.mark.parametrize(
        "raw",
        [
            "Commercial License",
            "commercial",
            "COMMERCIAL LICENCE",
            "Closed source",
            "closed-source software",
            "closedsource",
            "Internal use only",
            "For internal use only",
            "internal-use only",
            "(Commercial License)",
            "  Commercial License  ",
            "Closed source and commercial",
            "Commercial and non-commercial licenses available",
            "Commercial License " + "x" * (_MAX_DECLARATION_LENGTH - 19),
            # A slash or a comma that separates no license off.
            "Commercial License - see https://example.com/terms",
            "Proprietary - see https://example.com/eula",
            "Acme Inc., commercial license",
        ],
    )
    def test_declaration_is_proprietary(self, raw):
        assert declares_proprietary(raw) is True
        assert normalize_license(raw) == "Proprietary"
        assert is_license_file_pointer(raw) is False

    @pytest.mark.parametrize(
        "raw",
        [
            # Longer than a declared value, or on several lines: license text.
            "Commercial License " + "x" * (_MAX_DECLARATION_LENGTH - 18),
            "Permission is granted to use this software for any purpose, commercial or "
            "non-commercial, with or without fee, provided this notice is kept.",
            "Commercial License\nSee the terms below.",
            "Commercial License\r\nSee the terms below.",
            # No such wording.
            "Not open source",
            "freeware",
            "noncommercial terms",
            # A restriction on use, not a commercial license.
            "Free for non-commercial use",
            "License :: Free for non-commercial use",
            "non commercial",
            "",
        ],
    )
    def test_anything_else_declares_nothing(self, raw):
        assert declares_proprietary(raw) is False
        assert normalize_license(raw) == "UNKNOWN"

    @pytest.mark.parametrize(
        "raw, normalized",
        [
            # One word shaped like a license ID is passed through as that ID.
            ("Commercial", "Commercial"),
            ("closed-source", "closed-source"),
            ("Non-Commercial", "Non-Commercial"),
            # An expression keeps its arms, and so does a list every entry of
            # which reads as a license.
            ("MIT OR Commercial", "Commercial OR MIT"),
            ("MIT, Commercial", "Commercial OR MIT"),
            ("Apache-2.0 WITH commercial", "UNKNOWN"),
            # A URL is not a declared value.
            ("https://example.com/commercial-license", "UNKNOWN"),
        ],
    )
    def test_value_another_rule_reads_keeps_that_reading(self, raw, normalized):
        assert normalize_license(raw) == normalized

    @pytest.mark.parametrize(
        "raw",
        [
            "GPL-3.0-only, commercial license",
            "GPL-3.0-only/commercial license",
            "MIT/commercial",
        ],
    )
    def test_list_that_names_a_license_beside_it_keeps_its_readings(self, raw):
        # The named license still binds under the all-apply reading; reading
        # the whole string as a declaration would lose it.
        assert normalize_license(raw) == "UNKNOWN"
        choice, all_apply = unresolved_list_readings(raw)
        assert choice.endswith(" OR UNKNOWN")
        assert all_apply.endswith(" AND UNKNOWN")

    def test_pointer_to_a_bundled_file_declares_nothing(self):
        for raw in ("SEE LICENSE IN commercial-license.txt", "See proprietary.txt"):
            assert is_license_file_pointer(raw) is True
            assert declares_proprietary(raw) is False
            assert normalize_license(raw) == "Proprietary"

    def test_no_license_identifier_reads_as_a_declaration(self):
        for license_id in KNOWN_SPDX_IDS:
            assert declares_proprietary(license_id) is False, license_id


class TestUnlistedDeclaration:
    """A short declared value that states a license none is known by is the
    publisher's word on it. A placeholder is not."""

    @pytest.mark.parametrize(
        "raw",
        [
            "Apache 2.0 with Commons Clause",
            "  MIT (non-commercial use only)  ",
            "Free for non-commercial use",
            "GPL-3.0-only, house terms",
            "MIT AND GPL-3.0-only AND",
            "MIT OR house terms",
            "house terms",
            "Commercial License",
            "Acme EULA",
            "LicenseRef-Acme",
            "See EULA",
            # A license that is known, under a restriction that is not.
            "MIT (non-commercial use only), all rights reserved",
            "Copyright Acme, non-commercial use only",
            "GPL-3.0-only, All rights reserved, no redistribution",
            "Apache License 2.0\nwith Commons Clause",
            "Commercial use is permitted.\nSee the terms below.",
            "Apache License 2.0 with Commons Clause License Condition v1.0 "
            "(selling the software is not permitted, see LICENSE)",
            "House terms " + "x" * 1000,
            # The address of the terms.
            "https://example.com/terms",
            "HTTPS://Example.com/LICENSE.txt",
            "Copyright 2020 Example Inc.\nhttps://example.com/terms",
            # No license is granted.
            "All rights reserved",
            "ALL RIGHTS RESERVED.",
            "all rights reserved",
            "2024 Example Inc. All rights reserved.",
            "Copyright 2019-2024 Example GmbH and contributors. All rights reserved.",
            "Copyright (c) 2020 Example Inc.\nAll rights reserved.",
        ],
    )
    def test_value_states_a_license(self, raw):
        assert declares_unlisted_license(raw) is True

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "  ",
            "-",
            "--",
            "?",
            "UNKNOWN",
            "N/A",
            "None",
            "Not specified",
            "TBD",
            "Dual License",
            "Custom",
            "non-standard",
            "License :: OSI Approved",
            "LICENSE",
            "SEE LICENSE IN terms.txt",
            "See license file",
            # A pointer to the license file, in any of its wordings.
            "see LICENSE.md for details",
            "See file LICENSE",
            "Refer to LICENSE",
            "See the LICENSE file.",
            "Please see the bundled LICENSE.txt file for the full license text",
            "file: LICENSE",
            '{file = "LICENSE"}',
            "LICENSE file",
            # A copyright notice.
            "(c) 2020 Example Inc.",
            "Copyright (c) 2020 Jane van der Berg",
            "Copyright 2019-2024 Example GmbH and contributors.",
            # The file says which rights are granted.
            "Copyright (c) 2020 Example Inc.\nAll rights reserved.\n\nSee LICENSE",
        ],
    )
    def test_value_states_nothing(self, raw):
        assert declares_unlisted_license(raw) is False
        assert normalize_license(raw) in ("UNKNOWN", "Proprietary")

    @pytest.mark.parametrize(
        "raw",
        [
            "MIT",
            "MIT OR Proprietary",
            "SomeVendor-1.0",
            "https://opensource.org/licenses/MIT",
            "MIT. Copyright (c) 2020 Example. All rights reserved.",
        ],
    )
    def test_value_with_a_reading_of_its_own_is_not_unlisted(self, raw):
        assert declares_unlisted_license(raw) is False


class TestLongLicenseString:
    """A string over a length limit has no reading at all. No limit cuts one
    short, so the start of a string is never taken for the whole."""

    def test_no_prefix_is_read(self):
        padding = " OR ISC" * 200
        for start in ("MIT", "GPL-3.0-only", "MIT AND GPL-3.0-only", "(MIT"):
            for raw in (start + padding, f"{start}, {'x' * 1000}"):
                assert normalize_license(raw) == "UNKNOWN"
                assert license_list_items(raw) == ()
                assert all_apply_reading(raw) == ""
                assert unresolved_list_readings(raw) == ("", "")
                assert malformed_expression_conjunction(raw) == ""
                assert unresolved_operand_expression(raw) == ""
                assert declares_unlisted_license(raw)

    def test_expression_past_the_shorter_limit_keeps_every_operand(self):
        raw = " AND ".join([*["MIT", "ISC", "Zlib", "Apache-2.0"] * 12, "GPL-3.0-only"])
        assert _MAX_EXPRESSION_LENGTH < len(raw) < _MAX_LICENSE_LENGTH
        assert normalize_license(raw) == "Apache-2.0 AND GPL-3.0-only AND ISC AND MIT AND Zlib"


class TestReadLicenseArray:
    """An array of license strings with no stated relation between them."""

    @pytest.mark.parametrize(
        "entries, choice, all_apply",
        [
            (["MIT", "GPL-3.0-only"], "GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT"),
            (["GPL-3.0-only", "MIT"], "GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT"),
            (
                ["MIT License", "Apache License, Version 2.0"],
                "Apache-2.0 OR MIT",
                "Apache-2.0 AND MIT",
            ),
            # One license, however often it is listed.
            (["MIT"], "MIT", ""),
            (["MIT", "MIT License"], "MIT", ""),
            # A family without a version beside a version of it.
            (["GPL", "GPL-2.0-only"], "GPL-2.0-only", ""),
            (["GPL", "LGPL-2.1-only"], "GPL OR LGPL-2.1-only", "GPL AND LGPL-2.1-only"),
            (["GPL"], "GPL", ""),
            ([], "UNKNOWN", ""),
            (["Acme house terms"], "UNKNOWN", ""),
            # An unrecognized entry is still an entry.
            (["MIT", "Acme house terms"], "MIT OR UNKNOWN", "MIT AND UNKNOWN"),
            # The pair that is a choice by the license's own terms.
            (["Ruby", "BSD-2-Clause"], "BSD-2-Clause OR Ruby", ""),
            (["BSD-2-Clause", "Ruby"], "BSD-2-Clause OR Ruby", ""),
            (["Ruby", "MIT"], "MIT OR Ruby", "MIT AND Ruby"),
            # An entry that is an expression stays one entry.
            (
                ["MIT OR Apache-2.0", "GPL-3.0-only"],
                "Apache-2.0 OR GPL-3.0-only OR MIT",
                "(Apache-2.0 OR MIT) AND GPL-3.0-only",
            ),
            (["MIT AND ISC", "Zlib"], "ISC AND MIT OR Zlib", "ISC AND MIT AND Zlib"),
            # An entry that is a list contributes its items.
            (
                ["MIT/Apache-2.0", "GPL-3.0-only"],
                "Apache-2.0 OR GPL-3.0-only OR MIT",
                "Apache-2.0 AND GPL-3.0-only AND MIT",
            ),
            (["MIT/Apache-2.0"], "Apache-2.0 OR MIT", "Apache-2.0 AND MIT"),
            (["Ruby/BSD-2-Clause"], "BSD-2-Clause OR Ruby", ""),
        ],
    )
    def test_array_readings(self, entries, choice, all_apply):
        assert read_license_array(entries) == (choice, all_apply)

    @pytest.mark.parametrize(
        ("entries", "readings"),
        [
            (["MIT"], ("MIT", "")),
            (["MIT", "GPL-3.0-only"], ("GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT")),
            (["GPL", "GPL-2.0-only"], ("GPL-2.0-only", "")),
        ],
    )
    def test_cost_does_not_grow_with_the_square_of_the_array(self, entries, readings):
        # Quadratic, each of these takes hours.
        assert read_license_array(entries * 50_000) == readings

    def test_array_of_more_entries_than_a_package_has_is_not_read(self):
        listed = sorted(KNOWN_SPDX_IDS)[: _MAX_ARRAY_ENTRIES + 1]
        choice, all_apply = read_license_array(listed[:-1])
        assert (choice.count(" OR "), all_apply.count(" AND ")) == (_MAX_ARRAY_ENTRIES - 1,) * 2
        # Repeated entries are one.
        assert read_license_array([*listed[:-1], *listed[:-1]]) == (choice, all_apply)
        assert read_license_array(listed) == ("UNKNOWN", "")


class TestExpressionOperatorsAreKept:
    """``normalize_license`` keeps the operators of an expression: the pair
    rewrites belong to the deps.dev join alone."""

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("LGPL-3.0 AND GPL-3.0", "GPL-3.0-only AND LGPL-3.0-only"),
            ("GPL-3.0-only AND LGPL-3.0-only", "GPL-3.0-only AND LGPL-3.0-only"),
            ("GPL-3.0+ AND LGPL-3.0+", "GPL-3.0-or-later AND LGPL-3.0-or-later"),
            ("LGPL-2.1 AND GPL-2.0", "GPL-2.0-only AND LGPL-2.1-only"),
            (
                "Apache-2.0 AND GPL-3.0 AND LGPL-3.0",
                "Apache-2.0 AND GPL-3.0-only AND LGPL-3.0-only",
            ),
            (
                "CDDL-1.0 AND GPL-2.0-with-classpath-exception",
                "CDDL-1.0 AND GPL-2.0-with-classpath-exception",
            ),
            (
                "CDDL-1.1 AND GPL-2.0-with-classpath-exception",
                "CDDL-1.1 AND GPL-2.0-with-classpath-exception",
            ),
            # Lowercase connectors and a license name that spells out "AND".
            ("GPL-3.0-only and LGPL-3.0-only", "GPL-3.0-only AND LGPL-3.0-only"),
            ("CDDL 1.1 AND GPL2 w/ CPE", "CDDL-1.1 AND GPL-2.0-with-classpath-exception"),
            ("EPL 2.0 AND GPL2 w/ CPE", "EPL-2.0 AND GPL-2.0-with-classpath-exception"),
        ],
    )
    def test_conjunction_keeps_every_operand(self, raw, expected):
        assert normalize_license(raw) == expected

    @pytest.mark.parametrize(
        "name",
        [
            "CDDL or GPL 2 with Classpath Exception",
            "Dual license consisting of the CDDL v1.0 and GPL v2",
            "CDDL+GPL",
            "CDDL+GPL License",
            "CDDL + GPL",
            "CDDL/GPLv2+CE",
            "CDDL + GPLv2 with classpath exception",
            "CDDL + GPL2 with classpath exception",
            "CDDL+GPLv2 with classpath exception",
            "CDDL + GPL with the classpath exception",
        ],
    )
    def test_names_of_the_cddl_gpl_dual_license_are_a_choice(self, name):
        # One license name, not a list: the dual license it names lets the
        # recipient take either license.
        assert normalize_license(name) == "CDDL-1.0 OR GPL-2.0-with-classpath-exception"

    def test_cddl_1_1_dual_license_names_are_a_choice(self):
        for name in (
            "Dual license consisting of the CDDL v1.1 and GPL v2",
            "Dual license consisting of the CDDL v1.1 and GPL 2",
        ):
            assert normalize_license(name) == "CDDL-1.1 OR GPL-2.0-with-classpath-exception"


class TestNormalizeRLicense:
    """R's DESCRIPTION License grammar → SPDX (| as OR, + file LICENSE, R tokens)."""

    @pytest.mark.parametrize(
        "raw, expected",
        [
            # ``+ file LICENSE`` keeps the structured token (the file is the
            # copyright stub R requires).
            ("MIT + file LICENSE", "MIT"),
            ("BSD_3_clause + file LICENSE", "BSD-3-Clause"),
            ("BSD_2_clause", "BSD-2-Clause"),
            # GPL/LGPL/AGPL family abbreviations and version ranges.
            ("GPL-2", "GPL-2.0-only"),
            ("GPL-3", "GPL-3.0-only"),
            ("GPL (>= 2)", "GPL-2.0-or-later"),
            ("GPL (> 2)", "GPL-3.0-or-later"),
            ("GPL (== 2)", "GPL-2.0-only"),
            ("GPL (>= 2.0)", "GPL-2.0-or-later"),
            ("GPL (>= 2.15.1)", "GPL-3.0-or-later"),
            ("GNU General Public License (>= 2)", "GPL-2.0-or-later"),
            ("LGPL (>= 2.1)", "LGPL-2.1-or-later"),
            ("LGPL (> 2)", "LGPL-2.1-or-later"),
            # A range with an upper bound, or on a license with no
            # ``-or-later`` ID, is the published versions in it.
            ("GPL (< 3)", "GPL-1.0-only OR GPL-2.0-only"),
            ("GPL (>= 2, < 4)", "GPL-2.0-only OR GPL-3.0-only"),
            ("LGPL (!= 3)", "LGPL-2.0-only OR LGPL-2.1-only"),
            ("LGPL (<= 2.0)", "LGPL-2.0-only"),
            ("MPL (< 2.0)", "MPL-1.0 OR MPL-1.1"),
            ("MPL (== 1.1)", "MPL-1.1"),
            # MPL 2.0 is no way into GPL code for what is offered under an
            # earlier version as well (its section 1.5).
            ("Mozilla Public License (>= 1.1)", "MPL-1.1"),
            ("MPL (>= 1.0)", "MPL-1.0 OR MPL-1.1"),
            ("MPL (> 1.1)", "MPL-2.0"),
            ("EPL (< 2.0)", "EPL-1.0"),
            ("CeCILL (>= 2)", "CECILL-2.0 OR CECILL-2.1"),
            ("Artistic License (>= 2.0)", "Artistic-2.0"),
            ("Apache License (>= 2)", "Apache-2.0"),
            ("European Union Public Licence (>= 1.2)", "EUPL-1.2"),
            # The names of the Creative Commons licenses in R's own list.
            ("CC BY 4.0", "CC-BY-4.0"),
            ("CC BY-SA 4.0 + file LICENSE", "CC-BY-SA-4.0"),
            # No published version in the range, no published version at all,
            # or no range R defines.
            ("GPL (>= 4)", "UNKNOWN"),
            ("GPL (== 2.5)", "UNKNOWN"),
            ("MPL (< 1.0)", "UNKNOWN"),
            ("Acme License (>= 2)", "UNKNOWN"),
            ("GPL (2)", "UNKNOWN"),
            ("GPL (>= 2", "UNKNOWN"),
            ("GPL (>= " + "9" * 5000 + ")", "UNKNOWN"),
            ("LGPL-2.1", "LGPL-2.1-only"),
            ("LGPL-2", "LGPL-2.0-only"),
            ("LGPL-3", "LGPL-3.0-only"),
            ("AGPL-3", "AGPL-3.0-only"),
            ("AGPL (>= 3)", "AGPL-3.0-or-later"),
            # Version-pin paren folded into a name the generic map recognizes.
            ("Apache License (== 2.0)", "Apache-2.0"),
            ("Artistic-2.0", "Artistic-2.0"),
            ("MIT", "MIT"),
            # ``|`` is user-choice disjunction → OR (operand-canonicalized).
            ("GPL-2 | GPL-3", "GPL-2.0-only OR GPL-3.0-only"),
            ("BSD_3_clause | MIT", "BSD-3-Clause OR MIT"),
            # An UNKNOWN alternative is dropped when a known one remains.
            ("GPL (>= 3) | file LICENCE", "GPL-3.0-or-later"),
            # A trailing empty alternative (malformed field) is dropped.
            ("GPL-2 | ", "GPL-2.0-only"),
            # R separates alternatives with ``|`` only: a slash or comma
            # inside one alternative is not a list.
            ("MIT/Apache-2.0", "UNKNOWN"),
            ("MIT, Apache-2.0", "UNKNOWN"),
            ("GPL-2 | MIT/Apache-2.0", "GPL-2.0-only"),
            # Undeterminable → UNKNOWN (routes to manual review).
            ("file LICENSE", "UNKNOWN"),
            ("file LICENCE", "UNKNOWN"),
            ("Unlimited", "UNKNOWN"),
            ("", "UNKNOWN"),
            ("   ", "UNKNOWN"),
            ("+ file LICENSE", "UNKNOWN"),
            # ``+`` joins a file to a license. Anything else after it applies
            # as well, and is not read as part of the file.
            ("MIT + GPL-3", "GPL-3.0-only AND MIT"),
            ("BSD_3_clause + AGPL-3", "AGPL-3.0-only AND BSD-3-Clause"),
            ("MIT + file LICENSE + GPL-3", "GPL-3.0-only AND MIT"),
            ("MIT + file LICENSE, GPL-3", "MIT AND UNKNOWN"),
            ("MIT + house terms", "MIT AND UNKNOWN"),
            ("MIT +", "MIT AND UNKNOWN"),
            ("MIT+file LICENSE", "MIT"),
            ("GPL-2+", "GPL-2.0-or-later"),
            ("GPL-2+ + file LICENSE", "GPL-2.0-or-later"),
        ],
    )
    def test_normalize_r_license(self, raw, expected):
        assert normalize_r_license(raw) == expected

    @pytest.mark.parametrize(
        "raw, expected",
        [
            # The template licenses: the file fills the template in.
            ("MIT + file LICENSE", "MIT"),
            ("BSD_2_clause + file LICENSE", "BSD-2-Clause"),
            ("BSD_3_clause + file LICENCE", "BSD-3-Clause"),
            # Any other license: the file's terms are an operand nobody read.
            ("GPL-2 + file LICENSE", "GPL-2.0-only AND UNKNOWN"),
            ("GPL (>= 2) + file LICENSE", "GPL-2.0-or-later AND UNKNOWN"),
            ("LGPL-2.1 + file LICENSE", "LGPL-2.1-only AND UNKNOWN"),
            ("Apache License (== 2.0) + file LICENSE", "Apache-2.0 AND UNKNOWN"),
            ("Zlib + file LICENSE", "UNKNOWN AND Zlib"),
            ("MIT or ISC + file LICENSE", "(ISC OR MIT) AND UNKNOWN"),
            # Per alternative.
            ("GPL-2 + file LICENSE | MIT + file LICENSE", "GPL-2.0-only AND UNKNOWN OR MIT"),
            ("GPL-2 | GPL-3 + file LICENSE", "GPL-2.0-only OR GPL-3.0-only AND UNKNOWN"),
            # No license is named, with or without the file.
            ("file LICENSE", "UNKNOWN"),
            ("+ file LICENSE", "UNKNOWN"),
            ("Unlimited + file LICENSE", "UNKNOWN"),
            ("GPL (>= 3) | file LICENCE", "GPL-3.0-or-later"),
            # Without the file nothing changes.
            ("GPL-2", "GPL-2.0-only"),
            ("Apache License (== 2.0)", "Apache-2.0"),
        ],
    )
    def test_file_terms_on_a_dependency_license(self, raw, expected):
        assert normalize_r_license(raw, file_terms_bind=True) == expected

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("GPL-2 + file LICENSE", "GPL-2.0-only"),
            ("LGPL-2.1 + file LICENSE", "LGPL-2.1-only"),
            ("Apache License (== 2.0) + file LICENSE", "Apache-2.0"),
        ],
    )
    def test_project_license_is_the_named_license(self, raw, expected):
        assert normalize_r_license(raw) == expected

    def test_plain_cddl_and_gpl_without_cpe_not_rewritten(self):
        # Without the classpath-exception, the AND is NOT the Sun/Oracle
        # convention — the operator is kept.
        result = normalize_license("CDDL-1.0 AND GPL-2.0")
        assert result == "CDDL-1.0 AND GPL-2.0-only"


class TestSpdxLooksLike:
    def test_only_keywords(self):
        # "OR AND" — all are SPDX keywords, non_keyword_parts is empty
        assert _looks_like_spdx("OR AND") is False

    def test_empty_string_not_spdx(self):
        assert _looks_like_spdx("") is False

    def test_very_long_string_not_spdx(self):
        assert _looks_like_spdx("MIT " * 100) is False

    def test_operator_needs_a_leaf_on_both_sides(self):
        assert _looks_like_spdx("MIT AND Apache-2.0") is True
        assert _looks_like_spdx("(MIT) AND (Apache-2.0)") is True
        # Leading, trailing, doubled, and against a paren.
        assert _looks_like_spdx("AND MIT") is False
        assert _looks_like_spdx("MIT AND") is False
        assert _looks_like_spdx("MIT AND OR Apache-2.0") is False
        assert _looks_like_spdx("MIT OR (AND)") is False
        assert _looks_like_spdx("(MIT AND) OR Apache-2.0") is False

    def test_parens_pair_up_around_leaves(self):
        assert _looks_like_spdx("(MIT OR ISC) AND (Zlib OR 0BSD)") is True
        assert _looks_like_spdx("((MIT OR ISC) AND Zlib) OR 0BSD") is True
        assert _looks_like_spdx("((MIT))") is True
        # Left open, closed before it opens, or closed twice.
        assert _looks_like_spdx("(MIT OR ISC") is False
        assert _looks_like_spdx("MIT) OR (ISC") is False
        assert _looks_like_spdx("(MIT OR ISC))") is False
        # Inside a token, or around nothing.
        assert _looks_like_spdx("MIT OR IS(C") is False
        assert _looks_like_spdx("MIT OR IS)C") is False
        assert _looks_like_spdx("MIT OR ()") is False
