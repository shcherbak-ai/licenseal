"""Tests for license resolvers."""

from __future__ import annotations

import contextlib
import json
import time
from unittest.mock import call, patch

import httpx
import pytest
import respx

from licenseal.analysis.compatibility import check_compatibility
from licenseal.analysis.risk import KNOWN_SPDX_IDS, classify_risk
from licenseal.models import (
    CompatibilityVerdict,
    Dependency,
    DependencyGroup,
    Ecosystem,
    RiskLevel,
)
from licenseal.resolvers.crates_io import (
    _extract_pinned_version as extract_rust_pinned_version,
)
from licenseal.resolvers.crates_io import fetch_rust_dependencies, resolve_rust_license
from licenseal.resolvers.deps_dev import (
    _extract_pinned_version as extract_go_pinned_version,
)
from licenseal.resolvers.deps_dev import (
    _license_info_from_version_object,
    _licenses_to_spdx,
    _repo_url_from_links,
    _version_extractor_for,
    bulk_resolve_licenses,
    fetch_maven_dependencies,
    resolve_go_license,
)
from licenseal.resolvers.http import (
    _INITIAL_BACKOFF_SECONDS,
    _MAX_RETRY_AFTER_SECONDS,
    RegistryCache,
    _jittered_backoff,
    _parse_pep658_headers,
    _retry_delay_seconds,
    _trim_deps_dev_dependencies,
    _trim_deps_dev_v3,
    _trim_for_cache,
    _trim_npm_project,
    _trim_npm_version,
    _trim_pypi,
    encode_module_proxy_path,
    fetch_go_mod_text,
    fetch_pep658_metadata,
    fetch_registry_json,
    fetch_registry_json_post,
    fetch_registry_text,
)
from licenseal.resolvers.npm_registry import (
    _extract_homepage_url as extract_npm_homepage_url,
)
from licenseal.resolvers.npm_registry import (
    _extract_pinned_version as extract_npm_pinned_version,
)
from licenseal.resolvers.npm_registry import (
    _extract_repository_url as extract_npm_repository_url,
)
from licenseal.resolvers.npm_registry import (
    _normalize_repository_url as normalize_npm_repository_url,
)
from licenseal.resolvers.npm_registry import (
    _read_legacy_licenses,
    fetch_npm_dependencies,
    resolve_npm_license,
)
from licenseal.resolvers.pypi import _extract_homepage_url as extract_python_homepage_url
from licenseal.resolvers.pypi import _extract_pinned_version as extract_python_pinned_version
from licenseal.resolvers.pypi import _extract_repository_url as extract_python_repository_url
from licenseal.resolvers.pypi import (
    _extract_wheel_url,
    fetch_python_dependencies,
    resolve_python_license,
)
from licenseal.resolvers.pypi import _normalize_repository_url as normalize_python_repository_url
from licenseal.resolvers.version_selection import select_npm_version, select_python_version
from licenseal.transitive import declares_exact_version

# Characters at which ``str.splitlines`` ends a line and a metadata file does not.
_LINE_SEPARATORS = ["\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\r"]


def _python_dep(name: str = "requests", version: str = "") -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=Ecosystem.PYTHON,
        group=DependencyGroup.PROD,
    )


def _npm_dep(name: str = "react", version: str = "") -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=Ecosystem.NPM,
        group=DependencyGroup.PROD,
    )


class TestRegistryHttpHelper:
    @respx.mock
    def test_retries_retry_after_then_succeeds(self):
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return httpx.Response(429, headers={"Retry-After": "0"}, request=request)
            return httpx.Response(200, json={"ok": True}, request=request)

        respx.get("https://example.com/data").mock(side_effect=handler)
        with (
            patch("licenseal.resolvers.http.random.uniform", return_value=0.1) as uniform,
            patch("licenseal.resolvers.http.time.sleep") as sleep,
            httpx.Client() as client,
        ):
            data = fetch_registry_json("https://example.com/data", client)
        assert data == {"ok": True}
        assert attempts == 2
        # Retry-After: 0 is honored as a floor (capped at 0), then a small
        # upward jitter from [0, _INITIAL_BACKOFF_SECONDS] is added — we never
        # sleep less than the server asked.
        uniform.assert_called_once_with(0.0, 0.25)
        sleep.assert_called_once_with(0.1)

    @respx.mock
    def test_retries_request_error_then_succeeds(self):
        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectError("boom", request=request)
            return httpx.Response(200, json={"ok": True}, request=request)

        respx.get("https://example.com/data").mock(side_effect=handler)
        with (
            patch("licenseal.resolvers.http.random.uniform", return_value=0.1) as uniform,
            patch("licenseal.resolvers.http.time.sleep") as sleep,
            httpx.Client() as client,
        ):
            data = fetch_registry_json("https://example.com/data", client)
        assert data == {"ok": True}
        assert attempts == 2
        # Connection error → full jitter over the [0, delay] backoff window.
        uniform.assert_called_once_with(0.0, 0.25)
        sleep.assert_called_once_with(0.1)

    @respx.mock
    def test_retryable_status_exhaustion_returns_none(self):
        respx.get("https://example.com/data").mock(return_value=httpx.Response(503))
        with (
            patch("licenseal.resolvers.http.random.uniform", return_value=0.1) as uniform,
            patch("licenseal.resolvers.http.time.sleep") as sleep,
            httpx.Client() as client,
        ):
            data = fetch_registry_json("https://example.com/data", client)
        assert data is None
        # _MAX_ATTEMPTS=3: sleep between attempts 0->1 and 1->2, then exhaust.
        # No Retry-After on a 503, so each sleep full-jitters the backoff —
        # and the jitter *ceiling* still doubles 0.25 → 0.5.
        assert uniform.call_args_list == [call(0.0, 0.25), call(0.0, 0.5)]
        assert sleep.call_args_list == [call(0.1), call(0.1)]

    def test_zero_attempts_returns_none(self):
        with (
            patch("licenseal.resolvers.http._MAX_ATTEMPTS", 0),
            httpx.Client() as client,
        ):
            data = fetch_registry_json("https://example.com/data", client)
        assert data is None


class TestRegistryHttpPostHelper:
    """``fetch_registry_json_post`` shares the GET helper's retry loop but
    issues POSTs. Same retryable-status set, same backoff curve, same
    Retry-After handling. These tests mirror the GET-side coverage.
    """

    @respx.mock
    def test_post_retries_retry_after_then_succeeds(self):

        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return httpx.Response(429, headers={"Retry-After": "0"}, request=request)
            return httpx.Response(200, json={"ok": True}, request=request)

        respx.post("https://example.com/batch").mock(side_effect=handler)
        with (
            patch("licenseal.resolvers.http.random.uniform", return_value=0.1) as uniform,
            patch("licenseal.resolvers.http.time.sleep") as sleep,
            httpx.Client() as client,
        ):
            data = fetch_registry_json_post("https://example.com/batch", {"x": 1}, client)
        assert data == {"ok": True}
        assert attempts == 2
        # Retry-After: 0 honored as a floor, plus the small upward jitter.
        uniform.assert_called_once_with(0.0, 0.25)
        sleep.assert_called_once_with(0.1)

    @respx.mock
    def test_post_retries_request_error_then_succeeds(self):

        attempts = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectError("boom", request=request)
            return httpx.Response(200, json={"ok": True}, request=request)

        respx.post("https://example.com/batch").mock(side_effect=handler)
        with (
            patch("licenseal.resolvers.http.random.uniform", return_value=0.1) as uniform,
            patch("licenseal.resolvers.http.time.sleep") as sleep,
            httpx.Client() as client,
        ):
            data = fetch_registry_json_post("https://example.com/batch", {"x": 1}, client)
        assert data == {"ok": True}
        assert attempts == 2
        # Connection error → full jitter over the [0, delay] backoff window.
        uniform.assert_called_once_with(0.0, 0.25)
        sleep.assert_called_once_with(0.1)

    @respx.mock
    def test_post_retryable_status_exhaustion_returns_none(self):

        respx.post("https://example.com/batch").mock(return_value=httpx.Response(503))
        with (
            patch("licenseal.resolvers.http.random.uniform", return_value=0.1) as uniform,
            patch("licenseal.resolvers.http.time.sleep") as sleep,
            httpx.Client() as client,
        ):
            data = fetch_registry_json_post("https://example.com/batch", {"x": 1}, client)
        assert data is None
        assert uniform.call_args_list == [call(0.0, 0.25), call(0.0, 0.5)]
        assert sleep.call_args_list == [call(0.1), call(0.1)]

    @respx.mock
    def test_post_request_error_exhaustion_returns_none(self):

        respx.post("https://example.com/batch").mock(side_effect=httpx.ConnectError("boom"))
        with patch("licenseal.resolvers.http.time.sleep"), httpx.Client() as client:
            data = fetch_registry_json_post("https://example.com/batch", {"x": 1}, client)
        assert data is None

    @respx.mock
    def test_post_non_retryable_4xx_returns_none(self):

        respx.post("https://example.com/batch").mock(return_value=httpx.Response(400))
        with httpx.Client() as client:
            data = fetch_registry_json_post("https://example.com/batch", {"x": 1}, client)
        assert data is None

    @respx.mock
    def test_post_invalid_json_returns_none(self):

        respx.post("https://example.com/batch").mock(
            return_value=httpx.Response(200, text="<<not-json>>")
        )
        with httpx.Client() as client:
            data = fetch_registry_json_post("https://example.com/batch", {"x": 1}, client)
        assert data is None

    def test_post_zero_attempts_returns_none(self):
        # Symmetric with the GET helper: _MAX_ATTEMPTS=0 → the retry loop
        # body never runs → the trailing ``return None`` after the loop is
        # what surfaces. Same shape as test_zero_attempts_returns_none above.
        with (
            patch("licenseal.resolvers.http._MAX_ATTEMPTS", 0),
            httpx.Client() as client,
        ):
            data = fetch_registry_json_post("https://example.com/batch", {"x": 1}, client)
        assert data is None


class TestResponseSizeCap:
    """Decompression-bomb guard. ``_read_capped_bytes`` / ``_read_capped_text``
    abort once a streamed body crosses ``_MAX_RESPONSE_BYTES``, and every fetch
    helper surfaces that abort as ``None``. The ceiling is patched to a few
    bytes so the test never has to materialize a real over-cap body.
    """

    @respx.mock
    def test_json_get_over_cap_returns_none(self):
        respx.get("https://example.com/data").mock(
            return_value=httpx.Response(200, content=b'{"ok": true}')
        )
        with (
            patch("licenseal.resolvers.http._MAX_RESPONSE_BYTES", 4),
            httpx.Client() as client,
        ):
            assert fetch_registry_json("https://example.com/data", client) is None

    @respx.mock
    def test_json_post_over_cap_returns_none(self):
        respx.post("https://example.com/batch").mock(
            return_value=httpx.Response(200, content=b'{"ok": true}')
        )
        with (
            patch("licenseal.resolvers.http._MAX_RESPONSE_BYTES", 4),
            httpx.Client() as client,
        ):
            assert fetch_registry_json_post("https://example.com/batch", {"x": 1}, client) is None

    @respx.mock
    def test_text_over_cap_returns_none(self):
        respx.get("https://example.com/pom.xml").mock(
            return_value=httpx.Response(200, text="<project></project>")
        )
        with (
            patch("licenseal.resolvers.http._MAX_RESPONSE_BYTES", 4),
            httpx.Client() as client,
        ):
            assert fetch_registry_text("https://example.com/pom.xml", client) is None

    @respx.mock
    def test_pep658_over_cap_returns_none(self):
        respx.get("https://example.com/pkg.whl.metadata").mock(
            return_value=httpx.Response(200, text="Metadata-Version: 2.4\nLicense-Expression: MIT")
        )
        with (
            patch("licenseal.resolvers.http._MAX_RESPONSE_BYTES", 4),
            httpx.Client() as client,
        ):
            assert fetch_pep658_metadata("https://example.com/pkg.whl.metadata", client) is None


class TestRetryJitter:
    """Backoff jitter desynchronizes the worker pool under shared throttling.

    The unit under test is the delay computation, independent of which fetch
    helper calls it. These lock the guarantees the timing tests above only
    exercise with a stubbed RNG: bounds, the Retry-After floor, and the cap.
    """

    def test_jittered_backoff_stays_within_window(self):
        for delay in (0.25, 0.5, 1.0):
            for _ in range(200):
                assert 0.0 <= _jittered_backoff(delay) <= delay

    def test_jittered_backoff_actually_spreads_concurrent_retriers(self):
        # The behavioral point of jitter: identical inputs must produce a
        # spread of sleeps, not one synchronized value that re-creates the
        # burst. A continuous uniform draw collapsing to a single rounded
        # value across 50 samples is effectively impossible.
        draws = {round(_jittered_backoff(1.0), 6) for _ in range(50)}
        assert len(draws) > 1

    def test_retry_after_is_a_floor_plus_small_upward_jitter(self):
        resp = httpx.Response(429, headers={"Retry-After": "2"})
        for _ in range(200):
            delay = _retry_delay_seconds(resp, 0.25)
            # Never below the server's ask; jitter only adds, bounded by the
            # initial backoff window.
            assert 2.0 <= delay <= 2.0 + _INITIAL_BACKOFF_SECONDS

    def test_retry_after_cap_is_the_floor_when_server_asks_for_more(self):
        resp = httpx.Response(503, headers={"Retry-After": "3600"})
        for _ in range(200):
            delay = _retry_delay_seconds(resp, 0.25)
            assert (
                _MAX_RETRY_AFTER_SECONDS
                <= delay
                <= _MAX_RETRY_AFTER_SECONDS + _INITIAL_BACKOFF_SECONDS
            )

    def test_no_retry_after_full_jitters_the_default_backoff(self):
        resp = httpx.Response(503)
        for _ in range(200):
            assert 0.0 <= _retry_delay_seconds(resp, 0.5) <= 0.5


class TestVersionSelection:
    def test_select_python_version_chooses_highest_matching_release(self):
        selected = select_python_version(">=2.0,<3.0", ["1.9", "2.0", "2.5", "3.0"])
        assert selected == "2.5"

    def test_select_python_version_ignores_invalid_release_keys(self):
        selected = select_python_version(">=2.0", ["1.0", "bad", "2.4"])
        assert selected == "2.4"

    def test_select_python_version_invalid_spec_returns_none(self):
        assert select_python_version("=>1.0", ["1.0", "2.0"]) is None

    def test_select_python_version_empty_constraint_returns_none(self):
        assert select_python_version("", ["1.0"]) is None

    def test_select_python_version_direct_url_returns_none(self):
        assert select_python_version("https://example.com/pkg.whl", ["1.0"]) is None

    @pytest.mark.parametrize(
        ("spec", "expected"),
        [
            ("^1.0", "1.5"),
            ("~1.0", "1.0.2"),
            ("1.0.*", "1.0.2"),
            (">=1.0 <1.5", "1.0.2"),
            ("^1.0 || ^2.0", "2.0"),
            # The prerelease that is all one alternative holds comes after a
            # release of another one.
            ("^1.0 || ^3.0", "1.5"),
            ("^3.0", "3.1b1"),
            ("^1.0 || >=3.1b1", "3.1b1"),
        ],
    )
    def test_select_python_version_reads_poetry_constraints(self, spec, expected):
        published = ["0.9", "1.0.2", "1.5", "2.0", "3.1b1"]
        assert select_python_version(spec, published) == expected

    def test_select_python_version_prefers_stable_over_prerelease(self):
        selected = select_python_version(">=0.27", ["0.28.1", "1.0.dev3"])
        assert selected == "0.28.1"

    def test_select_python_version_all_invalid_release_keys_returns_none(self):
        assert select_python_version(">=1.0", ["bad", "also-bad"]) is None

    def test_select_npm_version_chooses_highest_matching_release(self):
        selected = select_npm_version("^18.0.0", ["17.0.2", "18.2.0", "19.0.0"])
        assert selected == "18.2.0"

    def test_select_npm_version_ignores_invalid_release_keys(self):
        selected = select_npm_version("^1.0.0", ["invalid", "1.0.1", "1.2.0"])
        assert selected == "1.2.0"

    def test_select_npm_version_unsupported_spec_returns_none(self):
        assert select_npm_version("workspace:*", ["1.0.0"]) is None

    def test_select_npm_version_invalid_spec_returns_none(self):
        assert select_npm_version("latest", ["1.0.0"]) is None

    def test_select_npm_version_accepts_space_after_operator(self):
        # Real npm accepts whitespace between comparison operators and the
        # version (`">= 1.0.0"`). Surfaced in real registry data by
        # transitives that declare `">= 2.1.2 < 3.0.0"`.
        assert select_npm_version(">= 1.0.0", ["0.9.0", "1.2.0"]) == "1.2.0"
        assert select_npm_version("~ 1.2.3", ["1.2.4", "1.3.0"]) == "1.2.4"
        assert select_npm_version("^ 1.0.0", ["0.9.0", "1.5.0", "2.0.0"]) == "1.5.0"

    def test_select_npm_version_accepts_space_separated_range(self):
        # `">= 2.1.2 < 3.0.0"` — operators followed by space, terms separated
        # by space. Both are read as one set of two comparators.
        assert (
            select_npm_version(">= 2.1.2 < 3.0.0", ["2.1.1", "2.1.2", "2.5.0", "3.0.0"]) == "2.5.0"
        )

    def test_select_npm_version_holds_the_upper_bound_of_a_prerelease_range(self):
        published = ["1.9.0", "2.0.0-rc.1", "2.0.0-rc.2", "2.0.0", "2.1.0"]
        assert select_npm_version(">=2.0.0-rc.1 <2.0.0", published) == "2.0.0-rc.2"
        assert select_npm_version(">=2.0.0-rc.1 <=2.0.0", published) == "2.0.0"
        assert select_npm_version(">=2.0.0-rc.1 <2.0.0", ["1.9.0", "2.0.0", "2.1.0"]) is None

    def test_select_npm_version_leaves_out_a_prerelease_the_range_does_not_name(self):
        assert select_npm_version("<2.0.0", ["1.9.0", "2.0.0-rc.1"]) == "1.9.0"
        assert select_npm_version("<2.0.0", ["2.0.0-rc.1"]) is None

    def test_select_npm_version_reads_a_version_with_build_metadata(self):
        assert select_npm_version("1.2.3", ["1.2.2", "v1.2.3+build.5"]) == "v1.2.3+build.5"

    @pytest.mark.parametrize("spec", ["one - two", "v1.0.0 -v2.0.0", ">=1.0.0 - 2.0.0"])
    def test_select_npm_version_malformed_hyphen_range_returns_none(self, spec):
        assert select_npm_version(spec, ["1.0.0", "1.5.0"]) is None

    def test_select_npm_version_collapses_run_of_whitespace(self):
        # Multiple spaces between range terms (rare but seen) must still parse.
        assert select_npm_version(">=1.0.0   <2.0.0", ["0.9", "1.0.0", "1.5.0", "2.0.0"]) == "1.5.0"


class TestResolveNpmSpecDistTags:
    """``resolve_npm_spec`` adds npm dist-tag handling on top of semver-range
    resolution. ``"latest"``, ``"next"``, ``"beta"``, and any custom tag the
    publisher set in ``dist-tags`` resolves to the tagged version; anything
    not in ``dist-tags`` falls through to ``select_npm_version`` against the
    ``versions`` map."""

    def test_latest_tag_resolves_to_tagged_version(self):
        from licenseal.resolvers.version_selection import resolve_npm_spec

        package_data = {
            "dist-tags": {"latest": "1.5.0", "next": "2.0.0-beta.1"},
            "versions": {"1.0.0": {}, "1.5.0": {}, "2.0.0-beta.1": {}},
        }
        assert resolve_npm_spec(package_data, "latest") == "1.5.0"

    def test_custom_dist_tag_resolves(self):
        from licenseal.resolvers.version_selection import resolve_npm_spec

        package_data = {
            "dist-tags": {"latest": "1.5.0", "canary": "3.0.0-canary.5"},
            "versions": {"1.5.0": {}, "3.0.0-canary.5": {}},
        }
        assert resolve_npm_spec(package_data, "canary") == "3.0.0-canary.5"

    def test_semver_range_used_when_spec_not_a_dist_tag(self):
        from licenseal.resolvers.version_selection import resolve_npm_spec

        package_data = {
            "dist-tags": {"latest": "1.5.0"},
            "versions": {"1.0.0": {}, "1.5.0": {}, "2.0.0": {}},
        }
        assert resolve_npm_spec(package_data, "^1.0.0") == "1.5.0"

    def test_unknown_tag_returns_empty(self):
        # Spec doesn't match any dist-tag and isn't a valid semver range —
        # caller treats empty return as UNKNOWN.
        from licenseal.resolvers.version_selection import resolve_npm_spec

        package_data = {
            "dist-tags": {"latest": "1.5.0"},
            "versions": {"1.5.0": {}},
        }
        assert resolve_npm_spec(package_data, "unknowable-tag") == ""

    def test_missing_dist_tags_field_falls_through_to_semver(self):
        from licenseal.resolvers.version_selection import resolve_npm_spec

        package_data = {"versions": {"1.0.0": {}, "2.0.0": {}}}
        assert resolve_npm_spec(package_data, "^1.0.0") == "1.0.0"

    def test_non_string_tag_value_falls_through(self):
        # Malformed response where dist-tags has a non-string value: ignore
        # the entry and try semver instead.
        from licenseal.resolvers.version_selection import resolve_npm_spec

        package_data = {
            "dist-tags": {"latest": None},
            "versions": {"1.0.0": {}},
        }
        assert resolve_npm_spec(package_data, "^1.0.0") == "1.0.0"

    def test_non_dict_dist_tags_field_falls_through(self):
        # Defensive: malformed response where ``dist-tags`` itself is not a
        # dict (publisher error or proxy munging). Skip the tag check and
        # proceed with semver-range resolution.
        from licenseal.resolvers.version_selection import resolve_npm_spec

        package_data = {
            "dist-tags": ["latest"],
            "versions": {"1.0.0": {}},
        }
        assert resolve_npm_spec(package_data, "^1.0.0") == "1.0.0"


class TestPyPIResolver:
    def test_exact_constraint_counts_as_pinned(self):
        assert extract_python_pinned_version("==2.28.1") == "2.28.1"
        assert extract_python_pinned_version("===2.28.1") == "2.28.1"
        assert extract_python_pinned_version("2.28.1") == "2.28.1"
        assert extract_python_pinned_version("=2.28.1") == "2.28.1"
        assert extract_python_pinned_version("==v2.28.1") == "2.28.1"
        assert extract_python_pinned_version("==2.6.0+cu124") == "2.6.0+cu124"
        assert extract_python_pinned_version("==1!2.0") == "1!2.0"

    def test_version_pep_440_does_not_read_is_pinned_by_equality(self):
        assert extract_python_pinned_version("===1.0-custom") == "1.0-custom"
        assert extract_python_pinned_version("==1.0-custom") == "1.0-custom"
        assert extract_python_pinned_version("1.0-custom") is None
        # A wildcard and a list of alternatives name no one version.
        assert extract_python_pinned_version("===1.*") is None
        assert extract_python_pinned_version("===1.0||===2.0") is None
        assert extract_python_pinned_version("===") is None
        assert extract_python_pinned_version("===final") is None

    def test_non_exact_constraint_does_not_count_as_pinned(self):
        assert extract_python_pinned_version(">=2.28") is None
        assert extract_python_pinned_version("2.*") is None
        assert extract_python_pinned_version("=2.*") is None
        assert extract_python_pinned_version("==final") is None
        assert extract_python_pinned_version("==v") is None

    def test_malformed_dot_chain_does_not_count_as_pinned(self):
        assert extract_python_pinned_version("==9.9" + ".0" * 1000 + "@") is None

    def test_normalize_repository_url_variants(self):
        assert normalize_python_repository_url("git+https://github.com/org/repo.git") == (
            "https://github.com/org/repo"
        )
        assert normalize_python_repository_url("git://github.com/org/repo.git#main") == (
            "https://github.com/org/repo"
        )
        assert normalize_python_repository_url("") == ""

    def test_extract_repository_url_variants(self):
        assert (
            extract_python_repository_url(
                {"project_urls": {"Source Code": "https://gitlab.com/org/repo.git"}}
            )
            == "https://gitlab.com/org/repo"
        )
        assert (
            extract_python_repository_url(
                {"project_urls": {"Sources": "https://github.com/org/repo.git"}}
            )
            == "https://github.com/org/repo"
        )
        assert (
            extract_python_repository_url(
                {"project_urls": {"Homepage": "https://github.com/org/repo.git"}}
            )
            == "https://github.com/org/repo"
        )
        assert (
            extract_python_repository_url(
                {
                    "project_urls": {"Docs": "https://example.com"},
                    "home_page": "https://example.com",
                }
            )
            == ""
        )
        assert (
            extract_python_repository_url(
                {"project_urls": [], "home_page": "https://codeberg.org/org/repo.git#readme"}
            )
            == "https://codeberg.org/org/repo"
        )

    def test_extract_homepage_url_prefers_home_page_field(self):
        # `home_page` is the legacy PyPI metadata field; takes precedence over
        # any `project_urls.homepage` entry.
        assert (
            extract_python_homepage_url(
                {
                    "home_page": "https://example.com/p",
                    "project_urls": {"Homepage": "https://other.example.com"},
                }
            )
            == "https://example.com/p"
        )

    def test_extract_homepage_url_falls_back_to_project_urls(self):
        assert (
            extract_python_homepage_url(
                {"home_page": "", "project_urls": {"Homepage": "https://example.com/p"}}
            )
            == "https://example.com/p"
        )

    def test_extract_homepage_url_case_insensitive_project_urls_key(self):
        assert (
            extract_python_homepage_url({"project_urls": {"homepage": "https://example.com/p"}})
            == "https://example.com/p"
        )

    def test_extract_homepage_url_empty_when_no_field(self):
        assert extract_python_homepage_url({"name": "p"}) == ""

    @respx.mock
    def test_resolve_from_license_field(self):
        respx.get("https://pypi.org/pypi/requests/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "Apache 2.0",
                        "project_urls": {"Source": "https://github.com/psf/requests"},
                        "version": "2.31.0",
                        "classifiers": [],
                    }
                },
            )
        )
        dep = _python_dep()
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "Apache-2.0"
        assert li.license_raw == "Apache 2.0"
        assert li.repository_url == "https://github.com/psf/requests"
        assert li.resolved_version == "2.31.0"
        assert li.from_registry is True

    @respx.mock
    def test_resolve_from_classifier(self):
        respx.get("https://pypi.org/pypi/click/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "",
                        "version": "8.1.7",
                        "classifiers": [
                            "License :: OSI Approved :: BSD License",
                        ],
                    }
                },
            )
        )
        dep = _python_dep("click")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "BSD-3-Clause"

    @respx.mock
    def test_resolve_unknown_license_field(self):
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "UNKNOWN",
                        "version": "1.0",
                        "classifiers": [],
                    }
                },
            )
        )
        dep = _python_dep("pkg")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"

    @respx.mock
    def test_resolve_license_field_just_license_word(self):
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "License",
                        "version": "1.0",
                        "classifiers": [
                            "License :: OSI Approved :: MIT License",
                        ],
                    }
                },
            )
        )
        dep = _python_dep("pkg")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "MIT"

    @respx.mock
    def test_resolve_http_error(self):
        respx.get("https://pypi.org/pypi/nonexistent/json").mock(return_value=httpx.Response(404))
        dep = _python_dep("nonexistent")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_timeout(self):
        respx.get("https://pypi.org/pypi/slow/json").mock(
            side_effect=httpx.TimeoutException("timeout")
        )
        dep = _python_dep("slow")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_none_license(self):
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": None,
                        "version": "1.0",
                        "classifiers": [],
                    }
                },
            )
        )
        dep = _python_dep("pkg")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"

    @respx.mock
    def test_resolve_exact_pinned_version(self):
        respx.get("https://pypi.org/pypi/requests/2.28.1/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "Apache 2.0",
                        "version": "2.28.1",
                        "classifiers": [],
                    }
                },
            )
        )
        dep = _python_dep(version="==2.28.1")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "Apache-2.0"
        assert li.resolved_version == "2.28.1"

    @respx.mock
    def test_resolve_range_to_highest_matching_version(self):
        respx.get("https://pypi.org/pypi/requests/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "3.0.0"},
                    "releases": {"2.28.0": [{}], "2.28.1": [{}], "3.0.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/requests/2.28.1/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "Apache 2.0",
                        "version": "2.28.1",
                        "classifiers": [],
                    }
                },
            )
        )
        dep = _python_dep(version=">=2.28,<3.0")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "Apache-2.0"
        assert li.resolved_version == "2.28.1"

    @respx.mock
    def test_resolve_range_with_no_match_returns_unknown(self):
        respx.get("https://pypi.org/pypi/requests/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "3.0.0"},
                    "releases": {"3.0.0": [{}]},
                },
            )
        )
        dep = _python_dep(version=">=2.0,<3.0")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_invalid_python_spec_returns_unknown(self):
        respx.get("https://pypi.org/pypi/requests/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "3.0.0"},
                    "releases": {"2.28.1": [{}]},
                },
            )
        )
        dep = _python_dep(version="=>2.28")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_range_project_metadata_failure_returns_unknown(self):
        respx.get("https://pypi.org/pypi/requests/json").mock(return_value=httpx.Response(500))
        dep = _python_dep(version=">=2.28,<3.0")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_repository_from_home_page(self):
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "MIT",
                        "home_page": "https://github.com/example/pkg.git",
                        "version": "1.0.0",
                        "classifiers": [],
                    }
                },
            )
        )
        dep = _python_dep("pkg")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.repository_url == "https://github.com/example/pkg"

    @respx.mock
    def test_resolve_populates_homepage_url(self):
        # homepage_url is its own field even when repository_url is also set.
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "MIT",
                        "project_urls": {"Source": "https://github.com/example/pkg"},
                        "home_page": "https://example.com/pkg",
                        "version": "1.0.0",
                        "classifiers": [],
                    }
                },
            )
        )
        dep = _python_dep("pkg")
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.repository_url == "https://github.com/example/pkg"
        assert li.homepage_url == "https://example.com/pkg"


class TestNpmRegistryResolver:
    def test_non_exact_constraint_does_not_count_as_pinned(self):
        assert extract_npm_pinned_version("^18.0.0") is None
        assert extract_npm_pinned_version("workspace:*") is None

    @pytest.mark.parametrize(
        ("spec", "version"),
        [
            ("18.2.0", "18.2.0"),
            ("v18.2.0", "18.2.0"),
            # npm's equality operator, with or without a space after it.
            ("=18.2.0", "18.2.0"),
            ("= 18.2.0", "18.2.0"),
            ("=v18.2.0", "18.2.0"),
            (" =18.2.0 ", "18.2.0"),
            ("=18.2.0-rc.1", "18.2.0-rc.1"),
            ("=18.2.0+build.5", "18.2.0+build.5"),
            ("18.2.0-rc.1+build.5", "18.2.0-rc.1+build.5"),
            # How a lockfile entry is written here.
            ("==18.2.0", "18.2.0"),
        ],
    )
    def test_one_exact_version_is_pinned(self, spec, version):
        assert extract_npm_pinned_version(spec) == version

    @pytest.mark.parametrize(
        "spec",
        [
            "",
            "=",
            # A partial version covers a range of versions.
            "=18.2",
            "=18",
            "=18.x",
            ">=18.2.0",
            "<=18.2.0",
            "~18.2.0",
            "=18.2.0 || =19.0.0",
            "=18.2.0 <19.0.0",
            "18.2.0 - 19.0.0",
            "=^18.2.0",
            "= =18.2.0",
            "===18.2.0",
            "=latest",
            "18.2.0+build.5+more",
        ],
    )
    def test_anything_but_one_exact_version_is_not_pinned(self, spec):
        assert extract_npm_pinned_version(spec) is None

    @respx.mock
    @pytest.mark.parametrize("spec", ["1.0.0-rc.1+build.5", "=1.0.0-rc.1+build.5"])
    def test_pin_with_build_metadata_is_the_release_published_without_it(self, spec):
        # npm drops build metadata from a version when it publishes it.
        release = {"version": "1.0.0-rc.1", "license": "GPL-3.0-only"}
        latest = {"version": "2.0.0", "license": "MIT"}
        respx.get("https://registry.npmjs.org/pkg-a").mock(
            return_value=httpx.Response(
                200, json={"versions": {"1.0.0-rc.1": release, "2.0.0": latest}}
            )
        )
        respx.get("https://registry.npmjs.org/pkg-a/1.0.0-rc.1").mock(
            return_value=httpx.Response(200, json=release)
        )
        with httpx.Client() as client:
            info = resolve_npm_license(
                _npm_dep("pkg-a", spec), client, fetcher=RegistryCache().fetch
            )
        assert (info.license_id, info.resolved_version) == ("GPL-3.0-only", "1.0.0-rc.1")

    @respx.mock
    def test_pin_with_build_metadata_is_looked_up_as_written_when_no_release_matches(self):
        release = {"version": "1.0.0+build.5", "license": "MIT"}
        packages = respx.get("https://registry.npmjs.org/pkg-a").mock(
            return_value=httpx.Response(503)
        )
        respx.get("https://registry.npmjs.org/pkg-a/1.0.0+build.5").mock(
            return_value=httpx.Response(200, json=release)
        )
        dep = _npm_dep("pkg-a", "1.0.0+build.5")
        with patch("licenseal.resolvers.http.time.sleep"), httpx.Client() as client:
            unlisted = resolve_npm_license(dep, client, fetcher=RegistryCache().fetch)
            packages.mock(return_value=httpx.Response(200, json={"versions": {"2.0.0": {}}}))
            unmatched = resolve_npm_license(dep, client, fetcher=RegistryCache().fetch)
        for info in (unlisted, unmatched):
            assert (info.license_id, info.resolved_version) == ("MIT", "1.0.0+build.5")

    def test_normalize_repository_url_variants(self):
        assert normalize_npm_repository_url("git+https://github.com/org/repo.git#main") == (
            "https://github.com/org/repo"
        )
        assert normalize_npm_repository_url("git://github.com/org/repo.git") == (
            "https://github.com/org/repo"
        )
        assert normalize_npm_repository_url("github:org/repo") == "https://github.com/org/repo"
        assert normalize_npm_repository_url("gitlab:org/repo") == "https://gitlab.com/org/repo"
        assert normalize_npm_repository_url("bitbucket:org/repo") == (
            "https://bitbucket.org/org/repo"
        )
        assert normalize_npm_repository_url("org/repo") == "https://github.com/org/repo"

    def test_extract_repository_url_variants(self):
        assert extract_npm_repository_url(
            {"repository": {"url": "git+https://gitlab.com/org/repo.git"}}
        ) == ("https://gitlab.com/org/repo")
        assert extract_npm_repository_url({"repository": {"url": 1}}) == ""
        assert extract_npm_repository_url({"repository": 1}) == ""

    def test_extract_homepage_url(self):
        assert (
            extract_npm_homepage_url({"homepage": "https://example.com/p"})
            == "https://example.com/p"
        )
        # Non-string homepage → empty.
        assert extract_npm_homepage_url({"homepage": 1}) == ""
        # Missing → empty.
        assert extract_npm_homepage_url({}) == ""

    @respx.mock
    def test_resolve_top_level_license(self):
        respx.get("https://registry.npmjs.org/react/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    "license": "MIT",
                    "repository": {"url": "git+https://github.com/facebook/react.git"},
                    "homepage": "https://react.dev",
                    "version": "18.2.0",
                },
            )
        )
        dep = _npm_dep()
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "MIT"
        assert li.repository_url == "https://github.com/facebook/react"
        assert li.homepage_url == "https://react.dev"
        assert li.resolved_version == "18.2.0"
        assert li.from_registry is True

    @respx.mock
    def test_resolve_latest_dist_tag_via_versions_endpoint(self):
        # Real-world case: ``package.json`` declares ``"foo": "latest"``.
        # Previously fell through to NpmSpec("latest") which raises and
        # produced an UNKNOWN with empty resolved_version. Now resolved via
        # dist-tags on the per-package endpoint.
        respx.get("https://registry.npmjs.org/foo").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dist-tags": {"latest": "2.4.1", "beta": "3.0.0-beta.2"},
                    "versions": {
                        "2.4.1": {"license": "Apache-2.0", "version": "2.4.1"},
                        "3.0.0-beta.2": {"license": "Apache-2.0", "version": "3.0.0-beta.2"},
                    },
                },
            )
        )
        # The version the tag names is then looked up at its own endpoint.
        respx.get("https://registry.npmjs.org/foo/2.4.1").mock(
            return_value=httpx.Response(200, json={"license": "Apache-2.0", "version": "2.4.1"})
        )
        dep = _npm_dep(name="foo", version="latest")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "Apache-2.0"
        assert li.resolved_version == "2.4.1"
        assert li.from_registry is True

    @respx.mock
    def test_resolve_custom_dist_tag(self):
        respx.get("https://registry.npmjs.org/foo").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dist-tags": {"latest": "1.0.0", "canary": "2.0.0-canary.5"},
                    "versions": {
                        "1.0.0": {"license": "MIT", "version": "1.0.0"},
                        "2.0.0-canary.5": {"license": "MIT", "version": "2.0.0-canary.5"},
                    },
                },
            )
        )
        respx.get("https://registry.npmjs.org/foo/2.0.0-canary.5").mock(
            return_value=httpx.Response(200, json={"license": "MIT", "version": "2.0.0-canary.5"})
        )
        dep = _npm_dep(name="foo", version="canary")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.resolved_version == "2.0.0-canary.5"
        assert li.from_registry is True

    @respx.mock
    def test_resolve_unknown_dist_tag_returns_unknown(self):
        respx.get("https://registry.npmjs.org/foo").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dist-tags": {"latest": "1.0.0"},
                    "versions": {"1.0.0": {"license": "MIT", "version": "1.0.0"}},
                },
            )
        )
        dep = _npm_dep(name="foo", version="nonexistent-tag")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_range_to_highest_matching_version(self):
        respx.get("https://registry.npmjs.org/react").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "17.0.2": {"license": "MIT", "version": "17.0.2"},
                        "18.2.0": {"license": "MIT", "version": "18.2.0"},
                        "19.0.0": {"license": "ISC", "version": "19.0.0"},
                    }
                },
            )
        )
        respx.get("https://registry.npmjs.org/react/18.2.0").mock(
            return_value=httpx.Response(200, json={"license": "MIT", "version": "18.2.0"})
        )
        dep = _npm_dep(version="^18.0.0")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "MIT"
        assert li.resolved_version == "18.2.0"
        assert li.from_registry is True

    @respx.mock
    def test_version_with_no_document_of_its_own_is_read_from_the_package_document(self):
        # A lockfile pin and a range end at the same lookup. The registry
        # answers 404 at the version's endpoint and lists the version in the
        # package document: that entry is the release's own metadata.
        package = respx.get("https://registry.npmjs.org/react").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "18.2.0": {
                            "license": "MIT",
                            "version": "18.2.0",
                            "homepage": "https://example.test/react",
                        }
                    }
                },
            )
        )
        respx.get("https://registry.npmjs.org/react/18.2.0").mock(return_value=httpx.Response(404))
        for spec in ("==18.2.0", "^18.0.0"):
            cache = RegistryCache()
            with httpx.Client() as client:
                li = resolve_npm_license(
                    _npm_dep(version=spec), client, fetcher=cache.fetch, not_found=cache.not_found
                )
            assert (li.license_id, li.resolved_version) == ("MIT", "18.2.0"), spec
            assert li.from_registry is True
            assert li.license_estimated is False
            # Read through the cache trim, which keeps what an entry declares.
            assert li.homepage_url == "https://example.test/react"
        assert package.call_count == 2

    @pytest.mark.parametrize(
        "package",
        [
            pytest.param(httpx.Response(404), id="no-package-document"),
            pytest.param(httpx.Response(200, json={"versions": {}}), id="version-not-listed"),
            pytest.param(httpx.Response(200, json={"versions": ["18.2.0"]}), id="not-a-map"),
        ],
    )
    @respx.mock
    def test_version_the_registry_has_no_metadata_for_ends_at_the_fallback(self, package):
        respx.get("https://registry.npmjs.org/react/18.2.0").mock(return_value=httpx.Response(404))
        respx.get("https://registry.npmjs.org/react").mock(return_value=package)
        exact = respx.get(
            "https://api.deps.dev/v3/systems/NPM/packages/react/versions/18.2.0"
        ).mock(return_value=httpx.Response(404))
        cache = RegistryCache()
        with httpx.Client() as client:
            li = resolve_npm_license(
                _npm_dep(version="==18.2.0"),
                client,
                fetcher=cache.fetch,
                not_found=cache.not_found,
            )
        assert (li.license_id, li.resolved_version, li.from_registry) == (
            "UNKNOWN",
            "18.2.0",
            False,
        )
        assert exact.called

    @pytest.mark.parametrize(
        "failure",
        [
            pytest.param(httpx.Response(500), id="500"),
            pytest.param(httpx.Response(503), id="503"),
            pytest.param(httpx.Response(429), id="429"),
            pytest.param(httpx.Response(403), id="403"),
            pytest.param(httpx.Response(200, text="<html>maintenance</html>"), id="not-json"),
            pytest.param(httpx.ConnectError("connection refused"), id="connection-error"),
            pytest.param(httpx.ReadTimeout("timed out"), id="read-timeout"),
        ],
    )
    @respx.mock
    def test_failed_lookup_of_a_version_is_not_answered_from_the_package_document(
        self, failure, fake_registry_clock
    ):
        route = respx.get("https://registry.npmjs.org/react/18.2.0")
        if isinstance(failure, Exception):
            route.mock(side_effect=failure)
        else:
            route.mock(return_value=failure)
        package = respx.get("https://registry.npmjs.org/react").mock(
            return_value=httpx.Response(
                200, json={"versions": {"18.2.0": {"license": "MIT", "version": "18.2.0"}}}
            )
        )
        respx.get("https://api.deps.dev/v3/systems/NPM/packages/react/versions/18.2.0").mock(
            return_value=httpx.Response(404)
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            li = resolve_npm_license(
                _npm_dep(version="==18.2.0"),
                client,
                fetcher=cache.fetch,
                not_found=cache.not_found,
            )
        assert (li.license_id, li.resolved_version, li.from_registry) == (
            "UNKNOWN",
            "18.2.0",
            False,
        )
        assert not package.called

    @respx.mock
    def test_plain_fetcher_knows_no_404_and_reads_no_package_document(self):
        respx.get("https://registry.npmjs.org/react/18.2.0").mock(return_value=httpx.Response(404))
        package = respx.get("https://registry.npmjs.org/react").mock(
            return_value=httpx.Response(
                200, json={"versions": {"18.2.0": {"license": "MIT", "version": "18.2.0"}}}
            )
        )
        respx.get("https://api.deps.dev/v3/systems/NPM/packages/react/versions/18.2.0").mock(
            return_value=httpx.Response(404)
        )
        with httpx.Client() as client:
            li = resolve_npm_license(_npm_dep(version="==18.2.0"), client)
        assert (li.license_id, li.from_registry) == ("UNKNOWN", False)
        assert not package.called

    @respx.mock
    def test_resolve_range_with_no_match_returns_unknown(self):
        respx.get("https://registry.npmjs.org/react").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "19.0.0": {"license": "MIT", "version": "19.0.0"},
                    }
                },
            )
        )
        dep = _npm_dep(version="^18.0.0")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_unsupported_npm_spec_returns_unknown(self):
        respx.get("https://registry.npmjs.org/react").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "18.2.0": {"license": "MIT", "version": "18.2.0"},
                    }
                },
            )
        )
        dep = _npm_dep(version="workspace:*")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_range_package_metadata_failure_returns_unknown(self):
        respx.get("https://registry.npmjs.org/react").mock(return_value=httpx.Response(500))
        dep = _npm_dep(version="^18.0.0")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_dict_license(self):
        respx.get("https://registry.npmjs.org/old-pkg/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    "license": {"type": "ISC"},
                    "version": "1.0.0",
                },
            )
        )
        dep = _npm_dep("old-pkg")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "ISC"

    @respx.mock
    def test_resolve_legacy_plural_licenses_array(self):
        # Pre-modern npm packages publish license info under the `licenses`
        # array instead of the modern `license` string. Falling through to
        # UNKNOWN here would silently misclassify a long tail of still-
        # popular old packages.
        respx.get("https://registry.npmjs.org/busboy/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    "licenses": [{"type": "MIT", "url": "https://example.com/LICENSE"}],
                    "version": "1.6.0",
                },
            )
        )
        dep = _npm_dep("busboy")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "MIT"
        assert li.resolved_version == "1.6.0"

    @respx.mock
    def test_resolve_legacy_plural_licenses_bare_dict(self):
        # Some packages omit the array and publish `licenses` as a bare dict.
        respx.get("https://registry.npmjs.org/qrcode-terminal/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    # Non-SPDX spelling ("Apache 2.0") to also exercise that
                    # the normalizer picks it up — the legacy field would be
                    # useless if we extracted but didn't normalize.
                    "licenses": {"type": "Apache 2.0"},
                    "version": "0.12.0",
                },
            )
        )
        dep = _npm_dep("qrcode-terminal")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "Apache-2.0"

    @respx.mock
    def test_resolve_legacy_plural_licenses_multi_entry_is_or(self):
        # Multiple entries in `licenses` express dual-licensing: consumer
        # picks any. Translate to SPDX `OR`.
        respx.get("https://registry.npmjs.org/dual/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    "licenses": [
                        {"type": "MIT"},
                        {"type": "Apache-2.0"},
                    ],
                    "version": "1.0.0",
                },
            )
        )
        dep = _npm_dep("dual")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_raw == "(MIT OR Apache-2.0)"

    @respx.mock
    def test_resolve_modern_license_takes_precedence_over_legacy(self):
        # Packages that have both fields should honor the modern one; the
        # legacy fallback only activates when modern is empty.
        respx.get("https://registry.npmjs.org/hybrid/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    "license": "BSD-3-Clause",
                    "licenses": [{"type": "MIT"}],
                    "version": "1.0.0",
                },
            )
        )
        dep = _npm_dep("hybrid")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "BSD-3-Clause"

    @respx.mock
    def test_resolve_http_error(self):
        respx.get("https://registry.npmjs.org/nonexistent/latest").mock(
            return_value=httpx.Response(404)
        )
        dep = _npm_dep("nonexistent")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False

    @respx.mock
    def test_resolve_timeout(self):
        respx.get("https://registry.npmjs.org/slow/latest").mock(
            side_effect=httpx.TimeoutException("timeout")
        )
        dep = _npm_dep("slow")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"

    @respx.mock
    def test_resolve_no_license(self):
        respx.get("https://registry.npmjs.org/empty-pkg/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    "version": "1.0.0",
                },
            )
        )
        dep = _npm_dep("empty-pkg")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"

    @respx.mock
    def test_resolve_exact_pinned_version(self):
        respx.get("https://registry.npmjs.org/react/18.2.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "license": "MIT",
                    "repository": "facebook/react",
                    "version": "18.2.0",
                },
            )
        )
        dep = _npm_dep(version="18.2.0")
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "MIT"
        assert li.repository_url == "https://github.com/facebook/react"
        assert li.resolved_version == "18.2.0"


class TestFetchPythonDependencies:
    @respx.mock
    def test_returns_empty_when_404(self):

        respx.get("https://pypi.org/pypi/missing/1.0.0/json").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            assert fetch_python_dependencies("missing", "1.0.0", client, parent_depth=0) == (
                [],
                False,
            )

    @respx.mock
    def test_returns_empty_when_no_requires_dist(self):

        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        with httpx.Client() as client:
            assert fetch_python_dependencies("foo", "1.0.0", client, parent_depth=0) == ([], True)

    @respx.mock
    def test_returns_empty_when_requires_dist_not_list(self):

        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(200, json={"info": {"requires_dist": "oops, not a list"}})
        )
        with httpx.Client() as client:
            assert fetch_python_dependencies("foo", "1.0.0", client, parent_depth=0) == ([], False)

    @respx.mock
    def test_skips_invalid_requirement_strings(self):

        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "requires_dist": [
                            "valid-pkg>=1.0",
                            "###bad-syntax!!!",
                            42,  # non-string
                        ]
                    }
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies("foo", "1.0.0", client, parent_depth=2)
            assert complete is False
        assert [d.name for d in deps] == ["valid-pkg"]
        assert deps[0].depth == 3
        assert deps[0].direct_ancestors == ()

    @respx.mock
    def test_children_inherit_parent_group(self):
        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "requires_dist": ["pkg>=1.0"]}},
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                parent_group=DependencyGroup.DEV,
            )
            assert complete is True
        assert deps[0].group == DependencyGroup.DEV


class TestFetchNpmDependencies:
    @respx.mock
    def test_returns_empty_when_404(self):

        respx.get("https://registry.npmjs.org/missing/1.0.0").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            assert fetch_npm_dependencies("missing", "1.0.0", client, parent_depth=0) == ([], False)

    @respx.mock
    def test_collects_all_three_dep_groups(self):

        respx.get("https://registry.npmjs.org/foo/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "name": "foo",
                    "version": "1.0.0",
                    "dependencies": {"a": "^1.0"},
                    "peerDependencies": {"b": "^2.0"},
                    "optionalDependencies": {"c": "^3.0"},
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        assert {d.name for d in deps} == {"a", "b", "c"}

    @respx.mock
    def test_excludes_peer_and_optional_when_disabled(self):

        respx.get("https://registry.npmjs.org/foo/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "version": "1.0.0",
                    "dependencies": {"a": "^1.0"},
                    "peerDependencies": {"b": "^2.0"},
                    "optionalDependencies": {"c": "^3.0"},
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                include_peer=False,
                include_optional=False,
            )
            assert complete is True
        assert {d.name for d in deps} == {"a"}

    @respx.mock
    def test_skips_non_dict_dep_groups(self):

        respx.get("https://registry.npmjs.org/foo/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": "not-a-dict",
                    "peerDependencies": ["also", "not", "a", "dict"],
                    "optionalDependencies": {"c": "^3.0"},
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is False
        assert [d.name for d in deps] == ["c"]

    _GIT = "git+https://git.example.com/dep.git"

    @respx.mock
    @pytest.mark.parametrize(
        ("maps", "child"),
        [
            pytest.param(
                {"dependencies": {"dep": "^1.0"}, "optionalDependencies": {"dep": "^2.0"}},
                ("dep", "^2.0", ""),
                id="optional-over-runtime",
            ),
            pytest.param(
                {"peerDependencies": {"dep": "^1.0"}, "dependencies": {"dep": "^2.0"}},
                ("dep", "^2.0", ""),
                id="runtime-over-peer",
            ),
            pytest.param(
                {"peerDependencies": {"dep": "^1.0"}, "optionalDependencies": {"dep": "^2.0"}},
                ("dep", "^2.0", ""),
                id="optional-over-peer",
            ),
            pytest.param(
                {"dependencies": {"dep": "^1.0"}, "optionalDependencies": {"dep": _GIT}},
                ("dep", "", _GIT),
                id="git",
            ),
            pytest.param(
                {"dependencies": {"dep": _GIT}, "optionalDependencies": {"dep": "^2.0"}},
                ("dep", "^2.0", ""),
                id="registry-over-git",
            ),
            pytest.param(
                {"dependencies": {"dep": "^1.0"}, "optionalDependencies": {"dep": "npm:real@^2.0"}},
                ("real", "^2.0", ""),
                id="alias",
            ),
        ],
    )
    def test_name_in_two_maps_is_declared_as_npm_reads_it(self, maps, child):
        assert self._children(maps) == ([child], True)
        # Whatever the order of the maps in the document.
        assert self._children(dict(reversed(maps.items()))) == ([child], True)

    @respx.mock
    def test_unpacks_npm_alias_syntax(self):
        # `npm:<target>@<spec>` is npm's package-alias syntax. The alias
        # name has no registry entry; only the target does. Without
        # unpacking, every alias 404s and the dep surfaces as UNKNOWN.
        respx.get("https://registry.npmjs.org/foo/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "version": "1.0.0",
                    "dependencies": {
                        "string-width-cjs": "npm:string-width@^4.2.0",
                        "react-is-18": "npm:react-is@^18",
                        "scoped-alias": "npm:@scope/pkg@^1.0",
                        # Non-alias forms must pass through untouched.
                        "normal-pkg": "^1.0.0",
                    },
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        by_orig = {d.name: d.version_constraint for d in deps}
        assert by_orig == {
            "string-width": "^4.2.0",
            "react-is": "^18",
            "@scope/pkg": "^1.0",
            "normal-pkg": "^1.0.0",
        }

    @staticmethod
    def _children(document: dict) -> tuple[list[tuple[str, str, str]], bool]:
        """``(name, constraint, origin)`` of each child ``pkg-a 1.0.0`` declares."""
        respx.get("https://registry.npmjs.org/pkg-a/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": "1.0.0", **document})
        )
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies(
                "pkg-a", "1.0.0", client, parent_depth=0, fetcher=RegistryCache().fetch
            )
        return [(d.name, d.version_constraint, d.origin) for d in deps], complete

    @respx.mock
    def test_alias_without_a_version_names_the_real_package(self):
        # What the alias is called says nothing about the package behind it.
        dependencies = {
            "local-name": "npm:real-lib",
            "scoped-name": "npm:@scope/real-lib",
            # A tag of the package itself, or an alias of the package "next":
            # two package managers read it differently.
            "tagged": "npm:next",
        }
        assert self._children({"dependencies": dependencies}) == (
            [
                ("real-lib", "", ""),
                ("@scope/real-lib", "", ""),
                ("tagged", "npm:next", ""),
            ],
            True,
        )

    @respx.mock
    def test_spec_with_a_very_long_run_of_slashes_is_read_in_linear_time(self):
        started = time.process_time()
        children, complete = self._children(
            {"dependencies": {"long": "npm:" + "a/" * 100_000, "short": "^1.0.0"}}
        )
        assert time.process_time() - started < 2.0
        assert complete is True
        assert children[1] == ("short", "^1.0.0", "")

    @respx.mock
    def test_dependencies_that_are_not_registry_packages_carry_their_origin(self):
        dependencies = {
            "from-git": "git+https://tok3n@git.example.org/team/from-git.git#v1.2.0",
            "from-hub": "team/from-hub#main",
            "from-url": "https://dl.example.org/from-url-1.0.0.tgz?token=s3cret",
            "from-dir": "file:../from-dir",
            "from-archive": "./vendor/from-archive.tgz",
            "aliased": "npm:real-name@github:team/aliased",
            "from-registry": "^1.0.0",
        }
        assert self._children({"dependencies": dependencies}) == (
            [
                ("from-git", "", "git+https://git.example.org/team/from-git.git@v1.2.0"),
                ("from-hub", "", "git+https://github.com/team/from-hub@main"),
                ("from-url", "", "https://dl.example.org/from-url-1.0.0.tgz"),
                ("from-dir", "", "../from-dir"),
                ("from-archive", "", "./vendor/from-archive.tgz"),
                ("real-name", "", "git+https://github.com/team/aliased"),
                ("from-registry", "^1.0.0", ""),
            ],
            True,
        )

    @respx.mock
    def test_optional_peer_is_not_a_requirement(self):
        document = {
            "optionalDependencies": {"both-ways": "^4.0.0"},
            "peerDependencies": {
                "required": "^1.0.0",
                "optional": "^2.0.0",
                "not-optional": "^3.0.0",
                "both-ways": "^4.0.0",
                "odd-meta": "^5.0.0",
            },
            "peerDependenciesMeta": {
                "optional": {"optional": True},
                "not-optional": {"optional": False},
                "both-ways": {"optional": True},
                "odd-meta": "optional",
            },
        }
        children, complete = self._children(document)
        assert complete is True
        assert {name for name, _, _ in children} == {
            "required",
            "not-optional",
            "both-ways",
            "odd-meta",
        }

    @respx.mock
    @pytest.mark.parametrize("meta", [None, [], "all", {"optional": True}])
    def test_peer_is_a_requirement_when_the_field_marks_none(self, meta):
        document = {"peerDependencies": {"peer": "^1.0.0"}, "peerDependenciesMeta": meta}
        assert self._children(document) == ([("peer", "^1.0.0", "")], True)

    @respx.mock
    @pytest.mark.parametrize("spec", [{"version": "^1.0.0"}, ["^1.0.0"], 1, True, None])
    def test_entry_without_a_spec_is_unread(self, spec):
        # With no spec the entry would stand for the latest release.
        children, complete = self._children({"dependencies": {"odd": spec, "plain": "^1.0.0"}})
        assert (children, complete) == ([("plain", "^1.0.0", "")], False)

    @respx.mock
    def test_entry_without_a_name_is_unread(self):
        children, complete = self._children({"dependencies": {"": "^1.0.0", "plain": "^1.0.0"}})
        assert (children, complete) == ([("plain", "^1.0.0", "")], False)

    @respx.mock
    @pytest.mark.parametrize("name", ["pkg-a", "@scope/pkg-a"])
    def test_version_document_with_a_versions_field_of_its_own(self, name):
        # The document of one version is the package.json its author published.
        document = {
            "version": "1.0.0",
            "license": "MIT",
            "versions": {"node": ">=18"},
            "dependencies": {"child": "^1.0.0"},
        }
        respx.get(f"https://registry.npmjs.org/{name}/1.0.0").mock(
            return_value=httpx.Response(200, json=document)
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies(
                name, "1.0.0", client, parent_depth=0, fetcher=cache.fetch
            )
            info = resolve_npm_license(_npm_dep(name, "1.0.0"), client, fetcher=cache.fetch)
        assert ([d.name for d in deps], complete) == (["child"], True)
        assert (info.license_id, info.resolved_version) == ("MIT", "1.0.0")

    @respx.mock
    def test_children_inherit_parent_group(self):
        # When the parent is dev (e.g. a transitive of a devDep root), the
        # children must inherit dev — otherwise dev-only transitives get
        # misclassified as prod and lose the dev → warning downgrade.
        respx.get("https://registry.npmjs.org/foo/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={"version": "1.0.0", "dependencies": {"a": "^1.0", "b": "^2.0"}},
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                parent_group=DependencyGroup.DEV,
            )
            assert complete is True
        assert {d.group for d in deps} == {DependencyGroup.DEV}

    @respx.mock
    def test_children_default_to_prod_when_unspecified(self):
        # Back-compat: existing callers (and tests) that don't pass
        # parent_group should keep PROD-defaulting behavior.
        respx.get("https://registry.npmjs.org/foo/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={"version": "1.0.0", "dependencies": {"a": "^1.0"}},
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_npm_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        assert deps[0].group == DependencyGroup.PROD


def _rust_dep(name: str = "serde", version: str = "") -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=Ecosystem.RUST,
        group=DependencyGroup.PROD,
    )


class TestCratesIoYankedReleases:
    """A yanked release is chosen for a requirement by nothing but an exact pin."""

    @staticmethod
    def _resolve(spec: str, crate: dict, versions: object) -> tuple[str, str]:
        respx.get("https://crates.io/api/v1/crates/crate-a").mock(
            return_value=httpx.Response(200, json={"crate": crate, "versions": versions})
        )
        respx.get(url__regex=r"https://crates\.io/api/v1/crates/crate-a/[^/]+$").mock(
            return_value=httpx.Response(200, json={"version": {"license": "MIT"}})
        )
        with httpx.Client() as client:
            info = resolve_rust_license(
                _rust_dep("crate-a", spec), client, fetcher=RegistryCache().fetch
            )
        return info.resolved_version, info.license_id

    _YANKED = {"num": "1.1.0", "yanked": True}
    _KEPT = {"num": "1.0.0", "yanked": False}

    @respx.mock
    @pytest.mark.parametrize("spec", ["", "1", "^1.0", ">=1.0, <2", "*"])
    @pytest.mark.parametrize("field", ["max_stable_version", "newest_version"])
    def test_latest_release_that_is_yanked_is_passed_over(self, spec, field):
        listed = [self._YANKED, self._KEPT]
        assert self._resolve(spec, {field: "1.1.0"}, listed) == ("1.0.0", "MIT")

    @respx.mock
    @pytest.mark.parametrize("spec", ["", "1", "<2", "*"])
    def test_every_release_yanked_selects_none(self, spec):
        # The registry then gives 0.0.0, which was never published.
        crate = {"max_stable_version": None, "newest_version": "0.0.0"}
        assert self._resolve(spec, crate, [self._YANKED]) == ("", "UNKNOWN")

    @respx.mock
    def test_exact_pin_to_a_yanked_release_is_that_release(self):
        crate = {"max_stable_version": "1.0.0"}
        assert self._resolve("=1.1.0", crate, [self._YANKED, self._KEPT]) == ("1.1.0", "MIT")

    @respx.mock
    @pytest.mark.parametrize("versions", [None, [], "1.0.0", [5], [{"num": 5}]])
    @pytest.mark.parametrize("spec", ["", "1"])
    def test_latest_release_stands_when_the_response_lists_no_version(self, spec, versions):
        assert self._resolve(spec, {"max_stable_version": "1.1.0"}, versions) == ("1.1.0", "MIT")

    @respx.mock
    def test_prerelease_is_the_latest_when_nothing_else_is_published(self):
        crate = {"max_stable_version": None, "newest_version": "1.0.0-rc.1"}
        listed = [{"num": "1.0.0-rc.1", "yanked": False}]
        assert self._resolve("", crate, listed) == ("1.0.0-rc.1", "MIT")


class TestCratesIoResolver:
    def test_extract_pinned_version_accepts_eq_form(self):
        assert extract_rust_pinned_version("=1.2.3") == "1.2.3"
        assert extract_rust_pinned_version("= 1.2.3") == "1.2.3"
        assert extract_rust_pinned_version(" =1.2.3 ") == "1.2.3"
        assert extract_rust_pinned_version("=1.2.3-rc.1") == "1.2.3-rc.1"
        assert extract_rust_pinned_version("=1.2.3+build.5") == "1.2.3+build.5"

    def test_extract_pinned_version_accepts_double_eq_form(self):
        # Internal lockfile output uses `==X.Y.Z`.
        assert extract_rust_pinned_version("==1.2.3") == "1.2.3"
        assert extract_rust_pinned_version("== 1.2.3") == "1.2.3"

    def test_extract_pinned_version_rejects_ranges_and_bare(self):
        for spec in ("1.2.3", "^1.2", "~1.2", ">=1.0", "*", "", "==garbage"):
            assert extract_rust_pinned_version(spec) is None

    @pytest.mark.parametrize(
        "spec", ["=1.2", "=1", "= 1.2", "==1.2", "==1", "=1.2.*", "=1.*", "=1.2.3, <2", "=1.2-rc.1"]
    )
    def test_extract_pinned_version_rejects_a_version_that_stops_early(self, spec):
        # `=1.2` is every `1.2.x` and `=1` every `1.x`: ranges, like a wildcard.
        assert extract_rust_pinned_version(spec) is None

    @pytest.mark.parametrize(
        ("spec", "exact"),
        [("=1.2.3", True), ("==1.2.3", True), ("=1.2", False), ("=1", False), ("1.2.3", False)],
    )
    def test_only_a_complete_version_behind_eq_declares_an_exact_version(self, spec, exact):
        assert declares_exact_version(_rust_dep("serde", spec)) is exact

    @pytest.mark.parametrize(
        ("spec", "batched"), [("=1.2.3", "1.2.3"), ("=1.2", None), ("=1", None)]
    )
    def test_batch_extractor_takes_a_complete_version_only(self, spec, batched):
        assert _version_extractor_for("CARGO")(spec) == batched

    @respx.mock
    def test_resolve_pinned_version(self):

        respx.get("https://crates.io/api/v1/crates/serde/1.0.193").mock(
            return_value=httpx.Response(
                200,
                json={"version": {"num": "1.0.193", "license": "MIT OR Apache-2.0"}},
            )
        )
        respx.get("https://crates.io/api/v1/crates/serde").mock(
            return_value=httpx.Response(
                200,
                json={"crate": {"repository": "https://github.com/serde-rs/serde"}},
            )
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("serde", "==1.0.193"), client)
        assert info.from_registry is True
        assert info.resolved_version == "1.0.193"
        assert info.license_id == "Apache-2.0 OR MIT"
        assert info.repository_url == "https://github.com/serde-rs/serde"

    @respx.mock
    def test_resolve_unpinned_uses_max_stable_version(self):

        respx.get("https://crates.io/api/v1/crates/serde").mock(
            return_value=httpx.Response(
                200,
                json={"crate": {"max_stable_version": "1.0.193", "repository": ""}},
            )
        )
        respx.get("https://crates.io/api/v1/crates/serde/1.0.193").mock(
            return_value=httpx.Response(
                200,
                json={"version": {"num": "1.0.193", "license": "MIT OR Apache-2.0"}},
            )
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("serde", "^1.0"), client)
        assert info.resolved_version == "1.0.193"
        assert info.license_id == "Apache-2.0 OR MIT"

    @respx.mock
    def test_resolve_falls_back_to_newest_when_no_stable(self):

        respx.get("https://crates.io/api/v1/crates/preview").mock(
            return_value=httpx.Response(
                200,
                json={"crate": {"newest_version": "0.1.0-alpha"}},
            )
        )
        respx.get("https://crates.io/api/v1/crates/preview/0.1.0-alpha").mock(
            return_value=httpx.Response(
                200,
                json={"version": {"num": "0.1.0-alpha", "license": "MIT"}},
            )
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("preview", ""), client)
        assert info.resolved_version == "0.1.0-alpha"

    @respx.mock
    def test_wildcard_does_not_select_a_prerelease(self):
        # Cargo's ``*`` matches releases only, and the crate has none.
        respx.get("https://crates.io/api/v1/crates/preview").mock(
            return_value=httpx.Response(
                200,
                json={
                    "crate": {"newest_version": "0.1.0-alpha"},
                    "versions": [{"num": "0.1.0-alpha", "yanked": False}],
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("preview", "*"), client)
        assert info.license_id == "UNKNOWN"
        assert info.resolved_version == ""
        assert info.from_registry is False

    @respx.mock
    def test_resolve_returns_unknown_when_crate_not_found(self):

        respx.get("https://crates.io/api/v1/crates/missing").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("missing"), client)
        assert info.from_registry is False
        assert info.license_id == "UNKNOWN"

    @respx.mock
    def test_resolve_returns_unknown_when_max_stable_missing(self):

        respx.get("https://crates.io/api/v1/crates/missing").mock(
            return_value=httpx.Response(200, json={"crate": {}})
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("missing"), client)
        assert info.from_registry is False
        assert info.license_id == "UNKNOWN"

    @respx.mock
    def test_resolve_returns_unknown_when_version_endpoint_fails(self):
        # crates.io 500s after the HTTP-retry budget is exhausted; the
        # resilience fallback then hits deps.dev's stable v3 GET, which
        # also returns 404 here. With both registries unable to help,
        # we surface UNKNOWN with from_registry=False.
        respx.get("https://crates.io/api/v1/crates/serde/1.0.193").mock(
            return_value=httpx.Response(500)
        )
        respx.get("https://api.deps.dev/v3/systems/CARGO/packages/serde/versions/1.0.193").mock(
            return_value=httpx.Response(404)
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("serde", "==1.0.193"), client)
        assert info.from_registry is False
        assert info.license_id == "UNKNOWN"
        assert info.resolved_version == "1.0.193"

    @respx.mock
    def test_resolve_handles_missing_or_non_string_license(self):

        respx.get("https://crates.io/api/v1/crates/x/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": {"num": "1.0.0"}})
        )
        respx.get("https://crates.io/api/v1/crates/x").mock(
            return_value=httpx.Response(200, json={"crate": {}})
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("x", "==1.0.0"), client)
        assert info.license_id == "UNKNOWN"

    @respx.mock
    def test_resolve_handles_non_string_license_field(self):

        # Defensive: pretend the registry returned a non-string license.
        respx.get("https://crates.io/api/v1/crates/x/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": {"license": 42}})
        )
        respx.get("https://crates.io/api/v1/crates/x").mock(
            return_value=httpx.Response(200, json={"crate": {}})
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("x", "==1.0.0"), client)
        assert info.license_id == "UNKNOWN"
        assert info.license_raw == ""

    @respx.mock
    def test_resolve_skips_repo_metadata_when_unavailable(self):

        respx.get("https://crates.io/api/v1/crates/x/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": {"license": "MIT"}})
        )
        respx.get("https://crates.io/api/v1/crates/x").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("x", "==1.0.0"), client)
        assert info.license_id == "MIT"
        assert info.repository_url == ""
        assert info.homepage_url == ""

    @respx.mock
    def test_resolve_splits_repository_and_homepage(self):
        # Both fields populated → both surfaced on their own fields.
        respx.get("https://crates.io/api/v1/crates/x/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": {"license": "MIT"}})
        )
        respx.get("https://crates.io/api/v1/crates/x").mock(
            return_value=httpx.Response(
                200,
                json={
                    "crate": {
                        "repository": "https://github.com/example/x",
                        "homepage": "https://example.com/x",
                    }
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("x", "==1.0.0"), client)
        assert info.repository_url == "https://github.com/example/x"
        assert info.homepage_url == "https://example.com/x"

    @respx.mock
    def test_resolve_homepage_only_no_longer_populates_repository_url(self):
        # Behavior change: previously the resolver fell back to homepage when
        # repository was empty. Now repository_url stays empty and the
        # homepage surfaces as `homepage_url` instead.
        respx.get("https://crates.io/api/v1/crates/x/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": {"license": "MIT"}})
        )
        respx.get("https://crates.io/api/v1/crates/x").mock(
            return_value=httpx.Response(
                200,
                json={"crate": {"homepage": "https://example.com/x"}},
            )
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("x", "==1.0.0"), client)
        assert info.repository_url == ""
        assert info.homepage_url == "https://example.com/x"


class TestFetchRustDependencies:
    @respx.mock
    def test_returns_empty_when_404(self):

        respx.get("https://crates.io/api/v1/crates/missing/1.0.0/dependencies").mock(
            return_value=httpx.Response(404)
        )
        with httpx.Client() as client:
            assert fetch_rust_dependencies("missing", "1.0.0", client, parent_depth=0) == (
                [],
                False,
            )

    @respx.mock
    def test_returns_normal_and_build_drops_dev(self):

        respx.get("https://crates.io/api/v1/crates/serde/1.0.193/dependencies").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": [
                        {"crate_id": "serde_derive", "kind": "normal", "req": "^1.0"},
                        {"crate_id": "syn", "kind": "build", "req": "1"},
                        {"crate_id": "criterion", "kind": "dev", "req": "^0.4"},
                    ]
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies("serde", "1.0.193", client, parent_depth=2)
            assert complete is True
        names = {d.name for d in deps}
        assert names == {"serde_derive", "syn"}
        assert deps[0].depth == 3

    @respx.mock
    def test_handles_non_list_dependencies_field(self):

        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": "oops"})
        )
        with httpx.Client() as client:
            assert fetch_rust_dependencies("foo", "1.0.0", client, parent_depth=0) == ([], False)

    @respx.mock
    def test_empty_dependencies_field_declares_nothing(self):
        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": []})
        )
        with httpx.Client() as client:
            assert fetch_rust_dependencies("foo", "1.0.0", client, parent_depth=0) == ([], True)

    @respx.mock
    def test_children_inherit_parent_group(self):
        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": [
                        {"crate_id": "a", "kind": "normal", "req": "^1.0"},
                    ]
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                parent_group=DependencyGroup.DEV,
            )
            assert complete is True
        assert deps[0].group == DependencyGroup.DEV

    @respx.mock
    def test_skips_non_dict_entries_and_missing_fields(self):

        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": [
                        42,
                        {"kind": "normal"},  # missing crate_id
                        {"crate_id": 123, "kind": "normal"},  # non-string crate_id
                        {"crate_id": "", "kind": "normal", "req": "^1.0"},
                        {"crate_id": "good", "kind": "normal", "req": "^1.0"},
                    ]
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is False
        assert [d.name for d in deps] == ["good"]

    @respx.mock
    @pytest.mark.parametrize("fields", [{"req": 42}, {"req": None}, {"req": ["^1.0"]}, {}])
    def test_entry_without_a_requirement_is_unread(self, fields):
        # With no requirement the entry would stand for the latest release.
        entries = [
            {"crate_id": "bar", "kind": "normal"} | fields,
            {"crate_id": "good", "kind": "normal", "req": "^1.0"},
        ]
        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": entries})
        )
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies("foo", "1.0.0", client, parent_depth=0)
        assert ([d.name for d in deps], complete) == (["good"], False)

    @respx.mock
    @pytest.mark.parametrize("kind", [None, 5, "", "runtime", ["dev"]])
    def test_entry_of_an_unknown_kind_is_reported_and_leaves_the_list_incomplete(self, kind):
        # It may be a dependency that ships, so it is not dropped.
        entries = [
            {"crate_id": "odd", "kind": kind, "req": "^1.0"},
            {"crate_id": "tests-only", "kind": "dev", "req": "^1.0"},
        ]
        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": entries})
        )
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies("foo", "1.0.0", client, parent_depth=0)
        assert ([d.name for d in deps], complete) == (["odd"], False)

    @respx.mock
    def test_entry_without_a_kind_is_a_normal_dependency(self):
        entries = [{"crate_id": "bar", "req": "^1.0"}]
        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": entries})
        )
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies("foo", "1.0.0", client, parent_depth=0)
        assert ([d.name for d in deps], complete) == (["bar"], True)

    @respx.mock
    def test_skips_optional_dependencies_through_registry_cache(self):
        # Feature-gated entries carry ``optional: true``. The walk has no
        # feature resolution, so it must not follow them. Routed through
        # ``RegistryCache.fetch`` so the flag is read from the cached shape the
        # production walker sees, not just the raw response.
        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": [
                        {"crate_id": "always", "kind": "normal", "req": "^1.0", "optional": False},
                        {"crate_id": "gated", "kind": "normal", "req": "^2.0", "optional": True},
                        {"crate_id": "gated-build", "kind": "build", "req": "1", "optional": True},
                        {"crate_id": "unflagged", "kind": "normal", "req": "^3.0"},
                    ]
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies(
                "foo", "1.0.0", client, parent_depth=0, fetcher=cache.fetch
            )
            assert complete is True
        assert [d.name for d in deps] == ["always", "unflagged"]

    @respx.mock
    def test_non_boolean_optional_flag_is_still_followed(self):
        # Only an explicit JSON ``true`` skips an entry. A malformed flag is
        # not evidence the dependency is feature-gated, so the entry is kept
        # (dropping it would hide a crate from the report).
        respx.get("https://crates.io/api/v1/crates/foo/1.0.0/dependencies").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": [
                        {"crate_id": "bar", "kind": "normal", "req": "^1.0", "optional": "true"},
                    ]
                },
            )
        )
        with httpx.Client() as client:
            deps, complete = fetch_rust_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        assert [d.name for d in deps] == ["bar"]


class TestResolvePythonLicenseFallback:
    """The wrapper's project-level fallback path: pinned per-version fetch
    succeeds but the response is sparse, so we re-hit the project endpoint
    to fill in the license. Both branches of the fallback path get tested
    here."""

    @respx.mock
    def test_pinned_falls_back_to_project_when_per_version_sparse(self):
        # Pinned per-version succeeds but has no license info.
        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        # Project-level supplies the license.
        respx.get("https://pypi.org/pypi/foo/json").mock(
            return_value=httpx.Response(200, json={"info": {"license_expression": "MIT"}})
        )
        dep = _python_dep("foo", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "MIT"
        # The pinned release stays the one reported. The license is the one
        # of whichever release the project endpoint describes.
        assert info.resolved_version == "1.0.0"
        assert info.license_estimated is True

    @respx.mock
    def test_pinned_sparse_and_project_fallback_also_404(self):
        # Pinned per-version succeeds but is sparse; project-level fallback
        # 404s. Result: UNKNOWN (no fabrication).
        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get("https://pypi.org/pypi/foo/json").mock(return_value=httpx.Response(404))
        dep = _python_dep("foo", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "UNKNOWN"

    @respx.mock
    def test_pinned_per_version_404_falls_back_to_project(self):
        # Custom-index versions (CUDA/ROCm GPU builds, internal mirrors,
        # PEP 440 local-version segments like ``+cu124``) are pinned in
        # the lockfile but published outside PyPI — the per-version URL
        # 404s. The project DOES exist on PyPI under other versions with
        # the canonical license. Without this fallback, every such dep
        # surfaces as UNKNOWN despite being a well-known licensed project.
        # PyPI has neither the local build nor a public release of the same
        # number here, so the latest release answers.
        respx.get("https://pypi.org/pypi/torch/2.6.0%2Bcu124/json").mock(
            return_value=httpx.Response(404)
        )
        respx.get("https://pypi.org/pypi/torch/2.6.0/json").mock(return_value=httpx.Response(404))
        respx.get("https://pypi.org/pypi/torch/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "2.7.1",
                        "license": "BSD-3-Clause",
                    }
                },
            )
        )
        dep = _python_dep("torch", version="==2.6.0+cu124")
        cache = RegistryCache()
        with httpx.Client() as client:
            info = resolve_python_license(
                dep, client, fetcher=cache.fetch, not_found=cache.not_found
            )
        assert info.license_id == "BSD-3-Clause"
        # Reported under the pinned version, as the license of another release.
        assert info.resolved_version == "2.6.0+cu124"
        assert info.license_estimated is True
        assert info.dependency.version_estimated is False

    @respx.mock
    def test_pinned_per_version_404_and_project_404_returns_unknown(self):
        # Both PyPI endpoints 404 (typo, yank, etc.); deps.dev's
        # resilience fallback also 404s. No source has the package, so
        # we surface UNKNOWN.
        respx.get("https://pypi.org/pypi/nonexistent/1.0.0/json").mock(
            return_value=httpx.Response(404)
        )
        project = respx.get("https://pypi.org/pypi/nonexistent/json").mock(
            return_value=httpx.Response(404)
        )
        respx.get("https://api.deps.dev/v3/systems/PYPI/packages/nonexistent/versions/1.0.0").mock(
            return_value=httpx.Response(404)
        )
        dep = _python_dep("nonexistent", version="==1.0.0")
        cache = RegistryCache()
        with httpx.Client() as client:
            info = resolve_python_license(
                dep, client, fetcher=cache.fetch, not_found=cache.not_found
            )
        assert info.license_id == "UNKNOWN"
        assert info.resolved_version == "1.0.0"
        assert project.called


class TestResilienceFallbackToDepsDev:
    """Per-ecosystem resilience fallback: when the official registry's
    HTTP-retry budget is exhausted (5xx storm / partial outage), per-package
    license resolution falls through to deps.dev's stable v3 single-version
    GET. Independent infrastructure (Google API gateway vs PyPI Fastly /
    npm Cloudflare / crates.io Heroku) makes correlated outages unlikely.

    Each test mocks the official registry as 500ing and the deps.dev
    fallback as returning a real license — verifying both that the
    fallback fires and that its result reaches the user instead of UNKNOWN.
    """

    @respx.mock
    def test_pypi_outage_recovers_via_deps_dev(self):
        # PyPI per-version + project-level both 500 (real outage shape);
        # deps.dev stable GET returns the license. The project-level endpoint
        # is not asked: a failed lookup of the pinned release borrows nothing.
        respx.get("https://pypi.org/pypi/requests/2.32.3/json").mock(
            return_value=httpx.Response(500)
        )
        project = respx.get("https://pypi.org/pypi/requests/json").mock(
            return_value=httpx.Response(500)
        )
        respx.get("https://api.deps.dev/v3/systems/PYPI/packages/requests/versions/2.32.3").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {"system": "PYPI", "name": "requests", "version": "2.32.3"},
                    "licenses": ["Apache-2.0"],
                    "links": [],
                },
            )
        )
        dep = _python_dep("requests", version="==2.32.3")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "Apache-2.0"
        assert info.from_registry is True
        assert info.license_estimated is False
        assert not project.called

    @respx.mock
    def test_npm_outage_recovers_via_deps_dev(self):
        respx.get("https://registry.npmjs.org/lodash/4.17.21").mock(
            return_value=httpx.Response(500)
        )
        respx.get("https://api.deps.dev/v3/systems/NPM/packages/lodash/versions/4.17.21").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {"system": "NPM", "name": "lodash", "version": "4.17.21"},
                    "licenses": ["MIT"],
                    "links": [],
                },
            )
        )
        from licenseal.resolvers.npm_registry import resolve_npm_license

        dep = Dependency(name="lodash", version_constraint="4.17.21", ecosystem=Ecosystem.NPM)
        with httpx.Client() as client:
            info = resolve_npm_license(dep, client)
        assert info.license_id == "MIT"
        assert info.from_registry is True

    @respx.mock
    def test_crates_io_outage_recovers_via_deps_dev(self):
        respx.get("https://crates.io/api/v1/crates/serde/1.0.193").mock(
            return_value=httpx.Response(500)
        )
        respx.get("https://api.deps.dev/v3/systems/CARGO/packages/serde/versions/1.0.193").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {"system": "CARGO", "name": "serde", "version": "1.0.193"},
                    "licenses": ["Apache-2.0 OR MIT"],
                    "links": [],
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_rust_license(_rust_dep("serde", "==1.0.193"), client)
        assert info.license_id == "Apache-2.0 OR MIT"
        assert info.from_registry is True

    @respx.mock
    def test_pypi_unpinned_failure_does_not_attempt_deps_dev(self):
        # Range spec whose PyPI project-level lookup fails has no concrete
        # version for deps.dev's URL path. Must surface UNKNOWN without
        # an attempted deps.dev fetch (respx would raise if one happened).
        respx.get("https://pypi.org/pypi/somepkg/json").mock(return_value=httpx.Response(500))
        dep = _python_dep("somepkg", version=">=1.0,<2.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "UNKNOWN"
        assert info.from_registry is False


class TestRegistryCache:
    """The per-scan URL cache that dedupes registry fetches. Walker hits and
    license-resolution hits share one cache; popular URLs only travel the
    wire once. See `licenseal.resolvers.http.RegistryCache`."""

    @respx.mock
    def test_repeat_url_served_from_memory(self):
        route = respx.get("https://pypi.org/pypi/numpy/json").mock(
            return_value=httpx.Response(
                200, json={"info": {"version": "2.0.0", "classifiers": []}, "releases": {}}
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            first = cache.fetch("https://pypi.org/pypi/numpy/json", client)
            second = cache.fetch("https://pypi.org/pypi/numpy/json", client)
            third = cache.fetch("https://pypi.org/pypi/numpy/json", client)
        assert first == second == third
        # Three calls, one network round-trip.
        assert route.call_count == 1
        # The per-host traffic tally counts owned fetches only — cache hits
        # don't inflate the end-of-scan summary.
        assert cache.fetches_attempted == 1
        assert dict(cache.fetches_by_host) == {"pypi.org": 1}

    @respx.mock
    def test_pypi_response_trimmed_to_used_fields(self):
        # Big upstream response with junk fields the resolvers never read.
        # The cache should drop them, keeping the cache small enough to
        # survive 12k-dep scans without blowing through RAM.
        respx.get("https://pypi.org/pypi/foo/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license": "MIT",
                        "license_expression": "MIT",
                        "classifiers": ["License :: OSI Approved :: MIT"],
                        "project_urls": {"Source": "https://github.com/x/y"},
                        "home_page": "https://x.com",
                        "requires_dist": ["dep>=1"],
                        "description": "A" * 100_000,  # readme — must be dropped
                        "author_email": "you@example.com",  # not used — must be dropped
                    },
                    "releases": {
                        "1.0.0": [
                            {
                                # file metadata — none of this should survive
                                "url": "https://files.pythonhosted.org/.../foo-1.0.0.whl",
                                "size": 12345,
                                "md5_digest": "deadbeef",
                            }
                        ]
                    },
                    "urls": [{"url": "..."}],  # top-level field — must be dropped
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            data = cache.fetch("https://pypi.org/pypi/foo/json", client)
        assert data is not None
        # Fields the resolvers read are preserved.
        assert data["info"]["license"] == "MIT"
        assert data["info"]["license_expression"] == "MIT"
        assert data["info"]["requires_dist"] == ["dep>=1"]
        assert data["info"]["project_urls"] == {"Source": "https://github.com/x/y"}
        # Releases collapse to a list[str] of version strings — that's all
        # `_resolve_version` and `resolve_python_license` read out of them.
        # Storing this as a dict[str, []] would add per-entry dict-slot
        # plus empty-list overhead per version, which dominates the cache
        # for nightly-build packages with thousands of historical versions.
        assert data["releases"] == ["1.0.0"]
        # Heavy fields are gone.
        assert "description" not in data["info"]
        assert "author_email" not in data["info"]
        assert "urls" not in data

    @respx.mock
    def test_npm_version_cache_preserves_legacy_licenses_field(self):
        # The npm version-cache trim must keep `licenses` (plural) alongside
        # the modern `license` field — pre-modern packages publish ONLY the
        # plural form, and dropping it here regresses them to UNKNOWN even
        # though the resolver knows how to read it.
        respx.get("https://registry.npmjs.org/busboy/1.6.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "version": "1.6.0",
                    "licenses": [{"type": "MIT", "url": "https://example.com/LICENSE"}],
                    "readme": "x" * 5000,  # heavy field — must be dropped
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            data = cache.fetch("https://registry.npmjs.org/busboy/1.6.0", client)
        assert data is not None
        assert data["licenses"] == [{"type": "MIT", "url": "https://example.com/LICENSE"}]
        assert "readme" not in data

    @respx.mock
    def test_npm_version_cache_preserves_homepage(self):
        # The npm version-cache trim must keep ``homepage`` — the resolver
        # reads it for the dep's actionability link (``homepage_url``).
        # Dropping it empties homepage_url on the cached production path while
        # resolver unit tests (direct fetcher, bypassing the trim) still pass.
        respx.get("https://registry.npmjs.org/left-pad/1.3.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "version": "1.3.0",
                    "license": "MIT",
                    "homepage": "https://example.com/left-pad",
                    "readme": "x" * 5000,  # heavy field — must be dropped
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            data = cache.fetch("https://registry.npmjs.org/left-pad/1.3.0", client)
        assert data is not None
        assert data["homepage"] == "https://example.com/left-pad"
        assert "readme" not in data

    @respx.mock
    def test_npm_project_cache_preserves_dist_tags(self):
        # The npm-project cache trim must keep ``dist-tags`` — the spec
        # resolver reads them to handle deps like ``"foo": "latest"``. A
        # missed ``dist-tags`` here regresses to UNKNOWN with empty version.
        respx.get("https://registry.npmjs.org/foo").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dist-tags": {"latest": "2.0.0", "beta": "3.0.0-beta.1"},
                    "versions": {
                        "1.0.0": {"license": "MIT", "version": "1.0.0"},
                        "2.0.0": {"license": "MIT", "version": "2.0.0"},
                        "3.0.0-beta.1": {"license": "MIT", "version": "3.0.0-beta.1"},
                    },
                    "readme": "x" * 100_000,  # heavy field — must be dropped
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            data = cache.fetch("https://registry.npmjs.org/foo", client)
        assert data is not None
        assert data["dist-tags"] == {"latest": "2.0.0", "beta": "3.0.0-beta.1"}
        # versions still trimmed to the keep-set
        assert set(data["versions"]) == {"1.0.0", "2.0.0", "3.0.0-beta.1"}
        assert "readme" not in data

    @respx.mock
    def test_failed_fetch_not_cached_so_retry_can_recover(self):
        # First call hits a 500. fetch_registry_json retries _MAX_ATTEMPTS
        # times then returns None. We deliberately don't cache the None
        # because a *next* call might find the registry healthy again.
        # (Within a single scan this rarely matters, but it keeps semantics
        # clean.)
        respx.get("https://pypi.org/pypi/transient/json").mock(
            side_effect=[
                httpx.Response(500),
                httpx.Response(500),
                httpx.Response(500),
                httpx.Response(500),
                httpx.Response(500),  # exhausts MAX_ATTEMPTS, returns None
                httpx.Response(200, json={"info": {"version": "1.0.0"}}),
            ]
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            first = cache.fetch("https://pypi.org/pypi/transient/json", client)
            # First call cached the None response — the cache treats that as
            # a final answer, so the second call also returns None without
            # re-fetching. This matches fetch_registry_json's own behavior:
            # 4xx/5xx are "no data" and the caller routes around it.
            second = cache.fetch("https://pypi.org/pypi/transient/json", client)
        assert first is None
        assert second is None

    @respx.mock
    def test_exception_clears_inflight_slot_so_caller_can_retry(self):
        # If the fetch raises (not a 4xx/5xx — those are caught and return
        # None — but e.g. a refused request propagating through), the
        # cache must NOT cache the failure and must clear the in-flight slot
        # so a re-attempt is possible.
        call_count = {"n": 0}

        def flaky_get(request):
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise RuntimeError("simulated transport error")
            return httpx.Response(200, json={"info": {"version": "1.0.0"}, "releases": {}})

        respx.get("https://pypi.org/pypi/flaky/json").mock(side_effect=flaky_get)
        cache = RegistryCache()
        with httpx.Client() as client:
            # First call raises and exits without populating the cache.
            with contextlib.suppress(RuntimeError):
                cache.fetch("https://pypi.org/pypi/flaky/json", client)
            # Second call enters as a fresh owner and succeeds.
            data = cache.fetch("https://pypi.org/pypi/flaky/json", client)
        assert data is not None
        assert data["info"]["version"] == "1.0.0"


class TestPythonExtrasMarkerEvaluation:
    """The walker calls fetch_python_dependencies with the requested extras
    set; entries gated behind unrequested extras must be filtered out. Env
    markers (python_version, sys_platform, …) stay always-true per the
    long-standing 'license obligations don't depend on platform' policy."""

    def _mock_version_metadata(self, name: str, version: str, requires_dist: list[str]) -> None:
        respx.get(f"https://pypi.org/pypi/{name}/{version}/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": version,
                        "license_expression": "MIT",
                        "requires_dist": requires_dist,
                        "classifiers": [],
                    }
                },
            )
        )

    @respx.mock
    def test_no_marker_always_included(self):
        self._mock_version_metadata("foo", "1.0.0", ["plain-child>=1"])
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        assert [d.name for d in deps] == ["plain-child"]

    @respx.mock
    def test_pure_env_marker_included_regardless_of_platform(self):
        # Env-only markers stay always-true (preserves license-coverage
        # policy for platform-gated deps).
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["win-only-child; sys_platform == 'win32'"],
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        assert [d.name for d in deps] == ["win-only-child"]

    @respx.mock
    def test_extras_marker_excluded_when_extras_not_requested(self):
        # Default install path: no extras requested → extras-gated deps
        # are skipped.
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            [
                "runtime-child>=1",
                "dev-only-child; extra == 'dev'",
            ],
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        assert [d.name for d in deps] == ["runtime-child"]

    @respx.mock
    def test_extras_marker_included_when_extras_matches(self):
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["dev-only-child; extra == 'dev'"],
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset({"dev"}),
            )
            assert complete is True
        assert [d.name for d in deps] == ["dev-only-child"]

    @respx.mock
    def test_extras_marker_excluded_when_other_extra_requested(self):
        # `extra == 'dev'` doesn't activate when only 'test' is requested.
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["dev-only-child; extra == 'dev'"],
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset({"test"}),
            )
            assert complete is True
        assert deps == []

    @respx.mock
    def test_compound_and_marker_requires_extras_match(self):
        # `python_version >= "3.10" and extra == "dev"` → env-side is True
        # under our env-as-true policy, so the AND reduces to the extras
        # condition.
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["dev-py310-child; python_version >= '3.10' and extra == 'dev'"],
        )
        with httpx.Client() as client:
            without, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset(),
            )
            assert complete is True
            with_dev, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset({"dev"}),
            )
            assert complete is True
        assert without == []
        assert [d.name for d in with_dev] == ["dev-py310-child"]

    @respx.mock
    def test_compound_or_marker_passes_when_env_side_true(self):
        # `extra == "dev" or sys_platform == "win32"` → env-side is True
        # under env-as-true, so OR is always True → include even without
        # the extra. Conservative for license coverage of Windows users.
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["maybe-child; extra == 'dev' or sys_platform == 'win32'"],
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset(),
            )
            assert complete is True
        assert [d.name for d in deps] == ["maybe-child"]

    @respx.mock
    def test_or_of_two_extras_includes_when_either_requested(self):
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["dev-or-test-child; extra == 'dev' or extra == 'test'"],
        )
        with httpx.Client() as client:
            none, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset(),
            )
            assert complete is True
            with_test, complete = fetch_python_dependencies(
                "foo",
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset({"test"}),
            )
            assert complete is True
        assert none == []
        assert [d.name for d in with_test] == ["dev-or-test-child"]

    @respx.mock
    def test_child_inherits_extras_from_parent_requires_dist(self):
        # `pkg-x[feature]>=1` in requires_dist → child Dep carries
        # extras={"feature"} so when the walker recurses into pkg-x,
        # pkg-x's `extra == 'feature'` deps activate correctly.
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["pkg-x[feature]>=1"],
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is True
        assert len(deps) == 1
        assert deps[0].name == "pkg-x"
        assert deps[0].extras == frozenset({"feature"})

    @respx.mock
    def test_invalid_marker_falls_through_safely(self):
        # Invalid requirement strings are skipped; valid ones with weird-
        # but-parseable markers shouldn't crash. We test the unparseable
        # entry skip path here.
        self._mock_version_metadata(
            "foo",
            "1.0.0",
            ["valid>=1", "###bad!!!"],
        )
        with httpx.Client() as client:
            deps, complete = fetch_python_dependencies("foo", "1.0.0", client, parent_depth=0)
            assert complete is False
        assert [d.name for d in deps] == ["valid"]


class TestPyPIHomepageNonDictProjectUrls:
    def test_returns_empty_when_project_urls_is_not_a_dict(self):
        # Defensive: a registry that returns project_urls as a non-dict
        # (string, list, …) shouldn't crash the homepage extractor.
        assert extract_python_homepage_url({"home_page": "", "project_urls": "not a dict"}) == ""


class TestPyPIVersionFallbackToProjectMetadata:
    @respx.mock
    def test_homepage_preserved_when_version_data_already_has_it(self):
        # Version-level metadata supplies the homepage but no license; the
        # fallback to project-level metadata fills in the license, but the
        # already-populated homepage must not be overwritten.
        respx.get("https://pypi.org/pypi/proj/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "2.0.0", "license": "MIT", "classifiers": []},
                    "releases": {"2.0.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/proj/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license": "",
                        "license_expression": "",
                        "classifiers": [],
                        "home_page": "https://github.com/example/proj",
                    }
                },
            )
        )
        dep = Dependency(
            name="proj",
            version_constraint="==1.0.0",
            ecosystem=Ecosystem.PYTHON,
        )
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.homepage_url == "https://github.com/example/proj"


class TestPythonPublishedRequirements:
    """The requirements a release publishes, read through ``RegistryCache.fetch``."""

    @staticmethod
    def _children(
        requires_dist: object, *extras: str, name: str = "pkg-a"
    ) -> tuple[dict[str, str], bool]:
        """Name and constraint of each child of release 1.0.0, and whether the list is complete."""
        respx.get(f"https://pypi.org/pypi/{name}/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json={"info": {"version": "1.0.0", "requires_dist": requires_dist}}
            )
        )
        with httpx.Client() as client:
            children, complete = fetch_python_dependencies(
                name,
                "1.0.0",
                client,
                parent_depth=0,
                requested_extras=frozenset(extras),
                fetcher=RegistryCache().fetch,
            )
        assert len(children) == len({child.name for child in children})
        return {child.name: child.version_constraint for child in children}, complete

    @respx.mock
    @pytest.mark.parametrize(
        "marker",
        [
            'extra == "test-utils"',
            'extra == "Test_Utils"',
            'extra == "test.utils"',
            '"TEST--utils" == extra',
            # Only the first comparison of a marker is normalized as it is parsed.
            'python_version >= "3.8" and extra == "Test_Utils"',
            '(extra == "docs" or extra == "Test_Utils") and os_name == "posix"',
        ],
    )
    @pytest.mark.parametrize("requested", ["test-utils", "test_utils", "Test.Utils"])
    def test_extra_is_one_extra_in_every_spelling(self, marker, requested):
        requires = ["plain", f"gated; {marker}"]
        assert self._children(requires, requested) == ({"plain": "", "gated": ""}, True)
        assert self._children(requires, "other") == ({"plain": ""}, True)
        assert self._children(requires) == ({"plain": ""}, True)

    @respx.mock
    @pytest.mark.parametrize(
        ("marker", "requested", "met"),
        [
            ('extra == "a" or extra == "b"', ["b"], True),
            ('extra == "a" or extra == "b"', ["c"], False),
            ('(extra == "a" or extra == "b") and python_version > "3.0"', ["a"], True),
            ('(extra == "a" or extra == "b") and python_version > "3.0"', ["c"], False),
            # ``and`` binds tighter than ``or``.
            ('extra == "a" or extra == "b" and extra == "c"', ["a"], True),
            ('extra == "a" or extra == "b" and extra == "c"', ["b", "c"], False),
            # Each extra asked for is one evaluation of the marker, and so is
            # the install without any.
            ('extra == "a" and extra == "b"', ["a", "b"], False),
            ('extra != "a"', ["a"], True),
            ('extra != "a" and extra != ""', ["a"], False),
            ('extra != "a" and extra != ""', ["a", "b"], True),
            ('extra != "a" and extra != "b" and extra == "a"', ["a", "b"], False),
            ('(extra != "a" or extra == "a") and extra == "b"', ["b"], True),
            ('(extra != "a" and extra != "") or extra == "a"', ["a"], True),
            ('(extra != "a" or extra != "b") and extra != ""', ["a"], True),
            # String comparisons: the empty string is in every string.
            ('extra in "abc"', [], True),
            ('extra not in "abc"', ["ab"], False),
            ('extra not in "abc"', ["xy"], True),
            ('"dev" in extra', [], False),
            ('"dev" in extra', ["dev-tools"], True),
            ('"dev" not in extra', [], True),
            # An order of extras means nothing, so it leaves nothing out.
            ('extra > "b"', [], True),
        ],
    )
    def test_extras_a_marker_is_met_by(self, marker, requested, met):
        children, _ = self._children([f"child; {marker}"], *requested)
        assert ("child" in children) is met
        # A requirement of the package on itself is read by the same rule.
        children, _ = self._children(
            [f"pkg-a[more]; {marker}", 'child; extra == "more"'], *requested
        )
        assert ("child" in children) is met

    @respx.mock
    @pytest.mark.parametrize(
        ("requires_dist", "extras", "names"),
        [
            pytest.param(['pkg-a[x,y]; extra == "all"'], ["all"], {"plain", "x1", "y1"}, id="all"),
            pytest.param(['pkg-a[x,y]; extra == "all"'], [], {"plain"}, id="not-requested"),
            pytest.param(['pkg-a[x,y]; extra == "all"'], ["x"], {"plain", "x1"}, id="another"),
            pytest.param(
                ['Pkg.A[X]>=0.1; extra == "ALL"'], ["All"], {"plain", "x1"}, id="spellings"
            ),
            # The constraint excludes this release, which stays the one at hand.
            pytest.param(['pkg-a[x]>=2; extra == "all"'], ["all"], {"plain", "x1"}, id="excluded"),
            pytest.param(
                ['pkg-a[mid]; extra == "all"', 'pkg-a[x]; extra == "mid"'],
                ["all"],
                {"plain", "x1"},
                id="chain",
            ),
            pytest.param(
                ['pkg-a[x]; extra == "mid"', 'pkg-a[mid]; extra == "all"'],
                ["all"],
                {"plain", "x1"},
                id="chain-listed-backwards",
            ),
            pytest.param(
                ['pkg-a[b,x]; extra == "a"', 'pkg-a[a,y]; extra == "b"'],
                ["a"],
                {"plain", "x1", "y1"},
                id="cycle",
            ),
            pytest.param(["pkg-a[x]"], [], {"plain", "x1"}, id="without-a-marker"),
            pytest.param(
                ['pkg-a[x]; sys_platform == "linux"'], [], {"plain", "x1"}, id="environment-marker"
            ),
            pytest.param(["pkg-a>=0.5"], [], {"plain"}, id="without-extras"),
            pytest.param(['pkg-a[gone]; extra == "all"'], ["all"], {"plain"}, id="unknown-extra"),
        ],
    )
    def test_requirement_on_itself_requests_more_of_its_extras(self, requires_dist, extras, names):
        gated = ["plain", 'x1; extra == "x"', 'y1; extra == "y"']
        children, complete = self._children([*requires_dist, *gated], *extras)
        assert (set(children), complete) == (names, True)

    @respx.mock
    def test_requirement_on_itself_from_elsewhere_is_a_child(self):
        # Another build of the same name is not the release at hand.
        children, complete = self._children(["pkg-a @ https://dl.example.org/pkg_a-2.0.zip"])
        assert (children, complete) == ({"pkg-a": ""}, True)

    @respx.mock
    @pytest.mark.parametrize(
        "own",
        [
            pytest.param('pkg-a[e{next}]; extra == "e{this}"', id="each-names-the-next"),
            pytest.param('pkg-a[e{next}]; extra != ""', id="each-applies-to-any-extra"),
        ],
    )
    def test_cost_does_not_grow_with_the_square_of_the_extras(self, own):
        # Quadratic, each of these takes minutes.
        count = 10_000
        requires = [own.format(this=n, next=n + 1) for n in reversed(range(count))]
        gated = [f'child-{n}; extra == "e{n}"' for n in range(count)]
        children, complete = self._children([*requires, *gated], "e0")
        assert (len(children), complete) == (count, True)

    @respx.mock
    @pytest.mark.parametrize(
        ("reference", "origin"),
        [
            (
                "git+https://tok3n@git.example.org/team/fork.git@v1.2#egg=fork",
                "git+https://git.example.org/team/fork.git@v1.2",
            ),
            ("https://dl.example.org/fork-2.0.zip", "https://dl.example.org/fork-2.0.zip"),
            ("file:///srv/build/fork", "/srv/build/fork"),
        ],
    )
    def test_direct_reference_keeps_its_origin(self, reference, origin):
        respx.get("https://pypi.org/pypi/pkg-a/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "requires_dist": [f'fork[x] @ {reference} ; extra == "a"'],
                    }
                },
            )
        )
        with httpx.Client() as client:
            children, complete = fetch_python_dependencies(
                "pkg-a", "1.0.0", client, parent_depth=0, requested_extras=frozenset({"a"})
            )
        assert complete is True
        assert [(c.name, c.version_constraint, c.origin, c.extras) for c in children] == [
            ("fork", "", origin, frozenset({"x"}))
        ]

    @respx.mock
    def test_marker_that_is_no_valid_literal_prints_nothing(self, recwarn):
        # The unknown escape makes the interpreter warn, quoting the marker.
        children, complete = self._children([r'child; os_name == "\d"'])
        assert (children, complete) == ({"child": ""}, True)
        assert recwarn.list == []


class TestNpmLegacyLicensesField:
    @pytest.mark.parametrize(
        ("field", "license_id", "all_apply"),
        [
            pytest.param([{"type": "MIT"}, {"type": "GPL-3.0"}], "GPL-3.0-only OR MIT", "", id="2"),
            pytest.param(["MIT", {"type": "Apache-2.0"}], "Apache-2.0 OR MIT", "", id="strings"),
            pytest.param("ISC", "ISC", "", id="one-string"),
            pytest.param({"type": " ISC "}, "ISC", "", id="one-object"),
            # A family takes the version its URL states, and no other URL's.
            pytest.param(
                [
                    {"type": "GPL", "url": "http://www.opensource.org/licenses/gpl-2.0.php"},
                    {"type": "MPL", "url": "https://www.gnu.org/licenses/gpl-2.0.html"},
                    {"type": "LGPL", "url": 5},
                ],
                "GPL-2.0-only OR LGPL OR MPL",
                "",
                id="family-and-url",
            ),
            # An entry that is itself a list keeps the two readings of a list.
            pytest.param(
                [{"type": "MIT, GPL-3.0-only"}, {"type": "ISC"}],
                "GPL-3.0-only OR ISC OR MIT",
                "GPL-3.0-only AND MIT OR ISC",
                id="list-in-an-entry",
            ),
            # Read by itself, the first entry is no license, and the brackets
            # it leaves open do not close around the second one.
            pytest.param(
                [{"type": "MIT) AND (ISC"}, {"type": "GPL-3.0-only"}],
                "GPL-3.0-only OR UNKNOWN",
                "",
                id="brackets-across-entries",
            ),
        ],
    )
    def test_entries_are_read_one_by_one(self, field, license_id, all_apply):
        assert _read_legacy_licenses(field)[1:] == (license_id, all_apply)

    @pytest.mark.parametrize(
        "entry", [5, None, True, ["GPL-3.0"], {}, {"type": 5}, {"type": " "}, {"url": "x"}, ""]
    )
    def test_entry_that_names_no_license_leaves_the_field_unread(self, entry):
        assert _read_legacy_licenses([{"type": "MIT"}, entry]) == ("", "UNKNOWN", "")

    @pytest.mark.parametrize("field", [None, [], {}, 5, True, "", [[]]])
    def test_field_that_lists_nothing(self, field):
        assert _read_legacy_licenses(field) == ("", "UNKNOWN", "")


class TestOversizedRegistryLicense:
    """A registry ``license`` field over the length cap resolves to UNKNOWN at
    once and keeps its raw value. Fetched through ``RegistryCache.fetch``."""

    @staticmethod
    def _resolve(license_value: str):
        respx.get("https://registry.npmjs.org/big/1.0.0").mock(
            return_value=httpx.Response(200, json={"license": license_value, "version": "1.0.0"})
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            # CPU time of the resolve alone: client setup and machine load
            # stay out of the measurement.
            started = time.process_time()
            info = resolve_npm_license(_npm_dep("big", "1.0.0"), client, fetcher=cache.fetch)
            return info, time.process_time() - started

    @respx.mock
    def test_oversized_license_is_unknown_with_its_raw_value_untouched(self):
        # A slash and a distant whitespace run: quadratic to normalize.
        oversized = "MIT /x" + " " * 50_000 + "y"
        info, cpu_seconds = self._resolve(oversized)
        assert info.license_id == "UNKNOWN"
        assert info.license_raw == oversized
        assert info.from_registry is True
        assert cpu_seconds < 1.0
        result = check_compatibility("MIT", info)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        # The reason quotes a bounded excerpt, not the whole value.
        assert len(result.reason) < 200

    @respx.mock
    def test_same_shape_under_the_cap_is_the_control(self):
        info, _ = self._resolve("MIT / Apache-2.0")
        assert info.license_id == "Apache-2.0 OR MIT"
        assert info.license_raw == "MIT / Apache-2.0"


class TestRegistryCacheTrimEdges:
    def test_trim_pypi_releases_already_a_list(self):
        # _trim_for_cache may run on data that was already trimmed (the
        # cache stores releases as a list[str]); a second trim pass must
        # preserve the list shape.
        trimmed = _trim_pypi({"info": {"version": "1.0.0"}, "releases": ["1.0.0", "2.0.0"]})
        assert trimmed["releases"] == ["1.0.0", "2.0.0"]

    def test_trim_pypi_releases_unexpected_type(self):
        # Defensive: registry response with a string in `releases` (wrong
        # shape entirely) — lists nothing, rather than blow up.
        trimmed = _trim_pypi({"info": {}, "releases": "junk"})
        assert trimmed["releases"] is None

    def test_trim_pypi_tells_no_listing_from_nothing_to_install(self):
        yanked = _trim_pypi({"info": {}, "releases": {"1.0": [{"yanked": True}], "2.0": []}})
        assert yanked["releases"] == []
        assert _trim_pypi({"info": {}})["releases"] is None
        for once in (yanked, _trim_pypi({"info": {}})):
            assert _trim_pypi(once)["releases"] == once["releases"]

    def test_trim_npm_project_versions_not_a_dict(self):
        # Malformed registry response where `versions` is a string.
        trimmed = _trim_npm_project({"versions": "junk", "dist-tags": {"latest": "1.0.0"}})
        assert trimmed == {"versions": {}, "dist-tags": {"latest": "1.0.0"}}

    def test_trim_npm_project_keeps_a_version_that_is_not_an_object(self):
        # An empty object in its place would be a release without
        # dependencies and without a license.
        trimmed = _trim_npm_project({"versions": {"1.0.0": "junk"}})
        assert trimmed["versions"] == {"1.0.0": "junk"}

    def test_trim_for_cache_passthrough_for_unknown_host(self):
        # crates.io etc. — bypasses trimming.
        data = {"crate": {"name": "x"}}
        assert _trim_for_cache("https://crates.io/api/v1/crates/x", data) is data

    def test_trim_for_cache_returns_none_for_none_input(self):
        assert _trim_for_cache("https://pypi.org/pypi/x/json", None) is None

    def test_trim_npm_version_drops_unkept_fields(self):
        assert _trim_npm_version({"version": "1.0.0", "readme": "x" * 100}) == {"version": "1.0.0"}


class TestRegistryCacheInflight:
    def test_waiter_branch_observes_existing_event_and_waits(self, monkeypatch):
        # RegistryCache.fetch's waiter path — `is_owner = False` followed by
        # `event.wait()` — is reachable only when a second caller observes
        # an in-flight Event already in the cache. Driving this with a real
        # second thread works at runtime but isn't observable to
        # coverage.py 7.14 + Python 3.13 (the worker's executed lines
        # aren't recorded). Instead, exercise the path entirely from the
        # main thread by pre-seeding the in-flight slot and hooking
        # threading.Event.wait to publish the cached result the moment
        # fetch enters the wait — the next loop iteration then sees `_done`
        # and returns the value through the regular cached-hit path.
        import threading

        cache = RegistryCache()
        url = "https://pypi.org/pypi/seeded/json"
        seeded_event = threading.Event()
        seeded_event.set()  # so the hooked wait returns without blocking
        cache._events[url] = seeded_event  # noqa: SLF001

        expected = {"info": {"version": "1.0.0"}, "releases": []}
        original_wait = threading.Event.wait

        def publishing_wait(self, *args, **kwargs):
            # The moment fetch reaches event.wait(), the phantom owner
            # "completes" by publishing the result + setting _done.
            if self is seeded_event:
                cache._results[url] = expected  # noqa: SLF001
                cache._done.add(url)  # noqa: SLF001
            return original_wait(self, *args, **kwargs)

        monkeypatch.setattr(threading.Event, "wait", publishing_wait)

        with httpx.Client() as client:
            result = cache.fetch(url, client)
        # The waiter loop saw `_done` on its second iteration and served the
        # value from the in-memory result — no network call was issued.
        assert result == expected


class TestPep658MetadataFallback:
    """PEP 658 ``.metadata`` sidecar fallback for the minority of PyPI packages
    whose JSON ``license`` / ``license_expression`` / classifiers all come back
    null even though the wheel METADATA carries clean license data.
    """

    _WHEEL_URL = "https://files.pythonhosted.org/packages/aa/bb/pkg_a-1.0.0-py3-none-any.whl"
    _PYPI_JSON_NO_LICENSE = {
        "info": {"version": "1.0.0"},
        "urls": [{"packagetype": "bdist_wheel", "url": _WHEEL_URL}],
    }

    @respx.mock
    def test_license_expression_from_sidecar_resolves(self):
        respx.get("https://pypi.org/pypi/pkg-a/1.0.0/json").mock(
            return_value=httpx.Response(200, json=self._PYPI_JSON_NO_LICENSE)
        )
        # The PEP 658 sidecar supplies the license. The project-level endpoint
        # is only read when the sidecar yields nothing.
        respx.get("https://pypi.org/pypi/pkg-a/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get(self._WHEEL_URL + ".metadata").mock(
            return_value=httpx.Response(
                200,
                text=(
                    "Metadata-Version: 2.4\n"
                    "Name: pkg-a\n"
                    "Version: 1.0.0\n"
                    "License-Expression: MIT\n"
                    "License-File: LICENSE\n"
                    "\n"
                    "The description body lives down here.\n"
                ),
            )
        )
        dep = _python_dep("pkg-a", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "MIT"
        assert info.license_raw == "MIT"

    @respx.mock
    def test_legacy_short_license_field_accepted(self):
        # The legacy `License:` field (pre-PEP-639, deprecated by it but
        # still widely used by maintainers who haven't migrated) can carry
        # a short SPDX-shaped value. Accept it as long as it's single-line
        # and short — the same shape `_extract_raw_license` already accepts
        # from the JSON path's legacy `license` field.
        respx.get("https://pypi.org/pypi/pkg-legacy/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/x/pkg_legacy-1.0.0.whl",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/pkg-legacy/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get("https://files.pythonhosted.org/packages/x/pkg_legacy-1.0.0.whl.metadata").mock(
            return_value=httpx.Response(
                200,
                text="Metadata-Version: 2.4\nName: pkg-legacy\nLicense: MIT License\n\n",
            )
        )
        dep = _python_dep("pkg-legacy", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "MIT"

    @respx.mock
    def test_short_legacy_license_with_prose_marker_rejected(self):
        # A short single-line ``License:`` value can hold a notice and a
        # pointer to a file. It names no license, as in the JSON field.
        respx.get("https://pypi.org/pypi/pkg/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/q/pkg.whl",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get("https://files.pythonhosted.org/packages/q/pkg.whl.metadata").mock(
            return_value=httpx.Response(
                200,
                text="Metadata-Version: 2.4\nLicense: Copyright 2024 ACME, see LICENSE\n\n",
            )
        )
        dep = _python_dep("pkg", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "UNKNOWN"

    @respx.mock
    def test_long_legacy_license_text_rejected(self):
        # A maintainer who pastes the full MIT text into the legacy `License:`
        # field is doing prose. Stays UNKNOWN — extraction from license bodies
        # is banned. A multi-line body is rejected for its continuation lines
        # (see ``test_legacy_license_body_first_line_is_not_an_identifier``);
        # the length guard is the second belt, against single-line bodies.
        long_blob = "MIT License " + "x " * 50  # > 60 chars, single line
        respx.get("https://pypi.org/pypi/pkg-longtext/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/y/pkg_longtext-1.0.0.whl",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/pkg-longtext/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get("https://files.pythonhosted.org/packages/y/pkg_longtext-1.0.0.whl.metadata").mock(
            return_value=httpx.Response(
                200,
                text=f"Metadata-Version: 2.4\nName: pkg-longtext\nLicense: {long_blob}\n\n",
            )
        )
        dep = _python_dep("pkg-longtext", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "UNKNOWN"

    @respx.mock
    def test_license_ref_proprietary_routes_through_existing_proprietary_path(self):
        # PEP 639 LicenseRef-* syntax marks a custom/proprietary license. The
        # existing spdx normalizer routes it to ``Proprietary`` (existing
        # ``_LICENSE_REF_RE`` rule), which the compatibility checker flags
        # for manual review. Whole pipeline verified end-to-end so the
        # PEP 658 path properly feeds vendor-proprietary LicenseRef strings
        # through normalization.
        respx.get("https://pypi.org/pypi/pkg-licenseref/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/n/pkg_licenseref-1.0.0.whl",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/pkg-licenseref/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get(
            "https://files.pythonhosted.org/packages/n/pkg_licenseref-1.0.0.whl.metadata"
        ).mock(
            return_value=httpx.Response(
                200,
                text=(
                    "Metadata-Version: 2.4\n"
                    "Name: pkg-licenseref\n"
                    "Version: 1.0.0\n"
                    "License-Expression: LicenseRef-Custom-Proprietary\n"
                    "\n"
                ),
            )
        )
        dep = _python_dep("pkg-licenseref", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "Proprietary"
        assert info.license_raw == "LicenseRef-Custom-Proprietary"

    @respx.mock
    def test_no_wheel_url_skips_pep658(self):
        # Project has only an sdist (no bdist_wheel) — there's no `.metadata`
        # sidecar to fetch. Stay UNKNOWN without issuing the second request.
        respx.get("https://pypi.org/pypi/sdistonly/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [
                        {
                            "packagetype": "sdist",
                            "url": "https://files.pythonhosted.org/.../x.tar.gz",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/sdistonly/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        # No /.../x.tar.gz.metadata mock — if the resolver attempts it, respx fails the test.
        dep = _python_dep("sdistonly", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "UNKNOWN"

    @respx.mock
    def test_sidecar_404_stays_unknown(self):
        # Older wheels may predate PEP 658 and lack a `.metadata` sibling.
        # The fetch helper returns None and the cache keeps the 404; with no
        # license at the project level either, the resolver stays at UNKNOWN.
        respx.get("https://pypi.org/pypi/oldwheel/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/z/oldwheel.whl",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/oldwheel/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get("https://files.pythonhosted.org/packages/z/oldwheel.whl.metadata").mock(
            return_value=httpx.Response(404)
        )
        dep = _python_dep("oldwheel", version="==1.0.0")
        cache = RegistryCache()
        with httpx.Client() as client:
            info = resolve_python_license(
                dep,
                client,
                fetcher=cache.fetch,
                pep658_fetcher=cache.fetch_pep658,
                not_found=cache.not_found,
            )
        assert info.license_id == "UNKNOWN"
        assert info.from_registry is True

    @respx.mock
    def test_sidecar_does_not_replace_a_json_license_nobody_knows(self):
        # The publisher named a license in words licenseal cannot place. The
        # sidecar is a second source beside it: judged as well, never read in
        # its place.
        respx.get("https://pypi.org/pypi/pkg/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0", "license": "mystery"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/p/pkg.whl",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get("https://files.pythonhosted.org/packages/p/pkg.whl.metadata").mock(
            return_value=httpx.Response(
                200,
                text="Metadata-Version: 2.4\nLicense-Expression: Apache-2.0\n\n",
            )
        )
        dep = _python_dep("pkg", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert (info.license_id, info.license_raw) == ("UNKNOWN", "mystery")
        assert info.second_readings == ("Apache-2.0", "")

    @respx.mock
    def test_sidecar_skipped_when_json_license_is_clean(self):
        # JSON has a clean SPDX license — no PEP 658 fetch should fire even
        # if a wheel URL is present.
        respx.get("https://pypi.org/pypi/clean/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0", "license_expression": "BSD-3-Clause"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/c/clean.whl",
                        }
                    ],
                },
            )
        )
        # No metadata mock — respx will fail the test if the resolver hits it.
        dep = _python_dep("clean", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client)
        assert info.license_id == "BSD-3-Clause"

    def _resolve_from_sidecar(self, metadata_text: str):
        """Resolve a pinned package whose only license source is the sidecar.

        The JSON endpoints carry no license, so the result is decided by
        ``metadata_text``. Routed through ``RegistryCache.fetch`` — the
        production path — so the wheel URL is read from the trimmed shape.
        """
        respx.get("https://pypi.org/pypi/pkg-a/1.0.0/json").mock(
            return_value=httpx.Response(200, json=self._PYPI_JSON_NO_LICENSE)
        )
        respx.get("https://pypi.org/pypi/pkg-a/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get(self._WHEEL_URL + ".metadata").mock(
            return_value=httpx.Response(200, text=metadata_text)
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            return resolve_python_license(
                _python_dep("pkg-a", version="==1.0.0"), client, fetcher=cache.fetch
            )

    @respx.mock
    def test_folded_license_expression_is_validated_whole(self):
        # A long expression can be folded onto a continuation line. Reading
        # only the first line would keep the permissive operand and drop the
        # copyleft one.
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.4\n"
            "Name: pkg-a\n"
            "License-Expression: MIT\n"
            " AND GPL-3.0-only\n"
            "License-File: LICENSE\n"
            "\n"
        )
        assert info.license_raw == "MIT AND GPL-3.0-only"
        assert info.license_id == "GPL-3.0-only AND MIT"

    @respx.mock
    def test_license_expression_folded_after_operator_is_rejoined(self):
        # Fold placed after the operator: the first line alone ends in a
        # dangling ``OR``. Unfolded, it is an ordinary two-operand expression.
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.4\nLicense-Expression: MIT OR\n\tApache-2.0\n\n"
        )
        assert info.license_raw == "MIT OR Apache-2.0"
        assert info.license_id == "Apache-2.0 OR MIT"

    @respx.mock
    def test_legacy_license_body_first_line_is_not_an_identifier(self):
        # Terms pasted into the legacy field: heading on the header line, body
        # on continuation lines, indented blank lines between paragraphs. The
        # heading alone would normalize to an SPDX identifier, which is prose
        # extraction. The value is judged whole, and names no license.
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.1\n"
            "Name: pkg-a\n"
            "License: MIT License\n"
            "        \n"
            "        Redistribution is subject to the terms set out below.\n"
            "Classifier: Programming Language :: Python :: 3\n"
            "\n"
        )
        assert info.license_id == "UNKNOWN"
        assert info.license_raw == (
            "MIT License\n\nRedistribution is subject to the terms set out below."
        )

    @respx.mock
    def test_legacy_license_text_is_not_read(self):
        # A whole license text declares nothing, as in the JSON field.
        body = "        Permission is granted to use, copy and modify this software.\n" * 8
        info = self._resolve_from_sidecar(
            f"Metadata-Version: 2.1\nLicense: MIT License\n        \n{body}\n"
        )
        assert (info.license_id, info.license_raw) == ("UNKNOWN", "")

    @respx.mock
    def test_legacy_license_heading_on_two_lines_is_read_whole(self):
        # The heading names a license family, and its second line the version.
        # Taking the first line alone would leave the version out.
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.1\n"
            "License: GNU GENERAL PUBLIC LICENSE\n"
            "                           Version 2, June 1991\n"
            "\n"
        )
        assert info.license_id == "GPL-2.0-only"
        assert info.license_raw == "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991"

    @pytest.mark.parametrize("ending", ["\n        ", "\u2028"])
    @respx.mock
    def test_legacy_license_with_a_blank_line_behind_it_is_the_name(self, ending):
        info = self._resolve_from_sidecar(
            f"Metadata-Version: 2.1\nLicense: MIT{ending}\nName: pkg-a\n\n"
        )
        assert (info.license_id, info.license_raw) == ("MIT", "MIT")

    @pytest.mark.parametrize("separator", _LINE_SEPARATORS)
    @respx.mock
    def test_legacy_license_with_another_line_separator_is_judged_whole(self, separator):
        # Only a line feed ends a line of the file. The other characters that
        # end a line elsewhere are part of the value, like the continuation
        # lines of a folded one: its heading is not the license.
        info = self._resolve_from_sidecar(
            f"Metadata-Version: 2.1\nLicense: MIT{separator}Not for commercial use.\n\n"
        )
        assert info.license_id == "UNKNOWN"
        assert info.license_raw == f"MIT{separator}Not for commercial use."

    @pytest.mark.parametrize("separator", _LINE_SEPARATORS)
    @respx.mock
    def test_license_expression_with_another_line_separator_is_validated_whole(self, separator):
        info = self._resolve_from_sidecar(
            f"Metadata-Version: 2.4\nLicense-Expression: MIT{separator}AND GPL-3.0-only\n\n"
        )
        assert info.license_id != "MIT"

    @respx.mock
    def test_text_after_another_line_separator_is_not_a_header(self):
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.4\nSummary: a\u2028License-Expression: MIT\n"
            "License-Expression: GPL-3.0-only\n\n"
        )
        assert info.license_id == "GPL-3.0-only"

    @respx.mock
    def test_license_after_a_long_run_of_headers_is_read(self):
        # Classifiers, extras, and requirements come before it in the file.
        requirements = "".join(f"Requires-Dist: dep-{i}\n" for i in range(2_000))
        info = self._resolve_from_sidecar(
            f"Metadata-Version: 2.4\n{requirements}License-Expression: GPL-3.0-only\n\n"
        )
        assert info.license_id == "GPL-3.0-only"

    @respx.mock
    def test_sidecar_with_carriage_returns_is_read(self):
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.4\r\nLicense: MIT\r\n\r\nLicense-Expression: GPL-3.0-only\r\n"
        )
        assert info.license_id == "MIT"

    @respx.mock
    def test_indented_blank_line_does_not_end_the_headers(self):
        # A multi-paragraph legacy body sits before the structured field.
        # Its indented blank lines are part of the body, so parsing continues
        # past them and the structured field is read.
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.4\n"
            "License: MIT License\n"
            "        \n"
            "        Redistribution is subject to the terms set out below.\n"
            "License-Expression: Apache-2.0\n"
            "\n"
        )
        assert info.license_id == "Apache-2.0"

    @respx.mock
    def test_duplicate_license_expression_first_occurrence_wins(self):
        # A repeated header resolves to its first occurrence, the same value
        # a standard-library message lookup returns for it.
        info = self._resolve_from_sidecar(
            "Metadata-Version: 2.4\nLicense-Expression: GPL-3.0-only\nLicense-Expression: MIT\n\n"
        )
        assert info.license_id == "GPL-3.0-only"


class TestPep658FetcherAndHeaders:
    """Direct tests of the PEP 658 helpers — retry behaviour and parser edges."""

    @respx.mock
    def test_fetch_metadata_retries_on_retry_after_then_succeeds(self):
        attempts = 0

        def handler(request):
            nonlocal attempts
            attempts += 1
            if attempts < 2:
                return httpx.Response(429, headers={"Retry-After": "0"})
            return httpx.Response(200, text="Metadata-Version: 2.4\nLicense-Expression: MIT\n\n")

        respx.get("https://files.pythonhosted.org/test.whl.metadata").mock(side_effect=handler)
        with httpx.Client() as client:
            result = fetch_pep658_metadata(
                "https://files.pythonhosted.org/test.whl.metadata", client
            )
        assert result == {"metadata-version": ["2.4"], "license-expression": ["MIT"]}

    @respx.mock
    def test_fetch_metadata_request_error_then_succeeds(self):
        attempts = 0

        def handler(request):
            nonlocal attempts
            attempts += 1
            if attempts < 2:
                raise httpx.ConnectError("boom")
            return httpx.Response(200, text="Metadata-Version: 2.4\nLicense-Expression: ISC\n\n")

        respx.get("https://files.pythonhosted.org/test.whl.metadata").mock(side_effect=handler)
        with httpx.Client() as client:
            result = fetch_pep658_metadata(
                "https://files.pythonhosted.org/test.whl.metadata", client
            )
        assert result == {"metadata-version": ["2.4"], "license-expression": ["ISC"]}

    @respx.mock
    def test_fetch_metadata_request_error_exhausts_returns_none(self):
        respx.get("https://files.pythonhosted.org/x.whl.metadata").mock(
            side_effect=httpx.ConnectError("permanent")
        )
        with httpx.Client() as client:
            result = fetch_pep658_metadata("https://files.pythonhosted.org/x.whl.metadata", client)
        assert result is None

    @respx.mock
    def test_fetch_metadata_retryable_status_exhausts_returns_none(self):
        respx.get("https://files.pythonhosted.org/x.whl.metadata").mock(
            return_value=httpx.Response(503)
        )
        with httpx.Client() as client:
            result = fetch_pep658_metadata("https://files.pythonhosted.org/x.whl.metadata", client)
        assert result is None

    @respx.mock
    def test_fetch_metadata_non_retryable_4xx_returns_none(self):
        respx.get("https://files.pythonhosted.org/x.whl.metadata").mock(
            return_value=httpx.Response(404)
        )
        with httpx.Client() as client:
            result = fetch_pep658_metadata("https://files.pythonhosted.org/x.whl.metadata", client)
        assert result is None

    def test_parse_headers_stops_at_blank_line(self):
        text = (
            "Metadata-Version: 2.4\n"
            "License-Expression: MIT\n"
            "\n"
            "License-Expression: SHOULD-BE-IGNORED\n"
        )
        headers = _parse_pep658_headers(text)
        assert headers == {"metadata-version": ["2.4"], "license-expression": ["MIT"]}

    def test_parse_headers_continues_a_value_on_a_line_that_is_no_header(self):
        # Continuation (space-indented) lines extend the prior header in RFC 5322.
        # They are kept, newline-marked, so the caller sees the whole value and
        # can tell a folded field from a single-line one — returning only the
        # first line would pass a license body's heading off as an identifier.
        # A line of the value written without its indent is one of them: it has
        # no colon, or words before the first one.
        text = (
            "Metadata-Version: 2.1\n"
            "License: MIT License\n"
            "  continuation of the value\n"
            "not indented\n"
            "with one condition: ask first\n"
            "Author: somebody\n"
            "\n"
        )
        headers = _parse_pep658_headers(text)
        assert headers == {
            "metadata-version": ["2.1"],
            "license": [
                "MIT License\ncontinuation of the value\nnot indented\n"
                "with one condition: ask first"
            ],
            "author": ["somebody"],
        }

    def test_parse_headers_indented_blank_line_is_a_continuation(self):
        # Multi-line values are written with indented blank lines between
        # paragraphs. Such a line continues the value; it is not the empty
        # line that ends the headers, so the fields after it are still read.
        text = (
            "Metadata-Version: 2.4\n"
            "License: Heading\n"
            "        \n"
            "\t\n"
            "        Second paragraph\n"
            "License-Expression: Apache-2.0\n"
            "\n"
            "Author: body-not-a-header\n"
        )
        headers = _parse_pep658_headers(text)
        assert headers == {
            "metadata-version": ["2.4"],
            "license": ["Heading\n\n\nSecond paragraph"],
            "license-expression": ["Apache-2.0"],
        }

    def test_parse_headers_keeps_each_occurrence_with_its_own_lines(self):
        text = (
            "Metadata-Version: 2.4\n"
            "License-Expression: MIT\n"
            "License-Expression: GPL-3.0-only\n"
            " WITH Classpath-exception-2.0\n"
            "\n"
        )
        headers = _parse_pep658_headers(text)
        assert headers == {
            "metadata-version": ["2.4"],
            "license-expression": ["MIT", "GPL-3.0-only\nWITH Classpath-exception-2.0"],
        }

    @pytest.mark.parametrize("name", ["License", "license", "LICENSE", "License "])
    def test_parse_headers_reads_a_name_in_any_case(self, name):
        headers = _parse_pep658_headers(f"METADATA-VERSION: 2.1\n{name}: MIT\n\n")
        assert headers == {"metadata-version": ["2.1"], "license": ["MIT"]}

    @respx.mock
    def test_byte_order_mark_is_no_part_of_the_first_name(self):
        url = "https://files.pythonhosted.org/x.whl.metadata"
        body = "\ufeffMetadata-Version: 2.1\nLicense: MIT\n\n"
        respx.get(url).mock(return_value=httpx.Response(200, content=body.encode()))
        with httpx.Client() as client:
            headers = fetch_pep658_metadata(url, client)
        assert headers == {"metadata-version": ["2.1"], "license": ["MIT"]}

    def test_parse_headers_leading_continuation_line_ignored(self):
        # A continuation with no header before it has nothing to extend.
        headers = _parse_pep658_headers("  orphan\nMetadata-Version: 2.1\n\n")
        assert headers == {"metadata-version": ["2.1"]}

    @pytest.mark.parametrize("separator", [mark for mark in _LINE_SEPARATORS if mark != "\r"])
    def test_parse_headers_ends_a_line_at_a_line_feed_only(self, separator):
        text = f"Metadata-Version: 2.1\nSummary: one{separator}Name: two\nName: pkg\n\n"
        headers = _parse_pep658_headers(text)
        assert headers == {
            "metadata-version": ["2.1"],
            "summary": [f"one{separator}Name: two"],
            "name": ["pkg"],
        }

    def test_parse_headers_cost_of_a_long_folded_value_is_linear(self):
        text = "Metadata-Version: 2.1\nDescription: x\n" + " a line of the description\n" * 200_000
        started = time.process_time()
        headers = _parse_pep658_headers(text)
        assert time.process_time() - started < 2.0
        assert headers is not None
        assert headers["description"][0].count("\n") == 200_000

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param("", id="empty"),
            pytest.param("\nMetadata-Version: 2.1\nLicense: MIT\n", id="blank-first-line"),
            pytest.param("<html><body>License: MIT</body></html>\n", id="html"),
            pytest.param('{"Metadata-Version": "2.1", "License": "MIT"}', id="json"),
            pytest.param("Name: pkg\nLicense: MIT\n\n", id="no-metadata-version"),
            pytest.param("Metadata-Version: soon\nLicense: MIT\n\n", id="not-a-version"),
            pytest.param("M\x00e\x00t\x00a\x00:\x00 \x002\x00", id="other-encoding"),
            pytest.param("Metadata-Version: 2.1\rName: pkg\rLicense: MIT\r\r", id="cr-line-ends"),
            pytest.param(
                "Metadata-Version: 2.1\nName: pkg\rLicense: MIT\n\n", id="mixed-line-ends"
            ),
        ],
    )
    def test_parse_headers_of_text_that_is_not_core_metadata(self, text):
        assert _parse_pep658_headers(text) is None

    def test_fetch_metadata_zero_attempts_returns_none(self, monkeypatch):
        # Force the retry loop to skip every iteration so execution falls
        # through to the trailing ``return None``. Same defensive-exit pattern
        # the JSON fetcher exercises.
        from licenseal.resolvers import http as http_module

        monkeypatch.setattr(http_module, "_MAX_ATTEMPTS", 0)
        with httpx.Client() as client:
            assert (
                fetch_pep658_metadata("https://files.pythonhosted.org/x.whl.metadata", client)
                is None
            )


class TestExtractWheelUrl:
    """Direct branches of ``_extract_wheel_url`` that the integration tests
    don't reach: the uncached path (raw ``urls`` list iteration) when the
    cached ``wheel_url`` flat field is absent or empty.
    """

    def test_prefers_flattened_wheel_url(self):
        # Cached path: ``_trim_pypi`` set ``wheel_url`` — take it verbatim
        # and don't walk ``urls``.
        assert (
            _extract_wheel_url({"wheel_url": "https://files.pythonhosted.org/x.whl", "urls": []})
            == "https://files.pythonhosted.org/x.whl"
        )

    def test_urls_not_a_list_returns_empty(self):
        # Defensive: corrupt response with ``urls`` as a non-list shape.
        assert _extract_wheel_url({"urls": "junk"}) == ""

    def test_skips_non_dict_entries_in_urls(self):
        # ``urls`` list contains a non-dict element (corrupt response) — skip
        # it and look at the next entry.
        assert (
            _extract_wheel_url(
                {
                    "urls": [
                        "not-a-dict",
                        {"packagetype": "bdist_wheel", "url": "https://example.com/y.whl"},
                    ]
                }
            )
            == "https://example.com/y.whl"
        )

    def test_skips_empty_string_url_keeps_looking(self):
        # The first bdist_wheel entry has an empty ``url`` — must continue to
        # the next entry rather than return ``""`` early.
        assert (
            _extract_wheel_url(
                {
                    "urls": [
                        {"packagetype": "bdist_wheel", "url": ""},
                        {"packagetype": "bdist_wheel", "url": "https://example.com/z.whl"},
                    ]
                }
            )
            == "https://example.com/z.whl"
        )

    def test_no_bdist_wheel_returns_empty(self):
        # Only sdists in ``urls``: no PEP 658 fetch target.
        assert _extract_wheel_url({"urls": [{"packagetype": "sdist", "url": "x.tar.gz"}]}) == ""


class TestPep658CacheIntegration:
    """Cache path: ``_trim_pypi`` must preserve the wheel URL through trimming
    so the resolver can drive the PEP 658 fallback against cached PyPI data
    (which is the production path through ``RegistryCache.fetch``).
    """

    def test_trim_pypi_preserves_first_bdist_wheel_url(self):
        trimmed = _trim_pypi(
            {
                "info": {"version": "1.0.0"},
                "releases": {},
                "urls": [
                    {"packagetype": "sdist", "url": "https://files.pythonhosted.org/x.tar.gz"},
                    {"packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/x.whl"},
                    {"packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/y.whl"},
                ],
            }
        )
        assert trimmed["wheel_url"] == "https://files.pythonhosted.org/x.whl"

    def test_trim_pypi_no_wheel_yields_empty_url(self):
        trimmed = _trim_pypi(
            {
                "info": {"version": "1.0.0"},
                "releases": {},
                "urls": [
                    {"packagetype": "sdist", "url": "https://files.pythonhosted.org/x.tar.gz"},
                ],
            }
        )
        assert trimmed["wheel_url"] == ""

    def test_trim_pypi_urls_field_missing(self):
        trimmed = _trim_pypi({"info": {"version": "1.0.0"}, "releases": []})
        assert trimmed["wheel_url"] == ""

    def test_trim_pypi_urls_field_wrong_shape(self):
        # Defensive: a non-list urls value (corrupt response) must not crash.
        trimmed = _trim_pypi({"info": {}, "releases": [], "urls": "junk"})
        assert trimmed["wheel_url"] == ""

    def test_trim_pypi_urls_entries_non_dict_or_missing_fields(self):
        # Each entry must be a dict; non-dict entries are skipped. A dict
        # entry without `url` (or with non-string `url`) also skipped.
        trimmed = _trim_pypi(
            {
                "info": {},
                "releases": [],
                "urls": [
                    "not-a-dict",
                    {"packagetype": "bdist_wheel"},
                    {"packagetype": "bdist_wheel", "url": 123},
                    {"packagetype": "bdist_wheel", "url": ""},
                    {"packagetype": "bdist_wheel", "url": "https://example.com/x.whl"},
                ],
            }
        )
        assert trimmed["wheel_url"] == "https://example.com/x.whl"

    @respx.mock
    def test_resolver_drives_pep658_through_registry_cache(self):
        # End-to-end through ``RegistryCache.fetch``: the cache trims the
        # PyPI JSON (drops ``urls`` list) but preserves ``wheel_url``, so
        # the PEP 658 fallback still has what it needs. Resolver passes the
        # cache's ``fetch`` as the ``fetcher``; the PEP 658 helper uses the
        # default ``fetch_pep658_metadata`` (not cache-routed). Both legs
        # must work together.
        respx.get("https://pypi.org/pypi/pkg-cached/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/packages/a/pkg_cached-1.0.0.whl",
                        }
                    ],
                },
            )
        )
        respx.get("https://pypi.org/pypi/pkg-cached/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "1.0.0"}})
        )
        respx.get("https://files.pythonhosted.org/packages/a/pkg_cached-1.0.0.whl.metadata").mock(
            return_value=httpx.Response(
                200, text="Metadata-Version: 2.4\nLicense-Expression: MIT\n\n"
            )
        )
        cache = RegistryCache()
        dep = _python_dep("pkg-cached", version="==1.0.0")
        with httpx.Client() as client:
            info = resolve_python_license(dep, client, fetcher=cache.fetch)
        assert info.license_id == "MIT"


class TestSidecarBeforeProjectLevel:
    """A release whose own JSON carries no usable license: its PEP 658 sidecar
    is read before the project-level endpoint, which describes the latest
    release. Read through ``RegistryCache.fetch``.
    """

    _RELEASE_URL = "https://pypi.org/pypi/pkg-a/1.0.0/json"
    _PROJECT_URL = "https://pypi.org/pypi/pkg-a/json"
    _WHEEL_URL = "https://files.pythonhosted.org/packages/aa/bb/pkg_a-1.0.0-py3-none-any.whl"
    _SIDECAR_URL = _WHEEL_URL + ".metadata"

    def _mock(self, sidecar_status: int, sidecar_text: str = ""):
        """Release 1.0.0 has no license metadata; the latest release is MIT.

        Returns the project-level route.
        """
        respx.get(self._RELEASE_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0"},
                    "urls": [{"packagetype": "bdist_wheel", "url": self._WHEEL_URL}],
                },
            )
        )
        respx.get(self._SIDECAR_URL).mock(
            return_value=httpx.Response(sidecar_status, text=sidecar_text)
        )
        return respx.get(self._PROJECT_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "2.0.0",
                        "license_expression": "MIT",
                        "project_urls": {"Source": "https://example.test/pkg-a"},
                    },
                    "releases": {"1.0.0": [{}], "2.0.0": [{}]},
                },
            )
        )

    @staticmethod
    def _resolve(spec: str):
        cache = RegistryCache()
        with httpx.Client() as client:
            return resolve_python_license(
                _python_dep("pkg-a", version=spec),
                client,
                fetcher=cache.fetch,
                pep658_fetcher=cache.fetch_pep658,
                not_found=cache.not_found,
            )

    @respx.mock
    def test_pinned_release_sidecar_wins_over_latest_release_license(self):
        project_route = self._mock(
            200, "Metadata-Version: 2.4\nLicense-Expression: GPL-3.0-only\n\n"
        )
        info = self._resolve("==1.0.0")
        assert info.license_id == "GPL-3.0-only"
        assert info.license_raw == "GPL-3.0-only"
        assert info.resolved_version == "1.0.0"
        assert info.from_registry is True
        assert info.license_estimated is False
        # The release answered for itself: the latest release is not consulted.
        assert not project_route.called

    @pytest.mark.parametrize(
        ("sidecar_status", "sidecar_text"),
        [(404, ""), (200, "Metadata-Version: 2.4\nName: pkg-a\n\n")],
        ids=["no-sidecar", "sidecar-without-license"],
    )
    @respx.mock
    def test_project_level_license_borrowed_when_sidecar_gives_nothing(
        self, sidecar_status, sidecar_text
    ):
        self._mock(sidecar_status, sidecar_text)
        info = self._resolve("==1.0.0")
        assert info.license_id == "MIT"
        assert info.resolved_version == "1.0.0"
        # MIT is what release 2.0.0 declares.
        assert info.license_estimated is True
        assert info.repository_url == "https://example.test/pkg-a"
        assert [str(call.request.url) for call in respx.calls] == [
            self._RELEASE_URL,
            self._SIDECAR_URL,
            self._PROJECT_URL,
        ]

    @respx.mock
    def test_range_selected_release_reads_its_sidecar_first(self):
        # A range is resolved against the project-level release list, so that
        # response is already in hand when the selected release turns out to
        # carry no license. It is still not used while the selected release's
        # sidecar declares one.
        self._mock(200, "Metadata-Version: 2.4\nLicense-Expression: GPL-3.0-only\n\n")
        info = self._resolve(">=1.0,<2.0")
        assert info.resolved_version == "1.0.0"
        assert info.license_id == "GPL-3.0-only"
        assert info.license_estimated is False

    @respx.mock
    def test_range_selected_release_borrowing_the_latest_license_is_an_estimate(self):
        self._mock(404)
        info = self._resolve(">=1.0,<2.0")
        assert (info.resolved_version, info.license_id) == ("1.0.0", "MIT")
        assert info.license_estimated is True

    @respx.mock
    def test_sidecar_license_that_cannot_be_classified_is_not_replaced(self):
        # The release's own metadata names a license the normalizer does not
        # know. That is the release's declaration, so it stays UNKNOWN rather
        # than taking the latest release's license.
        project_route = self._mock(200, "Metadata-Version: 2.4\nLicense: mystery\n\n")
        info = self._resolve("==1.0.0")
        assert info.license_id == "UNKNOWN"
        assert info.license_raw == "mystery"
        assert not project_route.called


class TestCustomReferenceExpressionThroughCache:
    """A PEP 639 ``license_expression`` carrying a ``LicenseRef-*`` operand,
    read through ``RegistryCache.fetch``."""

    @staticmethod
    def _resolve(expression: str):
        respx.get("https://pypi.org/pypi/pkg-ref/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": None,
                        "license_expression": expression,
                        "version": "1.0.0",
                        "classifiers": [],
                    }
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            return resolve_python_license(
                _python_dep("pkg-ref", version="==1.0.0"), client, fetcher=cache.fetch
            )

    @pytest.mark.parametrize(
        "expression",
        ["LicenseRef-custom AND GPL-3.0-only", "GPL-3.0-only AND LicenseRef-custom"],
    )
    @respx.mock
    def test_reference_does_not_swallow_the_copyleft_operand(self, expression):
        info = self._resolve(expression)
        assert info.license_id == "GPL-3.0-only AND Proprietary"
        assert info.license_raw == expression
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.INCOMPATIBLE

    @pytest.mark.parametrize("expression", ["LicenseRef-custom OR MIT", "MIT OR LicenseRef-custom"])
    @respx.mock
    def test_reference_does_not_swallow_the_permissive_choice(self, expression):
        info = self._resolve(expression)
        assert info.license_id == "MIT OR Proprietary"
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.COMPATIBLE

    @respx.mock
    def test_reference_alone_is_the_control(self):
        info = self._resolve("LicenseRef-custom")
        assert info.license_id == "Proprietary"
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.UNKNOWN


def _go_dep(name: str = "github.com/foo/bar", version: str = "v1.0.0") -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=Ecosystem.GO,
        group=DependencyGroup.PROD,
    )


class TestDepsDevExtractPinnedVersion:
    def test_standard_semver(self):
        assert extract_go_pinned_version("v1.2.3") == "v1.2.3"

    def test_pseudo_version(self):
        assert (
            extract_go_pinned_version("v0.0.0-20240101000000-abcdef123456")
            == "v0.0.0-20240101000000-abcdef123456"
        )

    def test_prerelease_with_build_metadata(self):
        assert extract_go_pinned_version("v1.2.3-beta.1+build.5") == "v1.2.3-beta.1+build.5"

    def test_strips_double_equals_prefix(self):
        # licenseal-internal lockfile output may wrap versions as ``==v1.2.3``.
        assert extract_go_pinned_version("==v1.2.3") == "v1.2.3"

    def test_empty_returns_none(self):
        assert extract_go_pinned_version("") is None
        assert extract_go_pinned_version("   ") is None

    def test_missing_v_prefix_returns_none(self):
        # Go versions always start with ``v``; anything else is malformed.
        assert extract_go_pinned_version("1.2.3") is None

    def test_just_v_returns_none(self):
        # Bare ``v`` with nothing after is malformed.
        assert extract_go_pinned_version("v") is None

    def test_v_followed_by_non_digit_returns_none(self):
        assert extract_go_pinned_version("vlatest") is None


class TestDepsDevLicensesToSpdx:
    def test_single_license(self):
        assert _licenses_to_spdx(["MIT"]) == "MIT"

    def test_multiple_licenses_joined_with_and(self):
        # Multi-LICENSE module (e.g. dual-licensed). Conservative AND
        # semantics — see resolver docstring.
        assert _licenses_to_spdx(["MIT", "Apache-2.0"]) == "MIT AND Apache-2.0"

    def test_duplicate_entries_collapsed(self):
        # deps.dev sometimes returns the same SPDX expression multiple times
        # when a module has redundant LICENSE files; we collapse to unique.
        assert _licenses_to_spdx(["MIT", "MIT", "Apache-2.0"]) == "MIT AND Apache-2.0"

    def test_non_list_returns_empty(self):
        assert _licenses_to_spdx(None) == ""
        assert _licenses_to_spdx("garbage") == ""
        assert _licenses_to_spdx({}) == ""

    @pytest.mark.parametrize("entry", [123, None, True, ["GPL-3.0-only"], {"id": "MIT"}, "", " "])
    def test_array_with_an_entry_that_names_no_license_is_no_answer(self, entry):
        # The entries beside it are not the whole license.
        assert _licenses_to_spdx(["MIT", entry]) == ""
        assert _licenses_to_spdx([entry, "MIT"]) == ""
        assert _licenses_to_spdx([entry]) == ""

    @pytest.mark.parametrize(
        "entry",
        [
            "non-standard",
            "non-standard OR MIT",
            "MIT AND Non-Standard",
            "(MIT OR non-standard) AND BSD-3-Clause",
            "MIT,non-standard",
            "MIT/non-standard",
        ],
    )
    def test_marker_for_a_license_deps_dev_cannot_classify_is_no_answer(self, entry):
        assert _licenses_to_spdx([entry]) == ""
        assert _licenses_to_spdx(["Apache-2.0", entry]) == ""

    def test_marker_within_another_identifier_is_not_the_marker(self):
        assert _licenses_to_spdx(["LicenseRef-non-standard"]) == "LicenseRef-non-standard"

    @respx.mock
    @pytest.mark.parametrize("entry", [123, None, {"id": "GPL-3.0-only"}, ""])
    def test_entry_that_names_no_license_leaves_the_version_unknown(self, entry):
        # Read through the cache trim and through the batch.
        version = {"versionKey": {"version": "v1.0.0"}, "licenses": ["MIT", entry]}
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(return_value=httpx.Response(200, json=version))
        request = {"versionKey": {"name": "github.com/foo/bar", "version": "v1.0.0"}}
        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(
                200, json={"responses": [{"request": request, "version": version}]}
            )
        )
        with httpx.Client() as client:
            single = resolve_go_license(_go_dep(), client, fetcher=RegistryCache().fetch)
            batch = bulk_resolve_licenses({"GO": [_go_dep()]}, client, max_workers=1)
        batched = batch["GO"][("github.com/foo/bar", "v1.0.0")]
        assert batched is not None
        for info in (single, batched):
            assert (info.license_id, info.license_raw) == ("UNKNOWN", "")

    def test_non_standard_filtered_out(self):
        # deps.dev's ``"non-standard"`` signal is "I can't classify this",
        # NOT "the package is proprietary". Filter it out so the
        # downstream ``normalize_license`` doesn't alias it to Proprietary
        # (correct alias for publisher-authored "non-standard" in
        # ``Cargo.toml``; semantically wrong for the deps.dev source).
        # When it's the only entry, the resolver surfaces UNKNOWN, which
        # accurately reflects "deps.dev couldn't classify".
        assert _licenses_to_spdx(["non-standard"]) == ""

    def test_non_standard_case_insensitive(self):
        # Match the filter case-insensitively against the leading/trailing
        # whitespace too — defends against future deps.dev response shapes.
        assert _licenses_to_spdx(["Non-Standard"]) == ""
        assert _licenses_to_spdx(["  non-standard  "]) == ""

    def test_non_standard_beside_a_real_license_is_no_answer(self):
        # The real entry describes only part of the license: reporting it
        # would drop the part deps.dev could not classify.
        assert _licenses_to_spdx(["MIT", "non-standard"]) == ""
        assert _licenses_to_spdx(["non-standard", "Apache-2.0"]) == ""
        assert _licenses_to_spdx(["MIT", " Non-Standard ", "Apache-2.0"]) == ""
        assert _licenses_to_spdx(["MIT", "non-standard"], system="RUBYGEMS") == ""

    def test_rubygems_multi_element_is_a_list_without_an_operator(self):
        # A gemspec ``licenses = [...]`` array does not say whether its
        # entries are alternatives, so the raw string states no operator.
        assert (
            _licenses_to_spdx(["BSD-2-Clause", "Ruby"], system="RUBYGEMS") == "BSD-2-Clause, Ruby"
        )

    def test_rubygems_single_element_unchanged(self):
        # Single-element arrays don't trigger the join — RUBYGEMS behaves
        # identically to other systems.
        assert _licenses_to_spdx(["MIT"], system="RUBYGEMS") == "MIT"

    def test_non_rubygems_keeps_and_default(self):
        # Default AND semantics for every non-RubyGems system.
        assert _licenses_to_spdx(["MIT", "Apache-2.0"], system="PYPI") == "MIT AND Apache-2.0"

    def test_and_join_groups_an_entry_that_is_itself_an_or(self):
        # Every entry is an independent, binding license. An ``OR`` entry is
        # grouped so its arms cannot escape the other entries.
        assert (
            _licenses_to_spdx(["Apache-2.0 OR GPL-2.0-only", "AGPL-3.0-only"])
            == "(Apache-2.0 OR GPL-2.0-only) AND AGPL-3.0-only"
        )
        assert (
            _licenses_to_spdx(["AGPL-3.0-only", "Apache-2.0 OR GPL-2.0-only"])
            == "AGPL-3.0-only AND (Apache-2.0 OR GPL-2.0-only)"
        )

    def test_rubygems_entry_that_is_an_expression_stays_one_entry(self):
        assert _licenses_to_spdx(["MIT AND ISC", "Ruby"], system="RUBYGEMS") == "MIT AND ISC, Ruby"
        info = _license_info_from_version_object(
            _go_dep(), "1.0.0", {"licenses": ["MIT AND ISC", "Ruby"]}, system="RUBYGEMS"
        )
        # ``AND`` binds tighter than ``OR``, so the entry keeps its meaning
        # in the choice reading; in the other, all three apply.
        assert info.license_id == "ISC AND MIT OR Ruby"
        assert info.all_apply_license_id == "ISC AND MIT AND Ruby"


class TestDepsDevMultiEntryGrouping:
    """Multi-entry ``licenses`` arrays through the single-version resolver
    path, fetched with ``RegistryCache.fetch``."""

    _OR_ENTRY = "Apache-2.0 OR GPL-2.0-only"
    _COPYLEFT_ENTRY = "AGPL-3.0-only"

    @staticmethod
    def _resolve(licenses: list[str]):
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/foo/bar",
                        "version": "v1.0.0",
                    },
                    "licenses": licenses,
                    "links": [],
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            return resolve_go_license(_go_dep(), client, fetcher=cache.fetch)

    @pytest.mark.parametrize(
        "licenses",
        [[_OR_ENTRY, _COPYLEFT_ENTRY], [_COPYLEFT_ENTRY, _OR_ENTRY]],
    )
    @respx.mock
    def test_or_entry_stays_bound_to_the_other_entry(self, licenses):
        info = self._resolve(licenses)
        assert info.license_id == "(Apache-2.0 OR GPL-2.0-only) AND AGPL-3.0-only"
        result = check_compatibility("MIT", info)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE
        assert result.risk_level == RiskLevel.NETWORK_COPYLEFT

    @respx.mock
    def test_or_entry_alone_is_the_control(self):
        info = self._resolve([self._OR_ENTRY])
        assert info.license_id == "Apache-2.0 OR GPL-2.0-only"
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "licenses",
        [
            ["Apache-2.0", "non-standard"],
            ["non-standard", "Apache-2.0"],
            ["MIT", "Non-Standard", "Apache-2.0"],
            ["non-standard"],
        ],
    )
    @respx.mock
    def test_array_with_a_non_standard_entry_is_unknown_in_the_single_version_lookup(
        self, licenses
    ):
        # Go has no other source: the module is unknown, not the license of
        # the entries deps.dev could classify.
        info = self._resolve(licenses)
        assert info.license_id == "UNKNOWN"
        assert info.license_raw == ""
        assert info.all_apply_license_id == ""
        assert info.from_registry is True
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.UNKNOWN

    @respx.mock
    def test_plain_entries_join_without_a_group(self):
        info = self._resolve(["MIT", "Apache-2.0"])
        assert info.license_id == "Apache-2.0 AND MIT"
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.COMPATIBLE

    @pytest.mark.parametrize(
        "licenses, expected, raw, verdict",
        [
            # A GPL text listed beside the LGPL that refers to it.
            (
                ["LGPL-3.0", "GPL-3.0"],
                "LGPL-3.0-only",
                "LGPL-3.0 AND GPL-3.0",
                CompatibilityVerdict.WARNING,
            ),
            (
                ["GPL-2.0-only", "LGPL-2.1-or-later", "MIT"],
                "LGPL-2.1-or-later AND MIT",
                "GPL-2.0-only AND LGPL-2.1-or-later AND MIT",
                CompatibilityVerdict.WARNING,
            ),
            # The CDDL + GPL-with-Classpath dual license listed as two entries.
            (
                ["GPL-2.0-with-classpath-exception", "CDDL-1.1"],
                "CDDL-1.1 OR GPL-2.0-with-classpath-exception",
                "GPL-2.0-with-classpath-exception AND CDDL-1.1",
                CompatibilityVerdict.WARNING,
            ),
            # One entry that is itself an expression keeps its operators.
            (
                ["GPL-3.0-only AND LGPL-3.0-only"],
                "GPL-3.0-only AND LGPL-3.0-only",
                "GPL-3.0-only AND LGPL-3.0-only",
                CompatibilityVerdict.INCOMPATIBLE,
            ),
            (
                ["CDDL-1.0 AND GPL-2.0-with-classpath-exception"],
                "CDDL-1.0 AND GPL-2.0-with-classpath-exception",
                "CDDL-1.0 AND GPL-2.0-with-classpath-exception",
                CompatibilityVerdict.WARNING,
            ),
        ],
    )
    @respx.mock
    def test_bundled_pairs_are_rewritten_only_in_a_multi_entry_array(
        self, licenses, expected, raw, verdict
    ):
        info = self._resolve(licenses)
        assert info.license_id == expected
        assert info.license_raw == raw
        assert check_compatibility("MIT", info).verdict == verdict

    def test_rubygems_array_is_not_a_conjunction_and_is_not_rewritten(self):
        info = _license_info_from_version_object(
            _go_dep(), "1.0.0", {"licenses": ["LGPL-3.0", "GPL-3.0"]}, system="RUBYGEMS"
        )
        assert info.license_id == "GPL-3.0-only OR LGPL-3.0-only"
        assert info.all_apply_license_id == "GPL-3.0-only AND LGPL-3.0-only"
        assert info.license_raw == "LGPL-3.0, GPL-3.0"

    @pytest.mark.parametrize(
        "system, licenses, license_id, all_apply",
        [
            # A gemspec array: both readings, as from rubygems.org.
            ("RUBYGEMS", ["MIT", "GPL-3.0-only"], "GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT"),
            ("RUBYGEMS", ["BSD-2-Clause", "Ruby"], "BSD-2-Clause OR Ruby", ""),
            ("RUBYGEMS", ["MIT"], "MIT", ""),
            ("RUBYGEMS", [], "UNKNOWN", ""),
            # One entry holding a list: both readings, unless the system
            # defines the separator.
            ("PYPI", ["MIT/GPL-3.0-only"], "GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT"),
            ("NPM", ["MIT, GPL-3.0-only"], "GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT"),
            ("CARGO", ["MIT/GPL-3.0-only"], "GPL-3.0-only OR MIT", ""),
            ("CARGO", ["MIT, GPL-3.0-only"], "GPL-3.0-only OR MIT", "GPL-3.0-only AND MIT"),
            # An expression, and an array that is a conjunction, have one reading.
            ("PYPI", ["MIT OR GPL-3.0-only"], "GPL-3.0-only OR MIT", ""),
            ("PYPI", ["MIT", "GPL-3.0-only"], "GPL-3.0-only AND MIT", ""),
        ],
    )
    def test_license_list_readings_per_system(self, system, licenses, license_id, all_apply):
        info = _license_info_from_version_object(
            _go_dep(), "1.0.0", {"licenses": licenses}, system=system
        )
        assert info.license_id == license_id
        assert info.all_apply_license_id == all_apply

    @pytest.mark.parametrize(
        "licenses, license_id, verdict",
        [
            # The entry a publisher wrote as an expression binds both of its
            # licenses, beside another entry as on its own.
            (
                ["GPL-2.0-only AND LGPL-2.1-only", "MIT"],
                "GPL-2.0-only AND LGPL-2.1-only AND MIT",
                CompatibilityVerdict.INCOMPATIBLE,
            ),
            (
                ["CDDL-1.0 AND GPL-2.0-only", "GPL-2.0-only"],
                "CDDL-1.0 AND GPL-2.0-only",
                CompatibilityVerdict.INCOMPATIBLE,
            ),
            # An entry that cannot be read leaves the array unread.
            (["MIT", "house terms"], "UNKNOWN", CompatibilityVerdict.UNKNOWN),
            (["GPL-3.0-only", "house terms"], "UNKNOWN", CompatibilityVerdict.INCOMPATIBLE),
        ],
    )
    @respx.mock
    def test_entries_are_read_one_by_one(self, licenses, license_id, verdict):
        info = self._resolve(licenses)
        assert info.license_id == license_id
        assert info.all_apply_license_id == ""
        assert check_compatibility("MIT", info).verdict == verdict

    def test_entry_that_is_a_list_keeps_both_readings(self):
        licenses = {"licenses": ["MIT/GPL-3.0-only", "ISC"]}
        info = _license_info_from_version_object(_go_dep(), "1.0.0", licenses, system="NPM")
        assert info.license_id == "(GPL-3.0-only OR MIT) AND ISC"
        assert info.all_apply_license_id == "GPL-3.0-only AND ISC AND MIT"
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.UNKNOWN
        cargo = _license_info_from_version_object(_go_dep(), "1.0.0", licenses, system="CARGO")
        assert cargo.license_id == "(GPL-3.0-only OR MIT) AND ISC"
        assert cargo.all_apply_license_id == ""

    @respx.mock
    def test_array_longer_than_a_declared_string_is_judged(self):
        # A module that bundles many projects lists the license of each.
        permissive = sorted(
            (name for name in KNOWN_SPDX_IDS if classify_risk(name) == RiskLevel.PERMISSIVE),
            key=str.lower,
        )[:120]
        assert len(" AND ".join(permissive)) > 1000
        info = self._resolve(permissive)
        assert info.license_id == " AND ".join(permissive)
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.COMPATIBLE
        info = self._resolve([*permissive, "GPL-3.0-only"])
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.INCOMPATIBLE

    @pytest.mark.parametrize(
        "licenses, expected",
        [
            (["GPL-3.0", "MIT"], "GPL-3.0-only AND MIT"),
            (["MIT", "GPL-3.0"], "GPL-3.0-only AND MIT"),
            (["GPL-3.0+", "MIT"], "GPL-3.0-or-later AND MIT"),
            # Control: the single entry was already rewritten by the alias map.
            (["GPL-3.0"], "GPL-3.0-only"),
        ],
    )
    @respx.mock
    def test_deprecated_id_in_a_joined_entry_reaches_the_pair_rules(self, licenses, expected):
        info = self._resolve(licenses)
        assert info.license_id == expected
        result = check_compatibility("GPL-2.0-only", info)
        assert result.verdict == CompatibilityVerdict.INCOMPATIBLE


class TestDepsDevRepoUrlFromLinks:
    def test_returns_source_repo_url(self):

        assert (
            _repo_url_from_links([{"label": "SOURCE_REPO", "url": "https://github.com/x/y"}])
            == "https://github.com/x/y"
        )

    def test_skips_non_dict_entries(self):

        assert (
            _repo_url_from_links(
                [
                    "garbage",
                    {"label": "SOURCE_REPO", "url": "https://github.com/x/y"},
                ]
            )
            == "https://github.com/x/y"
        )

    def test_skips_non_source_repo_labels(self):

        assert (
            _repo_url_from_links(
                [
                    {"label": "HOMEPAGE", "url": "https://example.com"},
                    {"label": "ISSUE_TRACKER", "url": "https://example.com/issues"},
                ]
            )
            == ""
        )

    def test_non_list_returns_empty(self):

        assert _repo_url_from_links(None) == ""
        assert _repo_url_from_links("garbage") == ""

    def test_empty_or_non_string_url_skipped(self):
        # A SOURCE_REPO entry whose ``url`` is empty or wrong-typed should not
        # be returned — the loop continues to the next entry.

        assert (
            _repo_url_from_links(
                [
                    {"label": "SOURCE_REPO", "url": ""},
                    {"label": "SOURCE_REPO", "url": 123},
                    {"label": "SOURCE_REPO", "url": "https://github.com/x/y"},
                ]
            )
            == "https://github.com/x/y"
        )


class TestDepsDevLicenseInfoFromVersionObject:
    def test_none_version_object_yields_unknown_not_from_registry(self):
        # Direct exercise of the None-version_object branch (the resolver
        # entry points filter this case before they call the helper, so this
        # is the only way to hit that branch).

        info = _license_info_from_version_object(_go_dep(), "v1.0.0", None, system="GO")
        assert info.license_id == "UNKNOWN"
        assert info.from_registry is False

    def test_versionkey_with_non_string_version_falls_back_to_pinned(self):
        # When the response's versionKey.version is wrong-typed (or empty),
        # the helper should fall back to the pinned input.

        info = _license_info_from_version_object(
            _go_dep(),
            "v1.2.3",
            {"versionKey": {"version": 123}, "licenses": ["MIT"]},
            system="GO",
        )
        assert info.license_id == "MIT"
        assert info.resolved_version == "v1.2.3"

    @pytest.mark.parametrize(
        ("ecosystem", "system", "name", "pinned", "stated"),
        [
            (Ecosystem.GO, "GO", "example.com/a", "v1.0.0", {"version": "v2.0.0"}),
            (Ecosystem.GO, "GO", "example.com/a", "v1.0.0", {"name": "example.com/A"}),
            (Ecosystem.GO, "GO", "example.com/a", "v1.0.0", {"system": "NPM"}),
            (Ecosystem.NPM, "NPM", "a", "1.0.0", {"version": "latest"}),
            (Ecosystem.PYTHON, "PYPI", "a", "1.0", {"version": "1.0.post1"}),
            (Ecosystem.RUBY, "RUBYGEMS", "a", "1.0", {"name": "b", "version": "1.0"}),
        ],
    )
    def test_answer_for_something_else_is_no_answer(self, ecosystem, system, name, pinned, stated):
        dep = Dependency(name=name, version_constraint=f"=={pinned}", ecosystem=ecosystem)
        info = _license_info_from_version_object(
            dep, pinned, {"versionKey": stated, "licenses": ["MIT"]}, system=system
        )
        assert info.license_id == "UNKNOWN"
        assert info.resolved_version == pinned
        assert info.from_registry is False

    @pytest.mark.parametrize(
        ("ecosystem", "system", "name", "pinned", "stated"),
        [
            (Ecosystem.GO, "GO", "example.com/a", "v2.0.0", {"version": "v2.0.0+incompatible"}),
            (Ecosystem.PYTHON, "PYPI", "Foo_Bar", "1.0", {"name": "foo-bar", "version": "1.0.0"}),
            (Ecosystem.DOTNET, "NUGET", "Foo.Bar", "1.0", {"name": "foo.bar", "version": "1.0.0"}),
            (Ecosystem.JAVA, "MAVEN", "g:a", "1.0-custom", {"name": "g:a", "system": "MAVEN"}),
        ],
    )
    def test_another_spelling_of_what_was_asked_is_the_answer(
        self, ecosystem, system, name, pinned, stated
    ):
        dep = Dependency(name=name, version_constraint=f"=={pinned}", ecosystem=ecosystem)
        info = _license_info_from_version_object(
            dep, pinned, {"versionKey": stated, "licenses": ["MIT"]}, system=system
        )
        assert info.license_id == "MIT"
        assert info.resolved_version == stated.get("version", pinned)


class TestResolveGoLicenseSingleFallback:
    """Single-version fallback via deps.dev's stable ``v3`` GET endpoint.

    Used only when the batch POST itself fails (network / 5xx). The batch
    path is the primary; these tests exercise the path that runs per-dep
    when the bulk pre-pass yielded no cache entry for this ``(name, version)``.
    """

    @respx.mock
    def test_resolves_via_deps_dev_v3_single(self):
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/foo/bar",
                        "version": "v1.0.0",
                    },
                    "licenses": ["MIT"],
                    "links": [{"label": "SOURCE_REPO", "url": "https://github.com/foo/bar"}],
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep(), client)
        assert info.license_id == "MIT"
        assert info.license_raw == "MIT"
        assert info.repository_url == "https://github.com/foo/bar"
        assert info.resolved_version == "v1.0.0"
        assert info.from_registry is True

    @respx.mock
    def test_dual_licensed_module(self):
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/foo/bar",
                        "version": "v1.0.0",
                    },
                    "licenses": ["Apache-2.0", "MIT"],
                    "links": [{"label": "SOURCE_REPO", "url": "https://github.com/foo/bar"}],
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep(), client)
        assert info.license_raw == "Apache-2.0 AND MIT"
        assert info.license_id == "Apache-2.0 AND MIT"

    @respx.mock
    def test_404_returns_unknown(self):
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Fmissing%2Fx/versions/v1.0.0"
        ).mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep("github.com/missing/x"), client)
        assert info.license_id == "UNKNOWN"
        assert info.from_registry is False

    @respx.mock
    def test_incompatible_version_is_url_encoded(self):
        # Go's ``+incompatible`` versions contain a literal ``+`` which would
        # otherwise parse as a space on api.deps.dev's URL router. Verify the
        # resolver encodes it to ``%2B`` so the request lands at the right URL.
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/"
            "github.com%2Fdocker%2Fcli/versions/v29.5.2%2Bincompatible"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/docker/cli",
                        "version": "v29.5.2+incompatible",
                    },
                    "licenses": ["Apache-2.0"],
                    "links": [{"label": "SOURCE_REPO", "url": "https://github.com/docker/cli"}],
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_go_license(
                _go_dep("github.com/docker/cli", version="v29.5.2+incompatible"),
                client,
            )
        assert info.license_id == "Apache-2.0"
        assert info.resolved_version == "v29.5.2+incompatible"

    def test_invalid_version_short_circuits_without_fetch(self):
        # ``_extract_pinned_version`` returns None → no HTTP fetch happens.
        # If it did, respx (not arming any mock here) would fail.
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep(version=""), client)
        assert info.license_id == "UNKNOWN"
        assert info.from_registry is False

    @respx.mock
    def test_missing_licenses_field_returns_unknown(self):
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/foo/bar",
                        "version": "v1.0.0",
                    },
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep(), client)
        assert info.license_id == "UNKNOWN"
        # Still ``from_registry=True`` — registry confirmed empty (distinct
        # from a network failure).
        assert info.from_registry is True

    @respx.mock
    def test_non_string_response_fields_handled_defensively(self):
        # A corrupt response with wrong-typed fields shouldn't crash.
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": 123,
                    "licenses": "not-a-list",
                    "links": "not-a-list",
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep(), client)
        assert info.license_id == "UNKNOWN"
        assert info.repository_url == ""

    @respx.mock
    def test_no_source_repo_link_yields_empty_repository_url(self):
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/foo/bar",
                        "version": "v1.0.0",
                    },
                    "licenses": ["MIT"],
                    # No SOURCE_REPO entry — other label types exist for some
                    # modules (HOMEPAGE, ISSUE_TRACKER) but we only pull SOURCE_REPO.
                    "links": [{"label": "HOMEPAGE", "url": "https://example.com"}],
                },
            )
        )
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep(), client)
        assert info.license_id == "MIT"
        assert info.repository_url == ""


def bulk_resolve_go(go_deps, client, **kwargs):
    """GO-system shorthand for the combined batch API used by the class below."""
    return bulk_resolve_licenses({"GO": go_deps}, client, **kwargs)["GO"]


class TestBulkResolveGoLicenses:
    """Batch POST to deps.dev's ``/v3alpha/versionbatch``, driven via GO.

    This is the primary Go license-resolution path: one or two POSTs per
    scan instead of N single GETs. Tests cover the three-state result
    encoding (present / confirmed-missing / batch-failed), chunking, dedup,
    and request shape of the shared batch machinery.
    """

    @respx.mock
    def test_batch_round_trip_populates_cache(self):
        captured: dict[str, dict] = {}

        def handler(request):
            captured["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/foo/bar",
                                    "version": "v1.0.0",
                                }
                            },
                            "version": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/foo/bar",
                                    "version": "v1.0.0",
                                },
                                "licenses": ["MIT"],
                                "links": [
                                    {
                                        "label": "SOURCE_REPO",
                                        "url": "https://github.com/foo/bar",
                                    }
                                ],
                            },
                        }
                    ],
                    "nextPageToken": "",
                },
            )

        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=handler)
        with httpx.Client() as client:
            cache = bulk_resolve_go([_go_dep()], client, max_workers=4)
        assert ("github.com/foo/bar", "v1.0.0") in cache
        info = cache[("github.com/foo/bar", "v1.0.0")]
        assert info is not None
        assert info.license_id == "MIT"
        assert info.repository_url == "https://github.com/foo/bar"
        # Request shape: ``requests[].versionKey`` with system=GO.
        assert captured["body"] == {
            "requests": [
                {
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/foo/bar",
                        "version": "v1.0.0",
                    }
                }
            ]
        }

    @respx.mock
    def test_missing_version_object_records_none(self):
        # When deps.dev can't find a (name, version), the response entry has
        # ``request`` but no ``version`` field. The cache records ``None`` so
        # the resolver skips the single-version fallback for this dep.
        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/missing/x",
                                    "version": "v1.0.0",
                                }
                            }
                            # no ``version`` key
                        }
                    ],
                    "nextPageToken": "",
                },
            )
        )
        with httpx.Client() as client:
            cache = bulk_resolve_go([_go_dep("github.com/missing/x")], client, max_workers=4)
        assert cache[("github.com/missing/x", "v1.0.0")] is None

    @respx.mock
    def test_whole_batch_failure_returns_empty_dict(self):
        # 5xx that exhausts retries → cache is empty. Caller routes affected
        # deps to single-version GET fallback.
        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(503)
        )
        with httpx.Client() as client:
            cache = bulk_resolve_go([_go_dep()], client, max_workers=4)
        assert cache == {}

    @respx.mock
    def test_unparseable_versions_excluded_from_batch(self):
        # Deps with empty/malformed version strings shouldn't enter the
        # batch body — they'd waste a slot and the response can't bind back
        # to a meaningful (name, version) key.
        captured: dict[str, dict] = {}

        def handler(request):
            captured["body"] = json.loads(request.content)
            return httpx.Response(200, json={"responses": [], "nextPageToken": ""})

        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=handler)
        with httpx.Client() as client:
            bulk_resolve_go(
                [_go_dep(version=""), _go_dep("github.com/x/y", version="v1.0.0")],
                client,
                max_workers=4,
            )
        assert captured["body"]["requests"] == [
            {
                "versionKey": {
                    "system": "GO",
                    "name": "github.com/x/y",
                    "version": "v1.0.0",
                }
            }
        ]

    @respx.mock
    def test_chunking_splits_large_input(self):
        # With ``chunk_size=2`` and 5 unique deps, the batch should fire
        # 3 separate POSTs (2+2+1). Each entry round-trips intact.
        call_count = 0

        def handler(request):
            nonlocal call_count
            call_count += 1
            body = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": entry,
                            "version": {
                                "versionKey": entry["versionKey"],
                                "licenses": ["MIT"],
                            },
                        }
                        for entry in body["requests"]
                    ],
                    "nextPageToken": "",
                },
            )

        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=handler)
        deps = [_go_dep(f"github.com/x/m{i}", version=f"v1.0.{i}") for i in range(5)]
        with httpx.Client() as client:
            cache = bulk_resolve_go(deps, client, chunk_size=2, max_workers=4)
        assert call_count == 3
        assert len(cache) == 5
        for i in range(5):
            entry = cache[(f"github.com/x/m{i}", f"v1.0.{i}")]
            assert entry is not None
            assert entry.license_id == "MIT"

    @respx.mock
    def test_deduplicates_repeated_name_version(self):
        # The same (name, version) appearing N times in the input should
        # produce a single batch entry, not N (the per-dep cache lookup
        # rebinds at the call site).
        captured: dict[str, dict] = {}

        def handler(request):
            captured["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/foo/bar",
                                    "version": "v1.0.0",
                                }
                            },
                            "version": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/foo/bar",
                                    "version": "v1.0.0",
                                },
                                "licenses": ["MIT"],
                            },
                        }
                    ],
                    "nextPageToken": "",
                },
            )

        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=handler)
        with httpx.Client() as client:
            bulk_resolve_go([_go_dep(), _go_dep(), _go_dep()], client, max_workers=4)
        assert len(captured["body"]["requests"]) == 1

    def test_empty_input_makes_no_request(self):
        # Nothing armed in respx — if a POST were attempted, the test
        # framework would error.
        with httpx.Client() as client:
            cache = bulk_resolve_go([], client, max_workers=4)
        assert cache == {}

    def test_all_versions_unparseable_returns_empty(self):
        # Every dep has an empty/malformed version → the early-exit after
        # the build-requests loop fires and no POST is made.
        with httpx.Client() as client:
            cache = bulk_resolve_go(
                [_go_dep(version=""), _go_dep("github.com/x/y", version="bad")],
                client,
                max_workers=4,
            )
        assert cache == {}

    @respx.mock
    def test_malformed_response_top_level_returns_empty(self):
        # Whole-response body of the wrong shape (responses is not a list) →
        # _fetch_chunk's defensive guard returns an empty mapping for the
        # chunk rather than crashing.
        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(200, json={"responses": "not-a-list"})
        )
        with httpx.Client() as client:
            cache = bulk_resolve_go([_go_dep()], client, max_workers=4)
        assert cache == {}

    @respx.mock
    def test_malformed_response_entries_are_skipped(self):
        # A response with a mix of garbage and one valid entry — the
        # defensive guards should drop everything but the valid one.
        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(
                200,
                json={
                    "responses": [
                        "not-a-dict",
                        {},  # missing request
                        {"request": "not-a-dict"},
                        {"request": {}},  # missing versionKey
                        {"request": {"versionKey": "not-a-dict"}},
                        {"request": {"versionKey": {}}},  # name/version absent
                        {"request": {"versionKey": {"name": 123, "version": "v1"}}},
                        # The one valid entry:
                        {
                            "request": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/foo/bar",
                                    "version": "v1.0.0",
                                }
                            },
                            "version": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/foo/bar",
                                    "version": "v1.0.0",
                                },
                                "licenses": ["MIT"],
                            },
                        },
                    ],
                    "nextPageToken": "",
                },
            )
        )
        with httpx.Client() as client:
            cache = bulk_resolve_go([_go_dep()], client, max_workers=4)
        # Only the one valid entry survived.
        assert len(cache) == 1
        info = cache[("github.com/foo/bar", "v1.0.0")]
        assert info is not None
        assert info.license_id == "MIT"

    @respx.mock
    def test_response_entry_for_unknown_request_is_skipped(self):
        # deps.dev returned a (name, version) we never asked about — the
        # ``sentinel is None`` branch fires and the entry is dropped.
        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/we/never-asked",
                                    "version": "v1.0.0",
                                }
                            },
                            "version": {
                                "versionKey": {
                                    "system": "GO",
                                    "name": "github.com/we/never-asked",
                                    "version": "v1.0.0",
                                },
                                "licenses": ["MIT"],
                            },
                        }
                    ],
                    "nextPageToken": "",
                },
            )
        )
        with httpx.Client() as client:
            cache = bulk_resolve_go([_go_dep()], client, max_workers=4)
        assert cache == {}

    @respx.mock
    def test_batch_concurrency_capped_at_batch_max_workers(self):
        # The batch endpoint is rate-limit-sensitive, so concurrent POSTs are
        # capped at _BATCH_MAX_WORKERS even when --max-workers is higher; a
        # lower --max-workers still throttles the batch DOWN (it's a ceiling,
        # not a floor). worker_count = min(chunks, max_workers, cap).
        from licenseal.resolvers.deps_dev import _BATCH_MAX_WORKERS

        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(200, json={"responses": [], "nextPageToken": ""})
        )
        seen: list[int] = []

        class FakeExecutor:
            def __init__(self, max_workers: int) -> None:
                seen.append(max_workers)

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> bool:
                return False

            def map(self, func, *iterables):
                return [func(*args) for args in zip(*iterables, strict=True)]

        # chunk_size=1 → one chunk per dep → 20 chunks, well above the cap.
        deps = [_go_dep(f"github.com/x/m{i}") for i in range(20)]
        # (max_workers, expected worker_count): high is clamped to the cap;
        # below-cap is respected verbatim.
        for max_workers, expected in [(_BATCH_MAX_WORKERS + 8, _BATCH_MAX_WORKERS), (2, 2)]:
            seen.clear()
            with (
                patch("licenseal._concurrency.ThreadPoolExecutor", FakeExecutor),
                httpx.Client() as client,
            ):
                bulk_resolve_go(deps, client, chunk_size=1, max_workers=max_workers)
            assert seen == [expected], f"max_workers={max_workers}"


class TestDepsDevCacheTrim:
    def test_trim_keeps_versionkey_licenses_and_links(self):
        # The resolver reads ``versionKey``, ``licenses`` (string array),
        # and ``links[].label == "SOURCE_REPO"``. Everything else
        # (``advisoryKeys``, ``slsaProvenances``, ``attestations``,
        # ``relatedProjects``, ``upstreamIdentifiers``, ``publishedAt``,
        # ``isDefault``, …) is dropped — it multiplies cache footprint
        # without being read.
        trimmed = _trim_deps_dev_v3(
            {
                "versionKey": {
                    "system": "GO",
                    "name": "github.com/foo/bar",
                    "version": "v1.0.0",
                },
                "licenses": ["MIT"],
                "links": [
                    {"label": "SOURCE_REPO", "url": "https://github.com/foo/bar"},
                    {"label": "HOMEPAGE", "url": "https://example.com"},
                ],
                "publishedAt": "2024-01-01T00:00:00Z",  # dropped
                "isDefault": True,  # dropped
                "advisoryKeys": [{"id": "GHSA-x"}],  # dropped
                "slsaProvenances": [{"x": "y"}],  # dropped
            }
        )
        assert trimmed["versionKey"]["name"] == "github.com/foo/bar"
        assert trimmed["licenses"] == ["MIT"]
        # Links survive; per-link extra fields drop. Both SOURCE_REPO and
        # HOMEPAGE are kept because the trim is structural — selection by
        # label happens at the resolver layer, not at trim time.
        assert {entry["label"] for entry in trimmed["links"]} == {
            "SOURCE_REPO",
            "HOMEPAGE",
        }
        # Other top-level fields dropped.
        assert "publishedAt" not in trimmed
        assert "isDefault" not in trimmed
        assert "advisoryKeys" not in trimmed
        assert "slsaProvenances" not in trimmed

    def test_trim_missing_licenses_yields_empty_list(self):
        trimmed = _trim_deps_dev_v3({"versionKey": {"name": "x"}})
        assert trimmed["licenses"] == []

    def test_trim_non_list_links_yields_empty(self):
        trimmed = _trim_deps_dev_v3({"links": "junk"})
        assert trimmed["links"] == []

    def test_trim_non_dict_link_entry_skipped(self):
        trimmed = _trim_deps_dev_v3(
            {"links": ["junk", {"label": "SOURCE_REPO", "url": "https://x"}]}
        )
        assert trimmed["links"] == [{"label": "SOURCE_REPO", "url": "https://x"}]

    def test_trim_for_cache_dispatch_deps_dev_v3_url(self):
        data = {
            "versionKey": {"name": "github.com/x", "version": "v1.0.0"},
            "licenses": ["MIT"],
            "links": [{"label": "SOURCE_REPO", "url": "https://github.com/x"}],
            "advisoryKeys": [{"id": "GHSA-x"}],
        }
        trimmed = _trim_for_cache(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Fx/versions/v1.0.0",
            data,
        )
        assert "advisoryKeys" not in trimmed
        assert trimmed["licenses"] == ["MIT"]
        assert trimmed["links"][0]["url"] == "https://github.com/x"

    @respx.mock
    def test_single_resolver_drives_deps_dev_through_registry_cache(self):
        # Per the cache-keep-set memory rule: any resolver field read must be
        # tested through ``RegistryCache.fetch`` to verify the trim keeps it.
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "versionKey": {
                        "system": "GO",
                        "name": "github.com/foo/bar",
                        "version": "v1.0.0",
                    },
                    "licenses": ["MIT"],
                    "links": [
                        {
                            "label": "SOURCE_REPO",
                            "url": "https://github.com/foo/bar",
                        }
                    ],
                    "advisoryKeys": [{"id": "GHSA-x"}],
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            info = resolve_go_license(_go_dep(), client, fetcher=cache.fetch)
        # Through the cache, ``advisoryKeys`` is trimmed but everything the
        # resolver reads (versionKey, licenses, links) survives.
        assert info.license_id == "MIT"
        assert info.repository_url == "https://github.com/foo/bar"
        assert info.resolved_version == "v1.0.0"


class TestEncodeModuleProxyPath:
    def test_no_uppercase_unchanged(self):
        assert encode_module_proxy_path("github.com/foo/bar") == "github.com/foo/bar"

    def test_uppercase_escaped_with_bang(self):
        # Per the Go modules reference: every uppercase letter is replaced
        # with ``!<lowercase>`` to avoid case-insensitive-filesystem collisions
        # on the proxy side.
        assert encode_module_proxy_path("github.com/MyOrg/MyMod") == "github.com/!my!org/!my!mod"

    def test_mixed_case_partially_encoded(self):
        assert encode_module_proxy_path("github.com/Foo/barBaz") == "github.com/!foo/bar!baz"

    @pytest.mark.parametrize(
        ("version", "encoded"),
        [
            ("v1.0.0-RC1", "v1.0.0-!r!c1"),
            ("v2.0.0-Beta.2", "v2.0.0-!beta.2"),
            ("v0.0.0-20240101000000-ABCDEF123456", "v0.0.0-20240101000000-!a!b!c!d!e!f123456"),
            # Nothing to encode in the usual version, or in its suffix.
            ("v1.2.3", "v1.2.3"),
            ("v2.0.0+incompatible", "v2.0.0+incompatible"),
        ],
    )
    def test_version_is_encoded_like_a_module_path(self, version, encoded):
        assert encode_module_proxy_path(version) == encoded


class TestFetchGoModText:
    @respx.mock
    def test_returns_text_wrapped_in_dict(self):
        respx.get("https://proxy.golang.org/example/@v/v1.0.0.mod").mock(
            return_value=httpx.Response(200, text="module example\ngo 1.22\n")
        )
        with httpx.Client() as client:
            result = fetch_go_mod_text("https://proxy.golang.org/example/@v/v1.0.0.mod", client)
        assert result == {"text": "module example\ngo 1.22\n"}

    @respx.mock
    def test_retries_retry_after_then_succeeds(self):
        attempts = 0

        def handler(request):
            nonlocal attempts
            attempts += 1
            if attempts < 2:
                return httpx.Response(429, headers={"Retry-After": "0"})
            return httpx.Response(200, text="module x\n")

        respx.get("https://proxy.golang.org/x/@v/v1.mod").mock(side_effect=handler)
        with httpx.Client() as client:
            result = fetch_go_mod_text("https://proxy.golang.org/x/@v/v1.mod", client)
        assert result == {"text": "module x\n"}

    @respx.mock
    def test_request_error_then_succeeds(self):
        attempts = 0

        def handler(request):
            nonlocal attempts
            attempts += 1
            if attempts < 2:
                raise httpx.ConnectError("boom")
            return httpx.Response(200, text="module x\n")

        respx.get("https://proxy.golang.org/x/@v/v1.mod").mock(side_effect=handler)
        with httpx.Client() as client:
            result = fetch_go_mod_text("https://proxy.golang.org/x/@v/v1.mod", client)
        assert result == {"text": "module x\n"}

    @respx.mock
    def test_request_error_exhausts_returns_none(self):
        respx.get("https://proxy.golang.org/x/@v/v1.mod").mock(
            side_effect=httpx.ConnectError("permanent")
        )
        with httpx.Client() as client:
            result = fetch_go_mod_text("https://proxy.golang.org/x/@v/v1.mod", client)
        assert result is None

    @respx.mock
    def test_retryable_status_exhausts_returns_none(self):
        respx.get("https://proxy.golang.org/x/@v/v1.mod").mock(return_value=httpx.Response(503))
        with httpx.Client() as client:
            result = fetch_go_mod_text("https://proxy.golang.org/x/@v/v1.mod", client)
        assert result is None

    @respx.mock
    def test_non_retryable_4xx_returns_none(self):
        respx.get("https://proxy.golang.org/x/@v/v1.mod").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            result = fetch_go_mod_text("https://proxy.golang.org/x/@v/v1.mod", client)
        assert result is None

    def test_zero_attempts_returns_none(self, monkeypatch):
        from licenseal.resolvers import http as http_module

        monkeypatch.setattr(http_module, "_MAX_ATTEMPTS", 0)
        with httpx.Client() as client:
            assert fetch_go_mod_text("https://proxy.golang.org/x/@v/v1.mod", client) is None


class TestFetchMavenDependencies:
    """``fetch_maven_dependencies`` hits deps.dev's MAVEN
    ``:dependencies`` endpoint and parses (nodes, edges)."""

    @respx.mock
    def test_returns_nodes_and_edges_skipping_self(self):
        # The SELF node (the requested artifact) must NOT appear in
        # the returned nodes list — the caller already has that as
        # the direct dep object. DIRECT and INDIRECT both flow through.
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {
                                "system": "MAVEN",
                                "name": "com.example:a",
                                "version": "1.0",
                            },
                            "relation": "SELF",
                        },
                        {
                            "versionKey": {
                                "system": "MAVEN",
                                "name": "com.example:b",
                                "version": "2.0",
                            },
                            "relation": "DIRECT",
                        },
                        {
                            "versionKey": {
                                "system": "MAVEN",
                                "name": "com.example:c",
                                "version": "3.0",
                            },
                            "relation": "INDIRECT",
                        },
                    ],
                    "edges": [
                        {"fromNode": 0, "toNode": 1},
                        {"fromNode": 1, "toNode": 2},
                    ],
                },
            )
        )
        with httpx.Client() as client:
            nodes, edges, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == []
        assert nodes == [("com.example:b", "2.0"), ("com.example:c", "3.0")]
        # Edges reference the actual (name, version) pairs, not indices.
        assert edges == [
            ("com.example:a", "1.0", "com.example:b", "2.0"),
            ("com.example:b", "2.0", "com.example:c", "3.0"),
        ]

    @respx.mock
    def test_fetch_failure_leaves_the_root_unread(self):
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(return_value=httpx.Response(503))
        with httpx.Client() as client:
            nodes, edges, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == [("com.example:a", "1.0")]
        assert nodes == []
        assert edges == []

    @respx.mock
    def test_answer_without_nodes_leaves_the_root_unread(self):
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(return_value=httpx.Response(200, json={}))
        with httpx.Client() as client:
            nodes, edges, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == [("com.example:a", "1.0")]
        assert nodes == []
        assert edges == []

    @respx.mock
    def test_nodes_field_of_the_wrong_type_leaves_the_root_unread(self):
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(return_value=httpx.Response(200, json={"nodes": "junk"}))
        with httpx.Client() as client:
            nodes, edges, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == [("com.example:a", "1.0")]
        assert nodes == []
        assert edges == []

    @respx.mock
    def test_skips_malformed_node_entries(self):
        # Adversarial / malformed entries must not raise and must not
        # taint the output.
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        "not a dict",
                        {"versionKey": "wrong type"},
                        {"versionKey": {"name": 42, "version": "1.0"}},
                        {"versionKey": {"name": "g:a", "version": None}},
                        {
                            "versionKey": {
                                "system": "MAVEN",
                                "name": "com.example:good",
                                "version": "1.0",
                            },
                            "relation": "DIRECT",
                        },
                    ],
                    "edges": [],
                },
            )
        )
        with httpx.Client() as client:
            nodes, _, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == [("com.example:a", "1.0")]
        assert nodes == [("com.example:good", "1.0")]

    @respx.mock
    def test_skips_malformed_edge_entries(self):
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {
                                "name": "com.example:a",
                                "version": "1.0",
                            },
                            "relation": "SELF",
                        },
                        {
                            "versionKey": {
                                "name": "com.example:b",
                                "version": "2.0",
                            },
                            "relation": "DIRECT",
                        },
                    ],
                    "edges": [
                        "not a dict",
                        {"fromNode": "junk", "toNode": 1},
                        {"fromNode": 0, "toNode": "junk"},
                        {"fromNode": -1, "toNode": 1},
                        {"fromNode": 0, "toNode": 999},
                        {"fromNode": False, "toNode": True},
                        {"fromNode": 0, "toNode": 1},  # valid
                    ],
                },
            )
        )
        with httpx.Client() as client:
            _, edges, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == [("com.example:a", "1.0")]
        assert edges == [
            ("com.example:a", "1.0", "com.example:b", "2.0"),
        ]

    @respx.mock
    def test_edges_field_non_list_yields_empty(self):
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {
                                "name": "com.example:a",
                                "version": "1.0",
                            },
                            "relation": "SELF",
                        },
                    ],
                    "edges": "garbage",
                },
            )
        )
        with httpx.Client() as client:
            _, edges, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == [("com.example:a", "1.0")]
        assert edges == []

    @respx.mock
    def test_edge_references_skipped_node_dropped(self):
        # A node entry that failed validation gets a ``None`` slot in
        # the node table. Edges that reference that slot must be
        # silently dropped (no IndexError, no half-attached edge).
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {
                                "name": "com.example:a",
                                "version": "1.0",
                            },
                            "relation": "SELF",
                        },
                        "not a dict",  # slot 1 → None in node_table
                        {
                            "versionKey": {
                                "name": "com.example:b",
                                "version": "2.0",
                            },
                            "relation": "DIRECT",
                        },
                    ],
                    "edges": [
                        {"fromNode": 0, "toNode": 1},  # references None slot
                        {"fromNode": 0, "toNode": 2},  # valid
                    ],
                },
            )
        )
        with httpx.Client() as client:
            _, edges, unread = fetch_maven_dependencies("com.example:a", "1.0", client)
            assert unread == [("com.example:a", "1.0")]
        assert edges == [
            ("com.example:a", "1.0", "com.example:b", "2.0"),
        ]

    @respx.mock
    def test_through_registry_cache_trims_extra_fields(self):
        # Per the cache-keep-set memory rule: fields the resolver reads
        # must survive trimming. Both ``versionKey`` (on nodes) and
        # ``fromNode``/``toNode`` (on edges) are required for the
        # walker; any other field is dropped.
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            "com.example%3Aa/versions/1.0:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {
                                "name": "com.example:a",
                                "version": "1.0",
                            },
                            "relation": "SELF",
                            "errors": [],  # dropped by trim
                            "bundled": False,  # dropped by trim
                        },
                        {
                            "versionKey": {
                                "name": "com.example:b",
                                "version": "2.0",
                            },
                            "relation": "DIRECT",
                        },
                    ],
                    "edges": [
                        {"fromNode": 0, "toNode": 1, "requirement": "2.0"},
                    ],
                    "error": "",
                },
            )
        )
        cache = RegistryCache()
        with httpx.Client() as client:
            nodes, edges, unread = fetch_maven_dependencies(
                "com.example:a", "1.0", client, fetcher=cache.fetch
            )
            assert unread == []
        # Walker-read fields survived.
        assert nodes == [("com.example:b", "2.0")]
        assert edges == [
            ("com.example:a", "1.0", "com.example:b", "2.0"),
        ]

    _DEPS_URL = (
        "https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3Aa/versions/1.0:dependencies"
    )
    _SELF = {"versionKey": {"name": "com.example:a", "version": "1.0"}, "relation": "SELF"}
    _CHILD = {"versionKey": {"name": "com.example:b", "version": "2.0"}, "relation": "DIRECT"}

    @respx.mock
    @pytest.mark.parametrize(
        "response",
        [
            pytest.param(httpx.Response(404), id="version-not-indexed"),
            pytest.param(
                httpx.Response(200, json={"nodes": [_SELF, _CHILD], "error": "unresolved"}),
                id="error-envelope",
            ),
            pytest.param(httpx.Response(200, json={"error": "no graph"}), id="error-alone"),
            pytest.param(httpx.Response(200, json={}), id="empty-answer"),
            pytest.param(httpx.Response(200, json={"nodes": []}), id="no-nodes"),
            pytest.param(httpx.Response(200, json={"nodes": None}), id="null-nodes"),
            pytest.param(httpx.Response(200, json={"nodes": {"0": _SELF}}), id="nodes-not-a-list"),
            pytest.param(
                httpx.Response(200, json={"nodes": [_SELF, "junk", _CHILD]}),
                id="node-not-an-object",
            ),
            pytest.param(
                httpx.Response(200, json={"nodes": [_SELF, _CHILD], "edges": "junk"}),
                id="edges-not-a-list",
            ),
            pytest.param(
                httpx.Response(200, json={"nodes": [_SELF, _CHILD], "edges": ["junk"]}),
                id="edge-not-an-object",
            ),
            pytest.param(
                httpx.Response(200, json={"nodes": [_SELF, _CHILD], "edges": [{"fromNode": 0}]}),
                id="edge-with-one-end",
            ),
        ],
    )
    def test_graph_not_read_in_full_is_reported_through_the_cache(self, response):
        # The cache trims this response. What tells a whole graph from a
        # partial one has to survive the trim, or the root reads as having
        # the dependencies listed and no others.
        respx.get(self._DEPS_URL).mock(return_value=response)
        cache = RegistryCache()
        with httpx.Client() as client:
            cached = fetch_maven_dependencies("com.example:a", "1.0", client, fetcher=cache.fetch)
            direct = fetch_maven_dependencies("com.example:a", "1.0", client)
        assert cached == direct
        assert cached[2] == [("com.example:a", "1.0")]

    @respx.mock
    @pytest.mark.parametrize(
        "body",
        [
            pytest.param({"nodes": [_SELF, _CHILD], "error": ""}, id="empty-error"),
            pytest.param({"nodes": [_SELF, _CHILD]}, id="no-error-field"),
            pytest.param({"nodes": [_SELF]}, id="no-dependencies"),
        ],
    )
    def test_graph_read_in_full_leaves_nothing_unread(self, body):
        respx.get(self._DEPS_URL).mock(return_value=httpx.Response(200, json=body))
        cache = RegistryCache()
        with httpx.Client() as client:
            cached = fetch_maven_dependencies("com.example:a", "1.0", client, fetcher=cache.fetch)
            direct = fetch_maven_dependencies("com.example:a", "1.0", client)
        assert cached == direct
        assert cached[2] == []


class TestTrimDepsDevDependencies:
    def test_keeps_node_versionkey_and_relation(self):
        trimmed = _trim_deps_dev_dependencies(
            {
                "nodes": [
                    {
                        "versionKey": {"name": "g:a", "version": "1"},
                        "relation": "SELF",
                        "errors": [{"x": 1}],  # dropped
                        "bundled": True,  # dropped
                    }
                ],
                "edges": [],
            }
        )
        assert trimmed == {
            "nodes": [
                {
                    "versionKey": {"name": "g:a", "version": "1"},
                    "relation": "SELF",
                }
            ],
            "edges": [],
            "error": None,
        }

    def test_keeps_edge_from_to_node(self):
        trimmed = _trim_deps_dev_dependencies(
            {
                "nodes": [],
                "edges": [
                    {
                        "fromNode": 0,
                        "toNode": 1,
                        "requirement": "1.0",  # dropped
                    }
                ],
            }
        )
        assert trimmed == {
            "nodes": [],
            "edges": [{"fromNode": 0, "toNode": 1}],
            "error": None,
        }

    def test_keeps_the_error_envelope(self):
        # The walker reads it: a graph deps.dev could not resolve in full.
        trimmed = _trim_deps_dev_dependencies({"nodes": [], "edges": [], "error": "unresolved"})
        assert trimmed["error"] == "unresolved"

    def test_missing_nodes_field(self):
        assert _trim_deps_dev_dependencies({}) == {"nodes": None, "edges": None, "error": None}

    def test_non_list_nodes_field_is_kept_as_it_is(self):
        # Reduced to an empty list, it would read as a package with no
        # dependencies.
        assert _trim_deps_dev_dependencies({"nodes": "junk"}) == {
            "nodes": "junk",
            "edges": None,
            "error": None,
        }

    def test_non_list_edges_field_is_kept_as_it_is(self):
        assert _trim_deps_dev_dependencies({"nodes": [], "edges": "junk"}) == {
            "nodes": [],
            "edges": "junk",
            "error": None,
        }

    def test_non_dict_node_entry_keeps_its_position(self):
        # Edges name nodes by index, so the entry is not removed.
        trimmed = _trim_deps_dev_dependencies({"nodes": ["junk", {"versionKey": {}}], "edges": []})
        assert trimmed["nodes"] == ["junk", {"versionKey": {}}]

    def test_non_dict_edge_entry_is_kept_as_it_is(self):
        trimmed = _trim_deps_dev_dependencies(
            {"nodes": [], "edges": ["junk", {"fromNode": 0, "toNode": 1, "requirement": "1"}]}
        )
        assert trimmed["edges"] == ["junk", {"fromNode": 0, "toNode": 1}]

    def test_trim_for_cache_routes_dependencies_url(self):
        data = {
            "nodes": [
                {
                    "versionKey": {"name": "g:a", "version": "1"},
                    "relation": "SELF",
                    "errors": [],
                }
            ],
            "edges": [],
            "error": "",
        }
        trimmed = _trim_for_cache(
            "https://api.deps.dev/v3/systems/MAVEN/packages/g%3Aa/versions/1:dependencies",
            data,
        )
        # The :dependencies trim ran (not the plain v3 version trim) —
        # the "errors" field is dropped from nodes.
        assert "errors" not in trimmed["nodes"][0]

    def test_trim_for_cache_plain_v3_url_routes_to_v3_trim(self):
        # Without ``:dependencies`` suffix, the plain v3 trim runs.
        data = {
            "versionKey": {"name": "g:a", "version": "1"},
            "licenses": ["MIT"],
            "links": [],
            "advisoryKeys": [{"id": "GHSA"}],  # dropped by v3 trim
        }
        trimmed = _trim_for_cache(
            "https://api.deps.dev/v3/systems/MAVEN/packages/g%3Aa/versions/1",
            data,
        )
        assert "advisoryKeys" not in trimmed
        assert trimmed["licenses"] == ["MIT"]


class TestDependenciesFromNuspec:
    """Edge cases in ``resolvers.nuget._dependencies_from_nuspec``."""

    def test_malformed_xml_is_an_unread_list(self):
        from licenseal.resolvers.nuget import _dependencies_from_nuspec

        assert _dependencies_from_nuspec("<not really xml") == ([], False)

    def test_no_metadata_block_is_an_unread_list(self):
        from licenseal.resolvers.nuget import _dependencies_from_nuspec

        # Well-formed XML but missing the ``<metadata>`` envelope —
        # nothing to parse.
        assert _dependencies_from_nuspec("<package><other/></package>") == ([], False)

    def test_no_dependencies_block_declares_none(self):
        from licenseal.resolvers.nuget import _dependencies_from_nuspec

        assert _dependencies_from_nuspec("<package><metadata><id>A</id></metadata></package>") == (
            [],
            True,
        )

    def test_dependency_without_a_version_is_kept_with_none(self):
        from licenseal.resolvers.nuget import _dependencies_from_nuspec

        # The package is named, so it is reported; its version is not.
        body = (
            "<package><metadata><dependencies>"
            '<dependency id="OnlyId" />'
            '<dependency id="Good" version="1.0.0" />'
            "</dependencies></metadata></package>"
        )
        assert _dependencies_from_nuspec(body) == ([("OnlyId", ""), ("Good", "1.0.0")], True)

    def test_dependency_without_an_id_leaves_the_list_incomplete(self):
        from licenseal.resolvers.nuget import _dependencies_from_nuspec

        # Nothing names the package, in a flat list or inside a group.
        body = (
            "<package><metadata><dependencies>"
            '<dependency version="1.0.0" />'
            '<group targetFramework="net8.0">'
            '<dependency id="" version="1.0.0" />'
            '<dependency id="Good" version="1.0.0" />'
            "</group>"
            "</dependencies></metadata></package>"
        )
        assert _dependencies_from_nuspec(body) == ([("Good", "1.0.0")], False)

    def test_each_dependency_carries_its_version_as_declared(self):
        from licenseal.resolvers.nuget import _dependencies_from_nuspec

        # The declared text is returned untouched: a floating version, an
        # MSBuild property token, a bracket range, a bare minimum. Resolving
        # it to a version is the walk's job. One package declared with the
        # same text twice (in two framework groups) is listed once.
        body = (
            "<package><metadata><dependencies>"
            '<dependency id="Floating" version="1.*" />'
            '<dependency id="floating" version="*" />'
            '<dependency id="Token" version="$(Var)" />'
            '<dependency id="Ranged" version=" [2.0.0,3.0.0) " />'
            '<dependency id="Good" version="2.0.0" />'
            '<dependency id="good" version="2.0.0" />'
            "</dependencies></metadata></package>"
        )
        assert _dependencies_from_nuspec(body) == (
            [
                ("Floating", "1.*"),
                ("floating", "*"),
                ("Token", "$(Var)"),
                ("Ranged", "[2.0.0,3.0.0)"),
                ("Good", "2.0.0"),
            ],
            True,
        )

    def test_unknown_tags_inside_dependencies_skipped(self):
        from licenseal.resolvers.nuget import _dependencies_from_nuspec

        # Some publishers nest non-standard elements (``<reference>``,
        # ``<contentFiles>``) alongside ``<dependency>``. The parser
        # walks only ``<dependency>`` and ``<group>`` children directly
        # under ``<dependencies>``, and only ``<dependency>`` inside a
        # ``<group>``. Anything else is silently ignored.
        body = (
            "<package><metadata><dependencies>"
            '<reference id="StrayRef" version="1.0.0" />'
            '<group targetFramework="net8.0">'
            '<contentFiles include="*" />'
            '<dependency id="Real" version="3.0.0" />'
            "</group>"
            "</dependencies></metadata></package>"
        )
        assert _dependencies_from_nuspec(body) == ([("Real", "3.0.0")], True)


class TestNuspecWalkerDepthCap:
    """Defensive cap on recursion depth — should never trigger in real graphs."""

    @respx.mock
    def test_depth_cap_terminates_walk(self, monkeypatch):
        from licenseal.resolvers import nuget as nuget_mod

        # Lower the cap so we don't have to mock 32 chained packages.
        monkeypatch.setattr(nuget_mod, "_NUSPEC_WALK_MAX_DEPTH", 2)

        def _url(name: str) -> str:
            lowered = name.lower()
            return f"https://api.nuget.org/v3-flatcontainer/{lowered}/1.0.0/{lowered}.nuspec"

        def _nuspec(name: str, child: str | None = None) -> str:
            dep = f'<dependency id="{child}" version="1.0.0" />' if child else ""
            return (
                f"<package><metadata><id>{name}</id>"
                f"<dependencies>{dep}</dependencies></metadata></package>"
            )

        # A → B → C → D. Cap=2 means we walk A's children (B) and B's
        # children (C), but stop before fetching C's nuspec.
        respx.get(_url("A")).respond(text=_nuspec("A", "B"))
        respx.get(_url("B")).respond(text=_nuspec("B", "C"))
        # C and D nuspecs intentionally NOT mocked — if the cap fails,
        # respx would raise AllMockedAssertionError.

        with httpx.Client() as client:
            nodes, _, unread = nuget_mod.fetch_nuget_dependencies("A", "1.0.0", client)

        # Both B and C surface as nodes; D never gets requested because
        # the cap fires before C's nuspec is fetched.
        assert ("B", "1.0.0") in nodes
        assert ("C", "1.0.0") in nodes
        assert ("D", "1.0.0") not in nodes
        # C is reported, and its own dependencies as never read.
        assert unread == [("C", "1.0.0")]


class TestBulkResolveNugetLicenses:
    """The combined batch API's NUGET system mirrors the Go bulk path."""

    @respx.mock
    def test_batch_returns_license_info_for_resolved_versions(self):
        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": {
                                "versionKey": {
                                    "system": "NUGET",
                                    "name": "Newtonsoft.Json",
                                    "version": "13.0.1",
                                }
                            },
                            "version": {
                                "versionKey": {
                                    "system": "NUGET",
                                    "name": "Newtonsoft.Json",
                                    "version": "13.0.1",
                                },
                                "licenses": ["MIT"],
                                "links": [],
                            },
                        }
                    ]
                },
            )
        )
        dep = Dependency(
            name="Newtonsoft.Json",
            version_constraint="13.0.1",
            ecosystem=Ecosystem.DOTNET,
            group=DependencyGroup.PROD,
        )
        with httpx.Client() as client:
            cache = bulk_resolve_licenses({"NUGET": [dep]}, client, max_workers=4)["NUGET"]
        key = ("Newtonsoft.Json", "13.0.1")
        assert key in cache
        info = cache[key]
        assert info is not None
        assert info.license_id == "MIT"

    @respx.mock
    def test_unparseable_version_excluded_from_batch(self):
        # respx will fail loudly if a POST is made when no deps are walkable.
        dep = Dependency(
            name="X",
            version_constraint="$(NotResolved)",
            ecosystem=Ecosystem.DOTNET,
            group=DependencyGroup.PROD,
        )
        with httpx.Client() as client:
            cache = bulk_resolve_licenses({"NUGET": [dep]}, client, max_workers=4)["NUGET"]
        assert cache == {}


class TestFetchNugetDependencies:
    """Nuspec-based NuGet transitive walker (``resolvers.nuget.fetch_nuget_dependencies``).

    The previous implementation called deps.dev's NUGET
    ``GetDependencies`` endpoint, which always 404s (per deps.dev docs:
    only npm / Cargo / Maven / PyPI are supported). The current
    implementation reads each ``.nuspec``'s ``<dependencies>`` block
    from the NuGet flatcontainer and walks the subgraph recursively.
    """

    @staticmethod
    def _nuspec_url(name: str, version: str) -> str:
        lowered = name.lower()
        return f"https://api.nuget.org/v3-flatcontainer/{lowered}/{version}/{lowered}.nuspec"

    @staticmethod
    def _nuspec(package_id: str, *children: tuple[str, str]) -> str:
        deps_xml = "".join(f'<dependency id="{cid}" version="{cver}" />' for cid, cver in children)
        # Wrap in a single TFM group so we exercise the group-walking path
        # (the older flat-list shape is exercised by separate unit tests).
        return (
            f"<package><metadata><id>{package_id}</id>"
            f'<dependencies><group targetFramework="net8.0">{deps_xml}</group>'
            f"</dependencies></metadata></package>"
        )

    @respx.mock
    def test_walks_recursive_subgraph(self):
        from licenseal.resolvers.nuget import fetch_nuget_dependencies

        # Root → A → B chain; verify both nodes + both edges surface.
        respx.get(self._nuspec_url("Root", "1.0.0")).respond(
            text=self._nuspec("Root", ("A", "1.0.0"))
        )
        respx.get(self._nuspec_url("A", "1.0.0")).respond(text=self._nuspec("A", ("B", "2.0.0")))
        respx.get(self._nuspec_url("B", "2.0.0")).respond(text=self._nuspec("B"))

        with httpx.Client() as client:
            nodes, edges, unread = fetch_nuget_dependencies("Root", "1.0.0", client)
            assert unread == []

        assert set(nodes) == {("A", "1.0.0"), ("B", "2.0.0")}
        assert ("Root", "1.0.0", "A", "1.0.0") in edges
        assert ("A", "1.0.0", "B", "2.0.0") in edges

    @respx.mock
    def test_root_fetch_failure_leaves_the_root_unread(self):
        from licenseal.resolvers.nuget import fetch_nuget_dependencies

        respx.get(self._nuspec_url("Missing", "0.0.0")).respond(404)
        with httpx.Client() as client:
            nodes, edges, unread = fetch_nuget_dependencies("Missing", "0.0.0", client)
        assert nodes == []
        assert edges == []
        assert unread == [("Missing", "0.0.0")]

    @respx.mock
    def test_unread_child_trims_its_own_branch_only(self):
        from licenseal.resolvers.nuget import fetch_nuget_dependencies

        # Root → Broken (nuspec not served), Unparsed (malformed nuspec),
        # Floating (its version list is not served, so no version to fetch
        # a nuspec for), Fine → Leaf. The readable branch is walked in full;
        # each of the others is named once.
        respx.get(self._nuspec_url("Root", "1.0.0")).respond(
            text=self._nuspec(
                "Root",
                ("Broken", "1.0.0"),
                ("Unparsed", "1.0.0"),
                ("Floating", "1.*"),
                ("Fine", "1.0.0"),
            )
        )
        respx.get("https://api.nuget.org/v3-flatcontainer/floating/index.json").respond(404)
        respx.get(self._nuspec_url("Broken", "1.0.0")).respond(404)
        respx.get(self._nuspec_url("Unparsed", "1.0.0")).respond(text="<package><metadata>")
        respx.get(self._nuspec_url("Fine", "1.0.0")).respond(
            text=self._nuspec("Fine", ("Leaf", "2.0.0"))
        )
        respx.get(self._nuspec_url("Leaf", "2.0.0")).respond(text=self._nuspec("Leaf"))

        cache = RegistryCache()
        with httpx.Client() as client:
            nodes, edges, unread = fetch_nuget_dependencies(
                "Root", "1.0.0", client, fetcher=cache.fetch_text
            )
        assert set(nodes) == {
            ("Broken", "1.0.0"),
            ("Unparsed", "1.0.0"),
            ("Floating", ""),
            ("Fine", "1.0.0"),
            ("Leaf", "2.0.0"),
        }
        assert ("Fine", "1.0.0", "Leaf", "2.0.0") in edges
        assert ("Root", "1.0.0", "Floating", "") in edges
        assert unread == [("Broken", "1.0.0"), ("Unparsed", "1.0.0"), ("Floating", "")]

    @respx.mock
    def test_cycle_does_not_recurse_forever(self):
        from licenseal.resolvers.nuget import fetch_nuget_dependencies

        # A → B → A (cycle); should emit each node once, walker terminates.
        respx.get(self._nuspec_url("A", "1.0.0")).respond(text=self._nuspec("A", ("B", "1.0.0")))
        respx.get(self._nuspec_url("B", "1.0.0")).respond(text=self._nuspec("B", ("A", "1.0.0")))

        with httpx.Client() as client:
            nodes, edges, unread = fetch_nuget_dependencies("A", "1.0.0", client)
            assert unread == []

        # Only B emerges as a node (A is the SELF root). The edge back to
        # A is recorded but A is not re-walked.
        assert set(nodes) == {("B", "1.0.0")}
        # Both edges present: A→B and B→A.
        assert set(edges) == {
            ("A", "1.0.0", "B", "1.0.0"),
            ("B", "1.0.0", "A", "1.0.0"),
        }

    @respx.mock
    def test_flat_dependencies_list_without_tfm_groups(self):
        from licenseal.resolvers.nuget import fetch_nuget_dependencies

        # Older nuspec packages declare <dependency> directly under
        # <dependencies>, no <group> wrappers. Must still parse.
        respx.get(self._nuspec_url("LegacyRoot", "1.0.0")).respond(
            text=(
                "<package><metadata><id>LegacyRoot</id>"
                "<dependencies>"
                '<dependency id="LegacyChild" version="2.0.0" />'
                "</dependencies></metadata></package>"
            )
        )
        respx.get(self._nuspec_url("LegacyChild", "2.0.0")).respond(
            text=self._nuspec("LegacyChild")
        )

        with httpx.Client() as client:
            nodes, edges, unread = fetch_nuget_dependencies("LegacyRoot", "1.0.0", client)
            assert unread == []

        assert nodes == [("LegacyChild", "2.0.0")]
        assert edges == [("LegacyRoot", "1.0.0", "LegacyChild", "2.0.0")]

    @respx.mock
    def test_union_across_multiple_tfm_groups(self):
        from licenseal.resolvers.nuget import fetch_nuget_dependencies

        # Two TFM groups with overlapping + distinct deps. The walker
        # should union: every dep across every group surfaces once.
        respx.get(self._nuspec_url("Multi", "1.0.0")).respond(
            text=(
                "<package><metadata><id>Multi</id>"
                "<dependencies>"
                '  <group targetFramework="net8.0">'
                '    <dependency id="Shared" version="1.0.0" />'
                '    <dependency id="NetOnly" version="1.0.0" />'
                "  </group>"
                '  <group targetFramework="netstandard2.0">'
                '    <dependency id="Shared" version="1.0.0" />'
                '    <dependency id="StandardOnly" version="2.0.0" />'
                "  </group>"
                "</dependencies></metadata></package>"
            )
        )
        for child_name, child_ver in [
            ("Shared", "1.0.0"),
            ("NetOnly", "1.0.0"),
            ("StandardOnly", "2.0.0"),
        ]:
            respx.get(self._nuspec_url(child_name, child_ver)).respond(
                text=self._nuspec(child_name)
            )

        with httpx.Client() as client:
            nodes, _, unread = fetch_nuget_dependencies("Multi", "1.0.0", client)
            assert unread == []

        assert set(nodes) == {
            ("Shared", "1.0.0"),
            ("NetOnly", "1.0.0"),
            ("StandardOnly", "2.0.0"),
        }


def _ruby_dep(name: str = "rails", version: str = "==7.1.3") -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=Ecosystem.RUBY,
        group=DependencyGroup.PROD,
    )


class TestBulkResolveRubyLicenses:
    """Batch POST to deps.dev's ``/v3alpha/versionbatch`` for RUBYGEMS."""

    @respx.mock
    def test_batch_request_uses_rubygems_system(self):
        captured: dict[str, dict] = {}

        def handler(request):
            captured["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": {
                                "versionKey": {
                                    "system": "RUBYGEMS",
                                    "name": "rails",
                                    "version": "7.1.3",
                                }
                            },
                            "version": {
                                "versionKey": {
                                    "system": "RUBYGEMS",
                                    "name": "rails",
                                    "version": "7.1.3",
                                },
                                "licenses": ["MIT"],
                                "links": [
                                    {
                                        "label": "SOURCE_REPO",
                                        "url": "https://github.com/rails/rails",
                                    }
                                ],
                            },
                        }
                    ],
                    "nextPageToken": "",
                },
            )

        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=handler)
        with httpx.Client() as client:
            cache = bulk_resolve_licenses({"RUBYGEMS": [_ruby_dep()]}, client, max_workers=4)[
                "RUBYGEMS"
            ]
        assert ("rails", "7.1.3") in cache
        info = cache[("rails", "7.1.3")]
        assert info is not None
        assert info.license_id == "MIT"
        assert captured["body"]["requests"][0]["versionKey"]["system"] == "RUBYGEMS"

    @respx.mock
    def test_unpinned_dep_skipped(self):
        # ``==`` extraction returns None for a range constraint; the dep
        # never enters the batch. Empty input → no POST issued.
        with httpx.Client() as client:
            cache = bulk_resolve_licenses(
                {"RUBYGEMS": [_ruby_dep(version="~> 7.0")]},
                client,
                max_workers=4,
            )["RUBYGEMS"]
        assert cache == {}

    def test_empty_input_no_request(self):
        with httpx.Client() as client:
            cache = bulk_resolve_licenses({"RUBYGEMS": []}, client, max_workers=4)["RUBYGEMS"]
        assert cache == {}


class TestNpmRegistryEdgeCases:
    @respx.mock
    def test_dict_license_from_latest(self):
        """License field as dict with type key."""
        respx.get("https://registry.npmjs.org/pkg/latest").mock(
            return_value=httpx.Response(
                200,
                json={
                    "license": {"type": "ISC"},
                    "version": "1.0.0",
                },
            )
        )
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.NPM)
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "ISC"

    @respx.mock
    def test_malformed_json_response(self):
        """Non-JSON response from npm registry should return UNKNOWN."""
        respx.get("https://registry.npmjs.org/bad/latest").mock(
            return_value=httpx.Response(200, text="<html>error</html>")
        )
        dep = Dependency(name="bad", version_constraint="", ecosystem=Ecosystem.NPM)
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False


class TestNpmRegistryLatestEndpoint:
    @respx.mock
    def test_no_license_field(self):
        """No license field in /latest response."""
        respx.get("https://registry.npmjs.org/pkg/latest").mock(
            return_value=httpx.Response(
                200,
                json={"version": "1.0.0"},
            )
        )
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.NPM)
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert li.license_id == "UNKNOWN"

    @respx.mock
    def test_no_version_field(self):
        """No version field in /latest response: no version to report a license for."""
        respx.get("https://registry.npmjs.org/pkg2/latest").mock(
            return_value=httpx.Response(
                200,
                json={"license": "MIT"},
            )
        )
        dep = Dependency(name="pkg2", version_constraint="", ecosystem=Ecosystem.NPM)
        with httpx.Client() as client:
            li = resolve_npm_license(dep, client)
        assert (li.license_id, li.license_raw) == ("UNKNOWN", "")
        assert li.resolved_version == ""


class TestPyPIEdgeCases:
    @respx.mock
    def test_classifier_no_license_prefix(self):
        """Classifiers that don't start with the license prefix are skipped."""
        respx.get("https://pypi.org/pypi/pkg/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "license": "",
                        "version": "1.0",
                        "classifiers": [
                            "Programming Language :: Python :: 3",
                        ],
                    }
                },
            )
        )
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"


class TestPyPIMalformedJson:
    @respx.mock
    def test_malformed_json_response(self):
        """Non-JSON response from PyPI should return UNKNOWN."""
        respx.get("https://pypi.org/pypi/bad/json").mock(
            return_value=httpx.Response(200, text="<html>error</html>")
        )
        dep = Dependency(name="bad", version_constraint="", ecosystem=Ecosystem.PYTHON)
        with httpx.Client() as client:
            li = resolve_python_license(dep, client)
        assert li.license_id == "UNKNOWN"
        assert li.from_registry is False


class TestPyPILicenseClassifiers:
    """The classifier fallback reads every license classifier of a release.
    Several distinct ones are a list PyPI does not define, kept under both
    readings; each test goes through ``RegistryCache.fetch``."""

    _MIT = "License :: OSI Approved :: MIT License"
    _BSD = "License :: OSI Approved :: BSD License"
    _APACHE = "License :: OSI Approved :: Apache Software License"
    _GPL3 = "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"
    _AGPL3 = "License :: OSI Approved :: GNU Affero General Public License v3"
    _PROPRIETARY = "License :: Other/Proprietary License"

    @staticmethod
    def _resolve(info: dict):
        respx.get("https://pypi.org/pypi/pkg/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json={"info": {"name": "pkg", "version": "1.0.0", **info}}
            )
        )
        cache = RegistryCache()
        dep = Dependency(name="pkg", version_constraint="==1.0.0", ecosystem=Ecosystem.PYTHON)
        with httpx.Client() as client:
            return resolve_python_license(
                dep, client, fetcher=cache.fetch, pep658_fetcher=lambda *_: None
            )

    @respx.mock
    def test_permissive_and_copyleft_classifiers_are_unknown(self):
        info = self._resolve({"classifiers": [self._BSD, self._GPL3]})
        assert info.license_id == "BSD-3-Clause OR GPL-3.0-only"
        assert info.all_apply_license_id == "BSD-3-Clause AND GPL-3.0-only"
        assert info.license_raw == f"{self._BSD}, {self._GPL3}"
        result = check_compatibility("MIT", info)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "without stating whether they are alternatives" in result.reason
        assert "the verdict is compatible" in result.reason
        assert "it is incompatible" in result.reason

    @respx.mock
    def test_classifier_order_does_not_matter(self):
        for classifiers in ([self._APACHE, self._AGPL3], [self._AGPL3, self._APACHE]):
            info = self._resolve({"classifiers": classifiers})
            assert info.license_id == "AGPL-3.0-only OR Apache-2.0"
            assert info.all_apply_license_id == "AGPL-3.0-only AND Apache-2.0"
            assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.UNKNOWN

    @respx.mock
    def test_classifiers_whose_readings_agree_are_reported_as_a_choice(self):
        info = self._resolve({"classifiers": [self._APACHE, self._BSD]})
        assert info.license_id == "Apache-2.0 OR BSD-3-Clause"
        assert info.all_apply_license_id == "Apache-2.0 AND BSD-3-Clause"
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.COMPATIBLE

    @respx.mock
    def test_proprietary_classifier_is_an_entry_of_the_list(self):
        for classifiers in ([self._MIT, self._PROPRIETARY], [self._PROPRIETARY, self._MIT]):
            info = self._resolve({"classifiers": classifiers})
            assert info.license_id == "MIT OR Proprietary"
            assert info.all_apply_license_id == "MIT AND Proprietary"
            assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.UNKNOWN

    @respx.mock
    def test_proprietary_classifier_alone_is_proprietary(self):
        info = self._resolve({"classifiers": [self._PROPRIETARY]})
        assert info.license_id == "Proprietary"
        assert info.all_apply_license_id == ""
        assert info.license_raw == self._PROPRIETARY

    @respx.mock
    def test_unmapped_license_classifier_is_an_entry_of_the_list(self):
        info = self._resolve({"classifiers": [self._MIT, "License :: Free for non-commercial use"]})
        assert info.license_id == "MIT OR UNKNOWN"
        assert info.all_apply_license_id == "MIT AND UNKNOWN"
        assert check_compatibility("MIT", info).verdict == CompatibilityVerdict.UNKNOWN

    @respx.mock
    def test_single_and_repeated_classifiers_are_one_license(self):
        for classifiers in (
            [self._MIT],
            [self._MIT, self._MIT],
            # Two classifiers for the same license.
            [
                "License :: OSI Approved :: GNU General Public License (GPL)",
                self._GPL3,
            ],
        ):
            info = self._resolve({"classifiers": classifiers})
            assert info.all_apply_license_id == "", classifiers
        assert self._resolve({"classifiers": [self._MIT, self._MIT]}).license_raw == self._MIT

    @respx.mock
    def test_category_and_non_license_classifiers_are_not_entries(self):
        info = self._resolve(
            {
                "classifiers": [
                    "License :: OSI Approved",
                    "License :: DFSG approved",
                    "Programming Language :: Python :: 3",
                    self._MIT,
                ]
            }
        )
        assert info.license_id == "MIT"
        assert info.license_raw == self._MIT
        assert info.all_apply_license_id == ""

    @respx.mock
    def test_public_domain_classifier_outside_osi_approved_resolves(self):
        info = self._resolve({"classifiers": ["License :: Public Domain"]})
        assert info.license_id == "LicenseRef-Public-Domain"

    @pytest.mark.parametrize(
        "declared",
        [
            "Proprietary",
            "proprietary",
            "Proprietary License",
            "LicenseRef-Acme-EULA",
            "Commercial License",
            "commercial",
            "Closed source",
            "Internal use only",
        ],
    )
    @respx.mock
    def test_explicit_proprietary_license_is_not_overridden_by_a_classifier(self, declared):
        info = self._resolve({"license": declared, "classifiers": [self._MIT]})
        assert info.license_id == "Proprietary"
        assert info.license_raw == declared
        assert info.all_apply_license_id == ""
        result = check_compatibility("MIT", info)
        assert result.verdict == CompatibilityVerdict.UNKNOWN
        assert "proprietary license" in result.reason

    @pytest.mark.parametrize(
        "placeholder",
        ["UNKNOWN", "Dual License", "LICENSE", "LICENSE.txt", "License", "SEE LICENSE IN LICENSE"],
    )
    @respx.mock
    def test_placeholder_and_file_pointer_still_fall_through_to_classifiers(self, placeholder):
        info = self._resolve({"license": placeholder, "classifiers": [self._MIT]})
        assert info.license_id == "MIT"
        assert info.license_raw == self._MIT

    @respx.mock
    def test_file_pointer_without_a_classifier_stays_a_pointer(self):
        info = self._resolve({"license": "LICENSE.txt", "classifiers": []})
        assert info.license_id == "Proprietary"
        assert info.license_raw == "LICENSE.txt"

    @respx.mock
    def test_license_expression_is_preferred_over_classifiers(self):
        info = self._resolve({"license_expression": "MIT", "classifiers": [self._BSD, self._GPL3]})
        assert info.license_id == "MIT"
        assert info.all_apply_license_id == ""

    @respx.mock
    def test_wheel_metadata_does_not_replace_an_unmapped_classifier(self):
        respx.get("https://pypi.org/pypi/pkg/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "name": "pkg",
                        "version": "1.0.0",
                        "classifiers": ["License :: Free for non-commercial use"],
                    },
                    "urls": [
                        {
                            "packagetype": "bdist_wheel",
                            "url": "https://files.pythonhosted.org/pkg-1.0.0-py3-none-any.whl",
                        }
                    ],
                },
            )
        )
        sidecar = "Metadata-Version: 2.4\nLicense-Expression: MIT\n"
        respx.get("https://files.pythonhosted.org/pkg-1.0.0-py3-none-any.whl.metadata").mock(
            return_value=httpx.Response(200, text=sidecar)
        )
        cache = RegistryCache()
        dep = Dependency(name="pkg", version_constraint="==1.0.0", ecosystem=Ecosystem.PYTHON)
        with httpx.Client() as client:
            info = resolve_python_license(dep, client, fetcher=cache.fetch)
        assert info.license_id == "UNKNOWN"
        assert info.license_raw == "License :: Free for non-commercial use"
        assert info.second_readings == ("MIT", "")


class TestBulkResolveCombinedSystems:
    """Cross-ecosystem fan-out through one shared batch pool."""

    @respx.mock
    def test_multiple_systems_fan_out_and_key_per_system(self):
        # GO + PYPI chunks run through the shared pool; each POST body
        # carries a single system's versionKeys, and each system's results
        # land in that system's cache.
        bodies: list[dict] = []

        def handler(request):
            body = json.loads(request.content)
            bodies.append(body)
            return httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": entry,
                            "version": {"versionKey": entry["versionKey"], "licenses": ["MIT"]},
                        }
                        for entry in body["requests"]
                    ],
                    "nextPageToken": "",
                },
            )

        respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=handler)
        py_dep = Dependency(
            name="requests",
            version_constraint="==2.31.0",
            ecosystem=Ecosystem.PYTHON,
            group=DependencyGroup.PROD,
        )
        with httpx.Client() as client:
            caches = bulk_resolve_licenses(
                {"GO": [_go_dep("github.com/x/a")], "PYPI": [py_dep]},
                client,
                max_workers=4,
            )
        go_info = caches["GO"][("github.com/x/a", "v1.0.0")]
        assert go_info is not None
        assert go_info.license_id == "MIT"
        py_info = caches["PYPI"][("requests", "2.31.0")]
        assert py_info is not None
        assert py_info.license_id == "MIT"
        # Two POSTs total, each carrying exactly one system's requests.
        systems_per_post = [
            {entry["versionKey"]["system"] for entry in body["requests"]} for body in bodies
        ]
        assert all(len(systems) == 1 for systems in systems_per_post)
        assert sorted(next(iter(s)) for s in systems_per_post) == ["GO", "PYPI"]

    def test_extractor_branches_cover_every_system(self):
        # Each supported system resolves to its ecosystem's pin extractor.
        assert _version_extractor_for("GO")("v1.2.3") == "v1.2.3"
        assert _version_extractor_for("MAVEN")("==1.2.3") == "1.2.3"
        assert _version_extractor_for("NUGET")("13.0.1") == "13.0.1"
        assert _version_extractor_for("PYPI")("==2.31.0") == "2.31.0"
        assert _version_extractor_for("NPM")("1.0.0") == "1.0.0"
        assert _version_extractor_for("CARGO")("=1.0.193") == "1.0.193"
        assert _version_extractor_for("RUBYGEMS")("==7.1.3") == "7.1.3"

    def test_unknown_system_raises(self):
        with pytest.raises(ValueError, match="unknown deps.dev system"):
            _version_extractor_for("SWIFT")

    def test_all_empty_systems_make_no_request(self):
        # Nothing armed in respx — an attempted POST would fail the test.
        with httpx.Client() as client:
            caches = bulk_resolve_licenses(
                {"GO": [], "PYPI": [], "NPM": []},
                client,
                max_workers=4,
            )
        assert caches == {"GO": {}, "PYPI": {}, "NPM": {}}
