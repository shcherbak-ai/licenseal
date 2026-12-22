"""Registry responses and coordinates no resolver should have to trust.

A registry can answer HTTP 200 with a body whose fields have the wrong type,
and a manifest or a registry can name a dependency with characters no URL may
carry. Each case here must end in a result for that one dependency (UNKNOWN,
or whatever the well-formed fields still say), never in an exception. The
resolvers are driven through ``RegistryCache.fetch``, the production wiring.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator

import httpx
import pytest
import respx

from licenseal.models import Dependency, DependencyGroup, Ecosystem, LicenseInfo
from licenseal.resolvers.crates_io import fetch_rust_dependencies, resolve_rust_license
from licenseal.resolvers.deps_dev import (
    bulk_resolve_licenses,
    fetch_maven_dependencies,
    resolve_go_license,
)
from licenseal.resolvers.hex import fetch_hex_dependencies, resolve_hex_license
from licenseal.resolvers.http import RegistryCache, _trim_for_cache, fetch_registry_json
from licenseal.resolvers.maven_central import resolve_maven_central_license
from licenseal.resolvers.npm_registry import fetch_npm_dependencies, resolve_npm_license
from licenseal.resolvers.nuget import fetch_nuget_dependencies, resolve_nuget_license
from licenseal.resolvers.packagist import fetch_packagist_dependencies, resolve_php_license
from licenseal.resolvers.pypi import (
    _extract_pinned_version as extract_python_pinned_version,
)
from licenseal.resolvers.pypi import fetch_python_dependencies, resolve_python_license
from licenseal.resolvers.rubygems import fetch_rubygems_dependencies, resolve_ruby_license
from licenseal.resolvers.version_selection import select_python_version

_MIT_CLASSIFIER = "License :: OSI Approved :: MIT License"
# More digits than the interpreter converts between ``str`` and ``int``.
_OVERSIZED_NUMBER = "1" * 5000
# A marker nested deeper than the requirement parser can recurse.
_DEEP_MARKER = "(" * 5000 + 'os_name == "posix"' + ")" * 5000
_BACKSLASH = chr(92)
# A JSON value of every type but the one the field is documented to have.
_NOT_AN_OBJECT = [[], ["MIT"], "MIT", 5, True, None]
_NOT_A_STRING = [7, 1.5, ["1.0.0"], {"v": "1.0.0"}, True, None]


@pytest.fixture(scope="module")
def client():
    """One client for the module: building one per test dominates the runtime."""
    with httpx.Client() as shared:
        yield shared


def _dep(ecosystem: Ecosystem, name: str = "pkg-a", version: str = "") -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=ecosystem,
        group=DependencyGroup.PROD,
    )


def _json(url: str, payload: object) -> respx.Route:
    return respx.get(url).mock(return_value=httpx.Response(200, json=payload))


def _resolve(resolve, ecosystem: Ecosystem, client: httpx.Client, version: str = "") -> LicenseInfo:
    """Resolve ``pkg-a`` through a fresh per-scan cache."""
    return resolve(_dep(ecosystem, version=version), client, fetcher=RegistryCache().fetch)


def _resolve_python(client: httpx.Client, version: str = "") -> LicenseInfo:
    return _resolve(resolve_python_license, Ecosystem.PYTHON, client, version)


def _resolve_npm(client: httpx.Client, version: str = "") -> LicenseInfo:
    return _resolve(resolve_npm_license, Ecosystem.NPM, client, version)


def _resolve_rust(client: httpx.Client, version: str = "") -> LicenseInfo:
    return _resolve(resolve_rust_license, Ecosystem.RUST, client, version)


class TestPyPIFieldOfTheWrongType:
    @respx.mock
    @pytest.mark.parametrize(
        "info",
        [
            pytest.param({"license": {"text": "MIT"}}, id="license-object"),
            pytest.param({"license": 5}, id="license-number"),
            pytest.param({"license": ["MIT"]}, id="license-list"),
            pytest.param({"license": True}, id="license-boolean"),
            pytest.param({"license_expression": {"id": "MIT"}}, id="expression-object"),
            pytest.param({"license_expression": 5}, id="expression-number"),
            pytest.param({"license_expression": ["MIT"]}, id="expression-list"),
            pytest.param({"classifiers": 5}, id="classifiers-number"),
            pytest.param({"classifiers": True}, id="classifiers-boolean"),
            pytest.param({"classifiers": {"License :: X": 1}}, id="classifiers-object"),
            pytest.param({"classifiers": "License :: X"}, id="classifiers-string"),
            pytest.param({"classifiers": ["License :: X", 7]}, id="classifier-number"),
            pytest.param(
                {"license": {"a": 1}, "license_expression": 2, "classifiers": 3},
                id="every-license-field",
            ),
        ],
    )
    def test_license_field_of_the_wrong_type_is_not_read(self, client, info):
        _json("https://pypi.org/pypi/pkg-a/json", {"info": {"version": "1.0.0", **info}})
        result = _resolve_python(client)
        # The report shows what the first field holds.
        first = info.get("license_expression") or next(iter(info.values()))
        assert (result.license_id, result.license_raw) == ("UNKNOWN", repr(first))
        assert result.from_registry is True
        assert result.resolved_version == "1.0.0"

    @respx.mock
    @pytest.mark.parametrize(
        ("info", "license_id", "second"),
        [
            # A later field is a second source, never the license.
            pytest.param(
                {"license": {"text": "x"}, "classifiers": [_MIT_CLASSIFIER]},
                "UNKNOWN",
                "MIT",
                id="classifier-beside-a-malformed-license",
            ),
            pytest.param(
                {"license_expression": 5, "license": "Apache-2.0"},
                "UNKNOWN",
                "Apache-2.0",
                id="license-beside-a-malformed-expression",
            ),
            pytest.param(
                {"license_expression": [], "license": "Apache-2.0"},
                "UNKNOWN",
                "Apache-2.0",
                id="license-beside-an-empty-list",
            ),
            # The first field that says something is the license.
            pytest.param(
                {"classifiers": 5, "license_expression": "BSD-3-Clause"},
                "BSD-3-Clause",
                "",
                id="expression-beside-malformed-classifiers",
            ),
            # Not stated is not malformed.
            pytest.param(
                {"license_expression": None, "license": "", "classifiers": [_MIT_CLASSIFIER]},
                "MIT",
                "",
                id="classifier-beside-fields-not-stated",
            ),
        ],
    )
    def test_field_beside_a_malformed_one(self, client, info, license_id, second):
        _json("https://pypi.org/pypi/pkg-a/json", {"info": {"version": "1.0.0", **info}})
        result = _resolve_python(client)
        assert (result.license_id, result.second_readings) == (license_id, (second, ""))
        assert result.from_registry is True

    @respx.mock
    def test_nothing_is_borrowed_for_a_malformed_field(self, client):
        # The release does declare a license, so the latest one has no say.
        _json(
            "https://pypi.org/pypi/pkg-a/1.0.0/json",
            {"info": {"version": "1.0.0", "license_expression": ["GPL-3.0-only"]}},
        )
        _json("https://pypi.org/pypi/pkg-a/json", {"info": {"version": "2.0.0", "license": "MIT"}})
        result = _resolve_python(client, "==1.0.0")
        assert (result.license_id, result.second_readings) == ("UNKNOWN", ("", ""))
        assert result.license_estimated is False

    @respx.mock
    def test_value_shown_for_a_malformed_field_is_bounded(self, client):
        deep: list = ["x" * 100_000]
        for _ in range(500):
            deep = [deep, *range(50)]
        _json(
            "https://pypi.org/pypi/pkg-a/json",
            {"info": {"version": "1.0.0", "license_expression": deep}},
        )
        result = _resolve_python(client)
        assert result.license_id == "UNKNOWN"
        assert len(result.license_raw) < 1000

    @respx.mock
    @pytest.mark.parametrize("version", _NOT_A_STRING)
    def test_version_that_is_not_a_string_names_no_release(self, client, version):
        # A license without the release it is the license of says nothing.
        _json("https://pypi.org/pypi/pkg-a/json", {"info": {"version": version, "license": "MIT"}})
        result = _resolve_python(client)
        assert (result.license_id, result.license_raw) == ("UNKNOWN", "")
        assert result.resolved_version == ""

    @respx.mock
    @pytest.mark.parametrize("version", _NOT_A_STRING)
    def test_pinned_release_keeps_its_version_when_the_response_names_none(self, client, version):
        _json(
            "https://pypi.org/pypi/pkg-a/1.0.0/json",
            {"info": {"version": version, "license": "MIT"}},
        )
        result = _resolve_python(client, "==1.0.0")
        assert (result.license_id, result.resolved_version) == ("MIT", "1.0.0")

    @respx.mock
    @pytest.mark.parametrize("info", _NOT_AN_OBJECT)
    def test_info_that_is_not_an_object(self, client, info):
        # Fetched without the cache, whose trim would already have replaced
        # ``info``: the resolver has to hold on its own as well.
        _json("https://pypi.org/pypi/pkg-a/json", {"info": info})
        _json("https://pypi.org/pypi/pkg-a/1.0.0/json", {"info": info})
        unpinned = resolve_python_license(_dep(Ecosystem.PYTHON), client)
        pinned = resolve_python_license(_dep(Ecosystem.PYTHON, version="==1.0.0"), client)
        children = fetch_python_dependencies("pkg-a", "1.0.0", client, parent_depth=0)
        # Without a pin the response names no release at all.
        for result, version in ((unpinned, ""), (pinned, "1.0.0")):
            assert (result.license_id, result.resolved_version) == ("UNKNOWN", version)
            assert result.from_registry is bool(version)
        # No dependency list was read, with or without the cache in between.
        assert children == ([], False)
        cached = fetch_python_dependencies(
            "pkg-a", "1.0.0", client, parent_depth=0, fetcher=RegistryCache().fetch
        )
        assert cached == ([], False)

    @respx.mock
    @pytest.mark.parametrize(
        "wheel_url",
        [
            pytest.param("https://files.pythonhosted.org/pkg\x01a.whl", id="control-character"),
            pytest.param("https://files\uff0fpythonhosted.org/pkg_a.whl", id="unparseable-host"),
            pytest.param("https://xn--files-.example/pkg_a.whl", id="undecodable-host"),
            pytest.param("pkg_a.whl", id="relative"),
        ],
    )
    def test_wheel_link_that_is_not_a_url_is_a_failed_sidecar_lookup(self, client, wheel_url):
        _json(
            "https://pypi.org/pypi/pkg-a/json",
            {
                "info": {"version": "1.0.0"},
                "urls": [{"packagetype": "bdist_wheel", "url": wheel_url}],
            },
        )
        exact = respx.get(
            "https://api.deps.dev/v3/systems/PYPI/packages/pkg-a/versions/1.0.0"
        ).mock(return_value=httpx.Response(404))
        result = _resolve_python(client)
        assert result.license_id == "UNKNOWN"
        # What the wheel declares could not be read, so the release is looked
        # up once more, for that exact version; no sidecar request went out.
        assert result.from_registry is False
        assert respx.calls.call_count == 2
        assert exact.call_count == 1


class TestPyPIRequirementsAndVersionsNoParserAccepts:
    @respx.mock
    @pytest.mark.parametrize(
        "marker",
        [
            pytest.param(_DEEP_MARKER, id="nested-too-deeply"),
            # A quoted marker value is read as a Python string literal.
            pytest.param(f'platform_release == "C:{_BACKSLASH}Users"', id="invalid-escape"),
            pytest.param(f'os_name == "{_BACKSLASH}"', id="lone-backslash"),
            pytest.param('os_name == "po\x00six"', id="embedded-nul"),
        ],
    )
    def test_requirement_whose_marker_the_parser_cannot_read_is_an_unread_entry(
        self, client, marker
    ):
        _json(
            "https://pypi.org/pypi/pkg-a/1.0.0/json",
            {
                "info": {
                    "version": "1.0.0",
                    "requires_dist": ["first>=1", f"skipped; {marker}", "last"],
                }
            },
        )
        children, complete = fetch_python_dependencies(
            "pkg-a", "1.0.0", client, parent_depth=0, fetcher=RegistryCache().fetch
        )
        # The entries beside it are still read; the list is not complete.
        assert complete is False
        assert [child.name for child in children] == ["first", "last"]

    def test_oversized_version_is_not_a_pin(self):
        assert extract_python_pinned_version(f"=={_OVERSIZED_NUMBER}") is None
        assert extract_python_pinned_version(f"==1.{_OVERSIZED_NUMBER}") is None

    def test_oversized_published_version_is_passed_over(self):
        published = [_OVERSIZED_NUMBER, "1.0", f"2.{_OVERSIZED_NUMBER}", "2.0"]
        assert select_python_version(">=1", published) == "2.0"

    @pytest.mark.parametrize("operator", [">=", "==", "~=", "<", "!="])
    def test_oversized_version_in_the_constraint_selects_nothing(self, operator):
        assert select_python_version(f"{operator}{_OVERSIZED_NUMBER}.0", ["1.0", "2.0"]) is None

    def test_invalid_constraint_still_selects_nothing(self):
        assert select_python_version("not a specifier", ["1.0", "2.0"]) is None

    @respx.mock
    def test_oversized_pin_resolves_to_unknown(self, client):
        _json(
            "https://pypi.org/pypi/pkg-a/json",
            {"info": {"version": "2.0", "license": "MIT"}, "releases": {"1.0": [{}], "2.0": [{}]}},
        )
        result = _resolve_python(client, version=f"=={_OVERSIZED_NUMBER}")
        assert result.license_id == "UNKNOWN"
        assert result.from_registry is False

    @respx.mock
    def test_oversized_release_does_not_break_range_resolution(self, client):
        _json(
            "https://pypi.org/pypi/pkg-a/json",
            {"info": {"version": "1.0"}, "releases": {_OVERSIZED_NUMBER: [{}], "1.0": [{}]}},
        )
        _json(
            "https://pypi.org/pypi/pkg-a/1.0/json", {"info": {"version": "1.0", "license": "MIT"}}
        )
        result = _resolve_python(client, version=">=1")
        assert (result.license_id, result.resolved_version) == ("MIT", "1.0")

    @respx.mock
    def test_oversized_pin_is_left_out_of_the_batch(self, client):
        batch = respx.post("https://api.deps.dev/v3alpha/versionbatch")
        caches = bulk_resolve_licenses(
            {"PYPI": [_dep(Ecosystem.PYTHON, version=f"=={_OVERSIZED_NUMBER}")]},
            client,
            max_workers=4,
        )
        assert caches == {"PYPI": {}}
        assert batch.call_count == 0


class TestNpmFieldOfTheWrongType:
    @respx.mock
    @pytest.mark.parametrize(
        "license_value",
        [
            pytest.param({"type": 5}, id="type-number"),
            pytest.param({"type": None}, id="type-null"),
            pytest.param({"type": ["MIT"]}, id="type-list"),
            pytest.param({"type": {"id": "MIT"}}, id="type-object"),
            pytest.param({"type": True}, id="type-boolean"),
            pytest.param({}, id="object-without-type"),
            pytest.param(5, id="number"),
            pytest.param(["MIT"], id="list"),
            pytest.param(True, id="boolean"),
            pytest.param({"name": "MIT"}, id="object-with-a-name"),
        ],
    )
    def test_license_of_the_wrong_type_is_not_read(self, client, license_value):
        payload = {"version": "1.0.0", "license": license_value}
        _json("https://registry.npmjs.org/pkg-a/latest", payload)
        _json("https://registry.npmjs.org/pkg-a/1.0.0", payload)
        _json("https://registry.npmjs.org/pkg-a", {"versions": {"1.0.0": payload}})
        # Unpinned, pinned, and range specs read the license from three
        # different endpoints.
        for spec in ("", "1.0.0", "^1.0.0"):
            result = _resolve_npm(client, version=spec)
            assert (result.license_id, result.license_raw) == ("UNKNOWN", repr(license_value)), spec
            assert result.from_registry is True, spec
            assert result.resolved_version == "1.0.0", spec

    @respx.mock
    @pytest.mark.parametrize(
        ("license_value", "read"),
        [
            # Not stated: the older field is the license.
            (None, ("MIT", ("", ""))),
            ("", ("MIT", ("", ""))),
            ({"type": ""}, ("MIT", ("", ""))),
            # Stated in a form nobody can read: the older field is read beside it.
            ({"type": 5}, ("UNKNOWN", ("MIT", ""))),
            (["GPL-3.0-only"], ("UNKNOWN", ("MIT", ""))),
            (False, ("UNKNOWN", ("MIT", ""))),
        ],
    )
    def test_legacy_licenses_field_beside_a_license(self, client, license_value, read):
        _json(
            "https://registry.npmjs.org/pkg-a/latest",
            {"version": "1.0.0", "license": license_value, "licenses": [{"type": "MIT"}]},
        )
        result = _resolve_npm(client)
        assert (result.license_id, result.second_readings) == read

    @respx.mock
    def test_license_object_with_a_string_type_is_read(self, client):
        _json(
            "https://registry.npmjs.org/pkg-a/latest",
            {"version": "1.0.0", "license": {"type": "ISC", "url": "https://example.com"}},
        )
        assert _resolve_npm(client).license_id == "ISC"

    @respx.mock
    @pytest.mark.parametrize("version", _NOT_A_STRING)
    def test_version_that_is_not_a_string_names_no_release(self, client, version):
        # A license without the version it is the license of says nothing.
        _json("https://registry.npmjs.org/pkg-a/latest", {"version": version, "license": "MIT"})
        result = _resolve_npm(client)
        assert (result.license_id, result.license_raw) == ("UNKNOWN", "")
        assert result.resolved_version == ""

    @respx.mock
    @pytest.mark.parametrize("version", _NOT_A_STRING)
    @pytest.mark.parametrize("spec", ["1.0.0", "^1.0.0"])
    def test_release_keeps_its_version_when_its_document_names_none(self, client, spec, version):
        _json("https://registry.npmjs.org/pkg-a", {"versions": {"1.0.0": {}}})
        _json("https://registry.npmjs.org/pkg-a/1.0.0", {"version": version, "license": "MIT"})
        result = _resolve_npm(client, spec)
        assert (result.license_id, result.resolved_version) == ("MIT", "1.0.0")


class TestCratesIoFieldOfTheWrongType:
    @respx.mock
    @pytest.mark.parametrize("crate", _NOT_AN_OBJECT)
    def test_crate_that_is_not_an_object_leaves_the_version_unresolved(self, client, crate):
        _json("https://crates.io/api/v1/crates/pkg-a", {"crate": crate})
        result = _resolve_rust(client)
        assert result.license_id == "UNKNOWN"
        assert result.from_registry is False

    @respx.mock
    @pytest.mark.parametrize("field", _NOT_AN_OBJECT)
    def test_version_and_crate_that_are_not_objects_read_as_empty(self, client, field):
        _json("https://crates.io/api/v1/crates/pkg-a/1.0.0", {"version": field})
        _json("https://crates.io/api/v1/crates/pkg-a", {"crate": field})
        result = _resolve_rust(client, version="=1.0.0")
        assert (result.license_id, result.license_raw) == ("UNKNOWN", "")
        assert (result.repository_url, result.homepage_url) == ("", "")
        assert result.from_registry is True
        assert result.resolved_version == "1.0.0"

    @respx.mock
    def test_well_formed_response_is_unaffected(self, client):
        _json("https://crates.io/api/v1/crates/pkg-a/1.0.0", {"version": {"license": "MIT"}})
        _json(
            "https://crates.io/api/v1/crates/pkg-a",
            {"crate": {"repository": "https://example.com/pkg-a"}},
        )
        result = _resolve_rust(client, version="=1.0.0")
        assert result.license_id == "MIT"
        assert result.repository_url == "https://example.com/pkg-a"


def _packagist_require(requirements: dict) -> tuple[str, dict]:
    entry = {"version": "1.0.0", "require": requirements}
    return "https://repo.packagist.org/p2/vendor/pkg.json", {"packages": {"vendor/pkg": [entry]}}


def _rubygems_runtime(requirements: dict) -> tuple[str, dict]:
    runtime = [{"name": name, "requirements": spec} for name, spec in requirements.items()]
    url = "https://rubygems.org/api/v2/rubygems/pkg/versions/1.0.0.json"
    return url, {"number": "1.0.0", "dependencies": {"runtime": runtime}}


def _hex_requirements(requirements: dict) -> tuple[str, dict]:
    entries = {name: {"requirement": spec} for name, spec in requirements.items()}
    return "https://hex.pm/api/packages/pkg/releases/1.0.0", {"requirements": entries}


class TestRequirementThatIsNotAString:
    """What a package requires is then not known, which is not "any version".

    Any version is the latest release: a row chosen by nothing the package
    says, under a license that may not be the one in use. The entry gives no
    row, the list is incomplete, and the entries beside it are still read.
    """

    @respx.mock
    @pytest.mark.parametrize("cached", [True, False])
    @pytest.mark.parametrize("requirement", _NOT_A_STRING)
    @pytest.mark.parametrize(
        ("response", "fetch", "name"),
        [
            pytest.param(_packagist_require, fetch_packagist_dependencies, "vendor/pkg", id="php"),
            pytest.param(_rubygems_runtime, fetch_rubygems_dependencies, "pkg", id="ruby"),
            pytest.param(_hex_requirements, fetch_hex_dependencies, "pkg", id="hex"),
        ],
    )
    def test_entry_is_left_out_and_the_list_is_incomplete(
        self, client, response, fetch, name, requirement, cached
    ):
        url, payload = response({"vendor/broken": requirement, "vendor/read": ">= 1.0"})
        _json(url, payload)
        fetcher = RegistryCache().fetch if cached else fetch_registry_json
        children, complete = fetch(name, "1.0.0", client, parent_depth=0, fetcher=fetcher)
        assert [(child.name, child.version_constraint) for child in children] == [
            ("vendor/read", ">= 1.0")
        ]
        assert complete is False

    @respx.mock
    def test_gem_listed_again_with_a_requirement_is_read(self, client):
        url = "https://rubygems.org/api/v2/rubygems/pkg/versions/1.0.0.json"
        runtime = [{"name": "child", "requirements": 5}, {"name": "child", "requirements": "~> 1"}]
        _json(url, {"number": "1.0.0", "dependencies": {"runtime": runtime}})
        children, complete = fetch_rubygems_dependencies("pkg", "1.0.0", client, parent_depth=0)
        assert [(child.name, child.version_constraint) for child in children] == [("child", "~> 1")]
        assert complete is False


class TestLicenseArrayWithAnEntryThatIsNotAString:
    """The entry may be a license that applies too, so what is left of the
    array is not the license."""

    @respx.mock
    @pytest.mark.parametrize("entry", [5, True, ["MIT"], {"type": "GPL-3.0-only"}])
    def test_it_stays_in_the_license_as_unknown(self, client, entry):
        _json(
            "https://rubygems.org/api/v2/rubygems/pkg-a/versions/1.0.0.json",
            {"number": "1.0.0", "licenses": ["MIT", entry]},
        )
        _json(
            "https://hex.pm/api/packages/pkg-a",
            {"latest_stable_version": "1.0.0", "meta": {"licenses": ["MIT", entry]}},
        )
        for info in (
            _resolve(resolve_ruby_license, Ecosystem.RUBY, client, "==1.0.0"),
            _resolve(resolve_hex_license, Ecosystem.HEX, client, "==1.0.0"),
        ):
            assert info.license_id == "MIT OR UNKNOWN"
            assert info.all_apply_license_id == "MIT AND UNKNOWN"


_CONTROL_CHARACTER = "pkg\x01a"


def _with_one_wrong_value(document: object) -> Iterator[object]:
    """Copies of ``document``, each with one value in it replaced by one of another type."""
    for wrong in (None, True, 5, 1.5, "", "text", [], ["text"], [None], {}, {"a": 1}):
        if type(wrong) is not type(document) or not wrong:
            yield wrong
    items = (
        list(document.items())
        if isinstance(document, dict)
        else list(enumerate(document))
        if isinstance(document, list)
        else []
    )
    for key, value in items:
        for replaced in _with_one_wrong_value(value):
            changed = copy.copy(document)
            changed[key] = replaced
            yield changed


class TestTrimOfAWrongValue:
    """The cache trims a response before anything has read it. No value in one
    may raise there, whatever its type and wherever it is."""

    _PACKAGE = {"version": "1.0.0", "license": "MIT", "dependencies": {"b": "1"}}
    _FILE = {"packagetype": "bdist_wheel", "url": "https://example.org/a.whl", "yanked": False}
    _RUNTIME = {"dependencies": {"runtime": [{"name": "b", "requirements": ">= 1"}]}}

    @pytest.mark.parametrize(
        ("url", "document"),
        [
            (
                "https://pypi.org/pypi/pkg-a/json",
                {
                    "info": {"version": "1.0.0", "classifiers": ["a"], "requires_dist": ["b"]},
                    "releases": {"1.0.0": [_FILE]},
                    "urls": [_FILE],
                },
            ),
            (
                "https://registry.npmjs.org/pkg-a",
                {"versions": {"1.0.0": _PACKAGE}, "dist-tags": {"latest": "1.0.0"}},
            ),
            ("https://registry.npmjs.org/pkg-a/1.0.0", _PACKAGE | {"versions": {"a": "b"}}),
            (
                "https://crates.io/api/v1/crates/pkg-a",
                {"crate": {"newest_version": "1.0.0"}, "versions": [{"num": "1.0.0"}]},
            ),
            (
                "https://api.deps.dev/v3/systems/MAVEN/packages/a%3Ab/versions/1:dependencies",
                {
                    "nodes": [{"versionKey": {"name": "a:b", "version": "1"}, "relation": "SELF"}],
                    "edges": [{"fromNode": 0, "toNode": 0}],
                    "error": "",
                },
            ),
            (
                "https://api.deps.dev/v3/systems/GO/packages/a/versions/v1.0.0",
                {
                    "versionKey": {"version": "v1.0.0"},
                    "licenses": ["MIT"],
                    "links": [{"label": "SOURCE_REPO", "url": "https://example.org"}],
                },
            ),
            (
                "https://repo.packagist.org/p2/a/b.json",
                {"packages": {"a/b": [{"version": "1", "require": {}}]}, "minified": "composer"},
            ),
            ("https://rubygems.org/api/v2/rubygems/a/versions/1.json", _RUNTIME),
            ("https://rubygems.org/api/v1/gems/a.json", _RUNTIME),
            (
                "https://hex.pm/api/packages/a",
                {
                    "meta": {"licenses": ["MIT"], "links": {}},
                    "releases": [{"version": "1", "inserted_at": "2024-01-01"}],
                },
            ),
            (
                "https://hex.pm/api/packages/a/releases/1.0.0",
                {"requirements": {"b": {"requirement": "~> 1.0", "optional": False}}},
            ),
        ],
        ids=lambda value: value if isinstance(value, str) else "",
    )
    def test_json_document(self, url, document):
        for changed in _with_one_wrong_value(document):
            # The JSON fetchers return an object or nothing.
            if isinstance(changed, dict):
                assert isinstance(_trim_for_cache(url, changed), dict)

    def test_gem_version_number_that_is_not_a_string_is_not_written_back(self):
        # A nested value the parser still takes can be too deep to write.
        text = '[{"number": [[[]]]}, {"number": "1.0.0", "summary": "a"}]'
        trimmed = _trim_for_cache("https://rubygems.org/api/v1/versions/a.json", {"text": text})
        assert trimmed == {"text": '[{}, {"number": "1.0.0"}]'}

    @pytest.mark.parametrize(
        "url",
        [
            "https://repo.maven.apache.org/maven2/g/a/1.0/a-1.0.pom",
            "https://repo.maven.apache.org/maven2/g/a/maven-metadata.xml",
            "https://api.nuget.org/v3-flatcontainer/a/1.0/a.nuspec",
            "https://rubygems.org/api/v1/versions/a.json",
        ],
    )
    @pytest.mark.parametrize(
        "text",
        [
            None,
            5,
            "",
            "text",
            "\x00",
            "\ud800",
            "<a>\ud800</a>",
            "<a",
            "<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;</a>",
            "[]",
            "null",
            "[5, null, [], {}]",
            '[{"number": 5}, {"number": ["1.0.0"]}, {"number": null}]',
            '[{"number": "\\ud800"}]',
        ],
    )
    def test_text_document(self, url, text):
        assert isinstance(_trim_for_cache(url, {"text": text}), dict)


class TestCoordinateWithAControlCharacter:
    """A name or version with an ASCII control character, which no URL may
    carry as it is. It is percent-encoded like any other character, so the
    request is well-formed and the registry answers that it has no such
    package. The identity stays exactly as declared; the lookup fails for that
    dependency alone.
    """

    @respx.mock
    @pytest.mark.parametrize(
        ("ecosystem", "resolve", "name", "version"),
        [
            pytest.param(
                Ecosystem.PYTHON, resolve_python_license, _CONTROL_CHARACTER, "", id="python"
            ),
            pytest.param(Ecosystem.NPM, resolve_npm_license, _CONTROL_CHARACTER, "", id="npm"),
            pytest.param(
                Ecosystem.NPM, resolve_npm_license, _CONTROL_CHARACTER, "^1.0", id="npm-range"
            ),
            pytest.param(Ecosystem.RUST, resolve_rust_license, _CONTROL_CHARACTER, "", id="rust"),
            pytest.param(
                Ecosystem.PHP, resolve_php_license, f"vendor/{_CONTROL_CHARACTER}", "", id="php"
            ),
            pytest.param(Ecosystem.RUBY, resolve_ruby_license, _CONTROL_CHARACTER, "", id="ruby"),
            pytest.param(
                Ecosystem.RUBY, resolve_ruby_license, _CONTROL_CHARACTER, "==1.0", id="ruby-pin"
            ),
            pytest.param(Ecosystem.RUBY, resolve_ruby_license, "pkg-a", "==1.0\x01", id="ruby-ver"),
            pytest.param(Ecosystem.HEX, resolve_hex_license, _CONTROL_CHARACTER, "==1.0", id="hex"),
            # Pinned: the registry misses, then the fallback endpoint does.
            pytest.param(
                Ecosystem.PYTHON,
                resolve_python_license,
                _CONTROL_CHARACTER,
                "==1.0.0",
                id="python-pin",
            ),
            pytest.param(
                Ecosystem.NPM, resolve_npm_license, _CONTROL_CHARACTER, "1.0.0", id="npm-pin"
            ),
            pytest.param(
                Ecosystem.RUST, resolve_rust_license, _CONTROL_CHARACTER, "=1.0.0", id="rust-pin"
            ),
            pytest.param(Ecosystem.GO, resolve_go_license, _CONTROL_CHARACTER, "v1.0.0", id="go"),
        ],
    )
    def test_lookup_is_a_plain_miss(self, client, ecosystem, resolve, name, version):
        misses = respx.get(url__regex=r"^https://.*$").mock(return_value=httpx.Response(404))
        dep = _dep(ecosystem, name=name, version=version)
        result = resolve(dep, client, fetcher=RegistryCache().fetch)
        assert result.license_id == "UNKNOWN"
        assert result.from_registry is False
        assert result.dependency is dep
        assert misses.call_count >= 1
        assert all(b"%01" in call.request.url.raw_path for call in misses.calls)

    @respx.mock
    @pytest.mark.parametrize(
        ("ecosystem", "resolve", "name"),
        [
            pytest.param(
                Ecosystem.JAVA, resolve_maven_central_license, "com.example:pkg\x01a", id="java"
            ),
            pytest.param(Ecosystem.DOTNET, resolve_nuget_license, _CONTROL_CHARACTER, id="dotnet"),
        ],
    )
    def test_lookup_through_the_text_fetcher_is_a_plain_miss(
        self, client, ecosystem, resolve, name
    ):
        misses = respx.get(url__regex=r"^https://.*$").mock(return_value=httpx.Response(404))
        dep = _dep(ecosystem, name=name, version="1.0.0")
        cache = RegistryCache()
        result = resolve(dep, client, fetcher=cache.fetch_text, json_fetcher=cache.fetch)
        assert result.license_id == "UNKNOWN"
        assert result.from_registry is False
        assert result.dependency is dep
        assert misses.call_count >= 1
        assert all(b"%01" in call.request.url.raw_path for call in misses.calls)

    @respx.mock
    @pytest.mark.parametrize(
        ("fetch", "name", "version_is_in_the_url"),
        [
            pytest.param(fetch_python_dependencies, _CONTROL_CHARACTER, True, id="python"),
            pytest.param(fetch_npm_dependencies, _CONTROL_CHARACTER, True, id="npm"),
            pytest.param(fetch_rust_dependencies, _CONTROL_CHARACTER, True, id="rust"),
            pytest.param(
                fetch_packagist_dependencies, f"vendor/{_CONTROL_CHARACTER}", False, id="php"
            ),
            pytest.param(fetch_rubygems_dependencies, _CONTROL_CHARACTER, True, id="ruby"),
            pytest.param(fetch_hex_dependencies, _CONTROL_CHARACTER, True, id="hex"),
        ],
    )
    def test_dependency_walk_finds_no_children(self, client, fetch, name, version_is_in_the_url):
        misses = respx.get(url__regex=r"^https://.*$").mock(return_value=httpx.Response(404))
        cache = RegistryCache()
        assert fetch(name, "1.0.0", client, parent_depth=0, fetcher=cache.fetch) == ([], False)
        if version_is_in_the_url:
            assert fetch("pkg-a", "1.0\x01", client, parent_depth=0, fetcher=cache.fetch) == (
                [],
                False,
            )
        assert misses.call_count == (2 if version_is_in_the_url else 1)
        assert all(b"%01" in call.request.url.raw_path for call in misses.calls)


# Half of a UTF-16 pair on its own: what an unpaired ``\uD800``-style escape in
# a JSON manifest or registry response decodes to. It has no UTF-8 encoding.
_NO_ENCODING = "pkg\ud800a"


class TestCoordinateWithNoEncoding:
    """A name or version holding a lone surrogate. No request can carry it, so
    none is sent: the lookup fails for that dependency alone, and its identity
    stays exactly as declared.
    """

    @respx.mock
    @pytest.mark.parametrize(
        ("ecosystem", "resolve", "name", "version"),
        [
            pytest.param(Ecosystem.PYTHON, resolve_python_license, _NO_ENCODING, "", id="python"),
            pytest.param(Ecosystem.NPM, resolve_npm_license, _NO_ENCODING, "", id="npm"),
            pytest.param(Ecosystem.NPM, resolve_npm_license, _NO_ENCODING, "^1.0", id="npm-range"),
            pytest.param(Ecosystem.RUST, resolve_rust_license, _NO_ENCODING, "", id="rust"),
            pytest.param(
                Ecosystem.PHP, resolve_php_license, f"vendor/{_NO_ENCODING}", "", id="php"
            ),
            pytest.param(Ecosystem.RUBY, resolve_ruby_license, _NO_ENCODING, "", id="ruby"),
            pytest.param(
                Ecosystem.RUBY, resolve_ruby_license, _NO_ENCODING, "==1.0", id="ruby-pin"
            ),
            pytest.param(
                Ecosystem.RUBY, resolve_ruby_license, "pkg-a", "==1.0\ud800", id="ruby-ver"
            ),
            pytest.param(Ecosystem.HEX, resolve_hex_license, _NO_ENCODING, "==1.0", id="hex"),
            # Pinned: these end at the fallback endpoint whose URL is
            # percent-encoded, and there is nothing to percent-encode this to.
            pytest.param(
                Ecosystem.PYTHON, resolve_python_license, _NO_ENCODING, "==1.0.0", id="python-pin"
            ),
            pytest.param(Ecosystem.NPM, resolve_npm_license, _NO_ENCODING, "1.0.0", id="npm-pin"),
            pytest.param(
                Ecosystem.RUST, resolve_rust_license, _NO_ENCODING, "=1.0.0", id="rust-pin"
            ),
            pytest.param(Ecosystem.GO, resolve_go_license, _NO_ENCODING, "v1.0.0", id="go"),
            pytest.param(
                Ecosystem.GO, resolve_go_license, "example.com/mod", "v1.0\ud800", id="go-ver"
            ),
        ],
    )
    def test_lookup_fails_without_a_request(self, client, ecosystem, resolve, name, version):
        dep = _dep(ecosystem, name=name, version=version)
        result = resolve(dep, client, fetcher=RegistryCache().fetch)
        assert result.license_id == "UNKNOWN"
        assert result.from_registry is False
        assert result.dependency is dep
        assert respx.calls.call_count == 0

    @respx.mock
    @pytest.mark.parametrize(
        ("ecosystem", "resolve", "name"),
        [
            pytest.param(
                Ecosystem.JAVA,
                resolve_maven_central_license,
                "com.example:pkg\ud800a",
                id="java-artifact",
            ),
            pytest.param(
                Ecosystem.JAVA,
                resolve_maven_central_license,
                "com.exa\ud800mple:pkg-a",
                id="java-group",
            ),
            pytest.param(Ecosystem.DOTNET, resolve_nuget_license, _NO_ENCODING, id="dotnet"),
        ],
    )
    def test_resolver_that_percent_encodes_fails_without_a_request(
        self, client, ecosystem, resolve, name
    ):
        dep = _dep(ecosystem, name=name, version="1.0.0")
        cache = RegistryCache()
        result = resolve(dep, client, fetcher=cache.fetch_text, json_fetcher=cache.fetch)
        assert result.license_id == "UNKNOWN"
        assert result.from_registry is False
        assert result.dependency is dep
        assert respx.calls.call_count == 0
        assert (cache.fetches_attempted, cache.fetches_answered) == (0, 0)

    @respx.mock
    @pytest.mark.parametrize(
        ("fetch", "name", "version_is_in_the_url"),
        [
            pytest.param(fetch_python_dependencies, _NO_ENCODING, True, id="python"),
            pytest.param(fetch_npm_dependencies, _NO_ENCODING, True, id="npm"),
            pytest.param(fetch_rust_dependencies, _NO_ENCODING, True, id="rust"),
            pytest.param(fetch_packagist_dependencies, f"vendor/{_NO_ENCODING}", False, id="php"),
            pytest.param(fetch_rubygems_dependencies, _NO_ENCODING, True, id="ruby"),
            pytest.param(fetch_hex_dependencies, _NO_ENCODING, True, id="hex"),
        ],
    )
    def test_dependency_walk_finds_no_children_without_a_request(
        self, client, fetch, name, version_is_in_the_url
    ):
        cache = RegistryCache()
        assert fetch(name, "1.0.0", client, parent_depth=0, fetcher=cache.fetch) == ([], False)
        if version_is_in_the_url:
            assert fetch("pkg-a", "1.0\ud800", client, parent_depth=0, fetcher=cache.fetch) == (
                [],
                False,
            )
        assert respx.calls.call_count == 0

    @respx.mock
    def test_graph_walk_finds_nothing_without_a_request(self, client):
        cache = RegistryCache()
        for name, version in (("com.example:pkg\ud800a", "1.0.0"), ("com.example:a", "1\ud800")):
            assert fetch_maven_dependencies(name, version, client, fetcher=cache.fetch) == (
                [],
                [],
                [(name, version)],
            )
        for name, version in ((_NO_ENCODING, "1.0.0"), ("pkg-a", "1.0\ud800")):
            walked = fetch_nuget_dependencies(name, version, client, fetcher=cache.fetch_text)
            assert walked == ([], [], [(name, version)])
        assert respx.calls.call_count == 0

    @respx.mock
    def test_it_is_left_out_of_the_batch_and_its_chunk_is_still_answered(self, client):
        # One request body holds a whole chunk. A coordinate that cannot be
        # written into it is not sent, so the dependencies beside it resolve.
        key = {"system": "NPM", "name": "pkg-a", "version": "1.0.0"}
        batch = respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
            return_value=httpx.Response(
                200,
                json={
                    "responses": [
                        {
                            "request": {"versionKey": key},
                            "version": {"versionKey": key, "licenses": ["MIT"]},
                        }
                    ]
                },
            )
        )
        caches = bulk_resolve_licenses(
            {
                "NPM": [
                    _dep(Ecosystem.NPM, name=_NO_ENCODING, version="1.0.0"),
                    _dep(Ecosystem.NPM, name="pkg-a", version="1.0.0"),
                ],
                "GO": [_dep(Ecosystem.GO, name="example.com/mod", version="v1.0\ud800")],
            },
            client,
            max_workers=4,
        )
        assert batch.call_count == 1
        assert json.loads(batch.calls.last.request.content) == {"requests": [{"versionKey": key}]}
        assert set(caches["NPM"]) == {("pkg-a", "1.0.0")}
        npm_hit = caches["NPM"]["pkg-a", "1.0.0"]
        assert npm_hit is not None
        assert npm_hit.license_id == "MIT"
        # Absent, not ``None``: the caller goes on to the per-package lookup.
        assert caches["GO"] == {}
