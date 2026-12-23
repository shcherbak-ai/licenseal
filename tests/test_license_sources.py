"""How the answer of each license source is read, from a manifest on disk and
mocked registry responses through ``licenseal check`` to the JSON report."""

from __future__ import annotations

import json
import textwrap

import httpx
import pytest
import respx
from click.testing import CliRunner

from licenseal.cli import main


def _batch_response(system: str, name: str, version: str, licenses: list[str]) -> dict:
    """deps.dev versionbatch response for one ``(system, name, version)``."""
    key = {"system": system, "name": name, "version": version}
    return {
        "responses": [
            {
                "request": {"versionKey": key},
                "version": {"versionKey": key, "licenses": licenses, "links": []},
            }
        ]
    }


def _mock_batch(system: str, name: str, version: str, licenses: list[str]) -> None:
    respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(
        return_value=httpx.Response(200, json=_batch_response(system, name, version, licenses))
    )


def _check(tmp_path, *args: str, transitive: bool = False) -> tuple[int, dict]:
    """Run ``check`` on ``tmp_path``; return the exit code and the one dependency.

    ``transitive`` leaves the default full-tree scan on, which is what reads
    a lockfile's pins.
    """
    walk = [] if transitive else ["--no-transitive"]
    result = CliRunner().invoke(
        main, ["check", "--path", str(tmp_path), *walk, "-f", "json", *args]
    )
    data = json.loads(result.output[result.output.index("{") :])
    assert len(data["dependencies"]) == 1
    return result.exit_code, data["dependencies"][0]


def _declare_project_license(tmp_path, project_license: str) -> None:
    """Give a project whose own manifest carries no license field a license."""
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "app"\nversion = "0.1.0"\nlicense = "{project_license}"\n'
    )


def _ruby_project(tmp_path, project_license: str = "MIT") -> None:
    _declare_project_license(tmp_path, project_license)
    (tmp_path / "Gemfile").write_text('source "https://rubygems.org"\ngem "dep"\n')
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    dep (1.0.0)\n\nDEPENDENCIES\n  dep\n\n"
    )


def _mock_rubygems(licenses: list[str]) -> None:
    respx.get("https://rubygems.org/api/v2/rubygems/dep/versions/1.0.0.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "name": "dep",
                "number": "1.0.0",
                "licenses": licenses,
                "dependencies": {"runtime": [], "development": []},
            },
        )
    )


def _hex_project(tmp_path, project_license: str = "MIT") -> None:
    _declare_project_license(tmp_path, project_license)
    (tmp_path / "mix.exs").write_text(
        "defmodule M.MixProject do\n"
        "  def project, do: [app: :m, deps: deps()]\n"
        '  defp deps, do: [{:dep, "~> 1.0"}]\n'
        "end\n"
    )
    (tmp_path / "mix.lock").write_text(
        '%{\n  "dep": {:hex, :dep, "1.0.0", "h", [:mix], [], "hexpm", "h2"},\n}\n'
    )


def _pypi_project(tmp_path, project_license: str = "MIT") -> None:
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(f"""\
        [project]
        name = "app"
        version = "0.1.0"
        license = "{project_license}"
        dependencies = ["dep"]
        """)
    )


def _mock_pypi(info: dict) -> None:
    payload = {"info": {"version": "1.0.0", "requires_dist": [], **info}}
    for url in ("https://pypi.org/pypi/dep/json", "https://pypi.org/pypi/dep/1.0.0/json"):
        respx.get(url).mock(return_value=httpx.Response(200, json=payload))


def _mock_npm(license_value: object, **fields: object) -> None:
    respx.get("https://registry.npmjs.org/dep/1.0.0").mock(
        return_value=httpx.Response(
            200, json={"version": "1.0.0", "license": license_value, **fields}
        )
    )


def _npm_project(tmp_path, project_license: str = "MIT") -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "app", "license": project_license, "dependencies": {"dep": "1.0.0"}})
    )


def _maven_project(tmp_path, project_license: str) -> None:
    (tmp_path / "pom.xml").write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<modelVersion>4.0.0</modelVersion>"
        "<groupId>com.example</groupId><artifactId>app</artifactId><version>0.1.0</version>"
        f"<licenses><license><name>{project_license}</name></license></licenses>"
        "<dependencies><dependency>"
        "<groupId>com.example</groupId><artifactId>dep</artifactId><version>1.0.0</version>"
        "</dependency></dependencies>"
        "</project>"
    )


def _mock_maven_pom(*license_names: str, url: str = "") -> None:
    """Serve the dependency's POM with one ``<license>`` per name, each with ``url`` if given."""
    url_xml = f"<url>{url}</url>" if url else ""
    entries = "".join(f"<license><name>{name}</name>{url_xml}</license>" for name in license_names)
    respx.get("https://repo.maven.apache.org/maven2/com/example/dep/1.0.0/dep-1.0.0.pom").mock(
        return_value=httpx.Response(
            200,
            text=(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                "<groupId>com.example</groupId><artifactId>dep</artifactId>"
                f"<version>1.0.0</version><licenses>{entries}</licenses></project>"
            ),
        )
    )


class TestPairRewritesBelongToTheDepsDevJoin:
    """The LGPL + GPL and CDDL + GPL-with-Classpath rewrites apply to a
    multi-entry deps.dev array and to nothing else."""

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_deps_dev_array_listing_gpl_beside_lgpl_is_the_lgpl(self, tmp_path):
        _npm_project(tmp_path)
        _mock_batch("NPM", "dep", "1.0.0", ["LGPL-3.0", "GPL-3.0"])
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 0
        assert dep["license"] == "LGPL-3.0-only"
        # What deps.dev answered stays visible.
        assert dep["license_raw"] == "LGPL-3.0 AND GPL-3.0"
        assert dep["verdict"] == "warning"

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_deps_dev_single_entry_expression_keeps_its_operator(self, tmp_path):
        # One entry is an expression, not two license texts found side by side.
        _npm_project(tmp_path)
        _mock_batch("NPM", "dep", "1.0.0", ["GPL-3.0-only AND LGPL-3.0-only"])
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "GPL-3.0-only AND LGPL-3.0-only"
        assert dep["verdict"] == "incompatible"

    @respx.mock
    def test_publisher_expression_keeps_its_operator(self, tmp_path):
        _npm_project(tmp_path)
        respx.get("https://registry.npmjs.org/dep/1.0.0").mock(
            return_value=httpx.Response(
                200, json={"version": "1.0.0", "license": "GPL-3.0-only AND LGPL-3.0-only"}
            )
        )
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "GPL-3.0-only AND LGPL-3.0-only"
        assert dep["license_raw"] == "GPL-3.0-only AND LGPL-3.0-only"
        assert dep["verdict"] == "incompatible"

    @respx.mock
    def test_review_entry_keeps_its_operator(self, tmp_path):
        _npm_project(tmp_path)
        respx.get("https://registry.npmjs.org/dep/1.0.0").mock(
            return_value=httpx.Response(200, json={"version": "1.0.0", "license": "Custom terms"})
        )
        (tmp_path / "licenseal.review.toml").write_text(
            textwrap.dedent("""\
            [[review]]
            ecosystem = "npm"
            package = "dep"
            version = "1.0.0"
            license = "GPL-3.0-only AND LGPL-3.0-only"
            note = "both license files apply"
            """)
        )
        exit_code, dep = _check(tmp_path)
        # A reviewed entry does not fail the check; its verdict is still judged.
        assert exit_code == 0
        assert dep["reviewed_license"] == "GPL-3.0-only AND LGPL-3.0-only"
        assert dep["license"] == "GPL-3.0-only AND LGPL-3.0-only"
        assert dep["verdict"] == "incompatible"

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_deps_dev_array_listing_the_cddl_gpl_dual_license_is_a_choice(self, tmp_path):
        _maven_project(tmp_path, "GPL-3.0-only")
        _mock_batch(
            "MAVEN", "com.example:dep", "1.0.0", ["CDDL-1.0", "GPL-2.0-with-classpath-exception"]
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["license"] == "CDDL-1.0 OR GPL-2.0-with-classpath-exception"
        assert dep["license_raw"] == "CDDL-1.0 AND GPL-2.0-with-classpath-exception"
        assert dep["verdict"] == "compatible"

    @respx.mock
    def test_pom_listing_the_same_two_licenses_binds_both(self, tmp_path):
        # A POM's ``<licenses>`` entries are joined with AND and stay that
        # way; CDDL-1.0 is a pair-level violation in a GPL project.
        _maven_project(tmp_path, "GPL-3.0-only")
        _mock_maven_pom("CDDL-1.0", "GPL-2.0-with-classpath-exception")
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "CDDL-1.0 AND GPL-2.0-with-classpath-exception"
        assert dep["verdict"] == "incompatible"

    @respx.mock
    def test_pom_naming_the_dual_license_in_one_entry_is_a_choice(self, tmp_path):
        _maven_project(tmp_path, "GPL-3.0-only")
        _mock_maven_pom("CDDL + GPLv2 with classpath exception")
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["license"] == "CDDL-1.0 OR GPL-2.0-with-classpath-exception"
        assert dep["verdict"] == "compatible"


_UNDEFINED_LIST = "lists several licenses without stating whether they are alternatives"


class TestLicenseListWithNoDefinedMeaning:
    """A list whose source does not say whether its entries are alternatives
    is judged under both readings; when they differ the verdict is unknown."""

    @respx.mock
    def test_rubygems_array_with_a_copyleft_entry_is_unknown(self, tmp_path):
        _ruby_project(tmp_path)
        _mock_rubygems(["MIT", "GPL-3.0-only"])
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        # The reported license is the list read as a choice.
        assert dep["license"] == "GPL-3.0-only OR MIT"
        assert dep["detected_license"] == "GPL-3.0-only OR MIT"
        assert dep["license_raw"] == "MIT, GPL-3.0-only"
        assert dep["risk"] == "permissive"
        assert dep["reason"] == (
            f"dep {_UNDEFINED_LIST}: read as a choice (GPL-3.0-only OR MIT) the verdict is "
            "compatible, read as all applying (GPL-3.0-only AND MIT) it is incompatible — "
            "confirm which holds and record that expression in licenseal.review.toml"
        )

    @respx.mock
    def test_unknown_from_a_list_passes_no_strict(self, tmp_path):
        _ruby_project(tmp_path)
        _mock_rubygems(["MIT", "GPL-3.0-only"])
        exit_code, dep = _check(tmp_path, "--no-strict", transitive=True)
        assert exit_code == 0
        assert dep["verdict"] == "unknown"

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_same_gem_answered_by_deps_dev_gets_the_same_verdict(self, tmp_path):
        # deps.dev repeats the gemspec's array; rubygems.org is not asked.
        _ruby_project(tmp_path)
        _mock_batch("RUBYGEMS", "dep", "1.0.0", ["MIT", "GPL-3.0-only"])
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert dep["license"] == "GPL-3.0-only OR MIT"
        assert dep["license_raw"] == "MIT, GPL-3.0-only"
        assert _UNDEFINED_LIST in dep["reason"]

    @respx.mock
    def test_rubygems_array_whose_readings_agree_is_reported_as_before(self, tmp_path):
        _ruby_project(tmp_path)
        _mock_rubygems(["MIT", "Apache-2.0"])
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 0
        assert dep["verdict"] == "compatible"
        assert dep["license"] == "Apache-2.0 OR MIT"
        assert dep["reason"] == "Apache-2.0 OR MIT is permissive license"

    @respx.mock
    def test_ruby_license_with_its_bsd_alternative_is_a_choice(self, tmp_path):
        _ruby_project(tmp_path)
        _mock_rubygems(["Ruby", "BSD-2-Clause"])
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 0
        assert dep["verdict"] == "compatible"
        assert dep["license"] == "BSD-2-Clause OR Ruby"

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_ruby_license_with_its_bsd_alternative_from_deps_dev_is_a_choice(self, tmp_path):
        _ruby_project(tmp_path)
        _mock_batch("RUBYGEMS", "dep", "1.0.0", ["BSD-2-Clause", "Ruby"])
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 0
        assert dep["verdict"] == "compatible"
        assert dep["license"] == "BSD-2-Clause OR Ruby"

    @respx.mock
    def test_ruby_license_beside_any_other_license_is_unknown(self, tmp_path):
        _ruby_project(tmp_path)
        _mock_rubygems(["MIT", "Ruby"])
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert _UNDEFINED_LIST in dep["reason"]

    @pytest.mark.parametrize(
        "reviewed, verdict",
        [("MIT OR GPL-3.0-only", "compatible"), ("MIT AND GPL-3.0-only", "incompatible")],
    )
    @respx.mock
    def test_review_entry_records_the_confirmed_reading(self, tmp_path, reviewed, verdict):
        _ruby_project(tmp_path)
        _mock_rubygems(["MIT", "GPL-3.0-only"])
        (tmp_path / "licenseal.review.toml").write_text(
            textwrap.dedent(f"""\
            [[review]]
            ecosystem = "ruby"
            package = "dep"
            version = "1.0.0"
            license = "{reviewed}"
            note = "confirmed with the gem's LICENSE file"
            """)
        )
        exit_code, dep = _check(tmp_path, transitive=True)
        # The reviewed expression is judged as written, and a reviewed
        # dependency does not fail the check.
        assert exit_code == 0
        assert dep["reviewed"] is True
        assert dep["verdict"] == verdict
        assert _UNDEFINED_LIST not in dep["reason"]

    @respx.mock
    def test_hex_array_with_a_copyleft_entry_is_unknown(self, tmp_path):
        _hex_project(tmp_path)
        respx.get("https://hex.pm/api/packages/dep").mock(
            return_value=httpx.Response(
                200,
                json={
                    "meta": {"licenses": ["Apache-2.0", "GPL-3.0-only"], "links": {}},
                    "latest_stable_version": "1.0.0",
                },
            )
        )
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert dep["license"] == "Apache-2.0 OR GPL-3.0-only"
        assert dep["license_raw"] == "Apache-2.0, GPL-3.0-only"
        assert _UNDEFINED_LIST in dep["reason"]

    @pytest.mark.parametrize("declared", ["MIT, GPL-3.0-only", "MIT/GPL-3.0-only"])
    @respx.mock
    def test_list_in_one_license_string_is_unknown(self, tmp_path, declared):
        _pypi_project(tmp_path)
        _mock_pypi({"license": declared})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert dep["license"] == "GPL-3.0-only OR MIT"
        assert dep["license_raw"] == declared
        assert _UNDEFINED_LIST in dep["reason"]

    @respx.mock
    def test_list_in_a_nuget_license_expression_is_unknown(self, tmp_path):
        _declare_project_license(tmp_path, "MIT")
        (tmp_path / "app.csproj").write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
            '<PackageReference Include="Dep" Version="1.0.0" />'
            "</ItemGroup></Project>"
        )
        respx.get("https://api.nuget.org/v3-flatcontainer/dep/1.0.0/dep.nuspec").mock(
            return_value=httpx.Response(
                200,
                text=(
                    "<package><metadata><id>Dep</id>"
                    '<license type="expression">MIT/GPL-3.0-only</license>'
                    "</metadata></package>"
                ),
            )
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert dep["license"] == "GPL-3.0-only OR MIT"
        assert _UNDEFINED_LIST in dep["reason"]

    @respx.mock
    def test_list_in_one_composer_license_string_is_unknown(self, tmp_path):
        # Composer defines an array of licenses as a choice, not a comma
        # inside one string.
        (tmp_path / "composer.json").write_text(
            json.dumps({"name": "acme/app", "license": "MIT", "require": {"acme/dep": "^1.0"}})
        )
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {"name": "acme/dep", "version": "1.0.0", "license": "MIT, GPL-3.0-only"}
                    ]
                }
            )
        )
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert _UNDEFINED_LIST in dep["reason"]

    @respx.mock
    def test_list_in_one_packagist_license_string_is_unknown(self, tmp_path):
        (tmp_path / "composer.json").write_text(
            json.dumps({"name": "acme/app", "license": "MIT", "require": {"acme/dep": "1.0.0"}})
        )
        respx.get("https://repo.packagist.org/p2/acme/dep.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "packages": {"acme/dep": [{"version": "1.0.0", "license": "MIT, GPL-3.0-only"}]}
                },
            )
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert _UNDEFINED_LIST in dep["reason"]

    @respx.mock
    def test_comma_list_in_a_cargo_license_is_unknown(self, tmp_path):
        # Cargo documents ``/`` as a choice; it says nothing about a comma.
        (tmp_path / "Cargo.toml").write_text(
            textwrap.dedent("""\
            [package]
            name = "app"
            version = "0.1.0"
            license = "MIT"

            [dependencies]
            dep = "=1.0.0"
            """)
        )
        respx.get("https://crates.io/api/v1/crates/dep/1.0.0").mock(
            return_value=httpx.Response(
                200, json={"version": {"num": "1.0.0", "license": "MIT, GPL-3.0-only"}}
            )
        )
        respx.get("https://crates.io/api/v1/crates/dep").mock(
            return_value=httpx.Response(200, json={"crate": {"repository": ""}})
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert _UNDEFINED_LIST in dep["reason"]

    @pytest.mark.parametrize(
        "project_license, exit_code, verdict",
        [
            # Both entries suit an MIT project under either reading.
            ("MIT", 0, "compatible"),
            # Apache-2.0 conflicts with GPL-2.0-only, so the readings differ.
            ("GPL-2.0-only", 1, "unknown"),
        ],
    )
    @respx.mock
    def test_slash_list_from_a_source_that_does_not_define_the_slash(
        self, tmp_path, project_license, exit_code, verdict
    ):
        _npm_project(tmp_path, project_license)
        _mock_npm("MIT/Apache-2.0")
        code, dep = _check(tmp_path)
        assert code == exit_code
        assert dep["verdict"] == verdict
        assert dep["license"] == "Apache-2.0 OR MIT"

    @respx.mock
    def test_explicit_expression_is_the_control(self, tmp_path):
        _npm_project(tmp_path, "GPL-2.0-only")
        _mock_npm("MIT OR Apache-2.0")
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["verdict"] == "compatible"

    @pytest.mark.parametrize(
        "declared",
        [
            "MIT/Apache-2.0 and GPL-3.0-only",
            "MIT, Apache-2.0 or GPL-3.0-only",
            "HTTPS://Example.com/licenses/MIT",
            "https://Example.com/MIT/Apache-2.0",
        ],
    )
    @respx.mock
    def test_list_mixed_with_a_connector_and_url_are_not_read_as_a_list(self, tmp_path, declared):
        _npm_project(tmp_path)
        _mock_npm(declared)
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["license"] == "UNKNOWN"
        assert dep["license_raw"] == declared
        assert dep["verdict"] == "unknown"


class TestLicenseListWithADefinedMeaning:
    """Sources that define what their list means keep that meaning."""

    @respx.mock
    def test_cargo_slash_is_a_choice(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text(
            textwrap.dedent("""\
            [package]
            name = "app"
            version = "0.1.0"
            license = "GPL-2.0-only"

            [dependencies]
            dep = "=1.0.0"
            """)
        )
        respx.get("https://crates.io/api/v1/crates/dep/1.0.0").mock(
            return_value=httpx.Response(
                200, json={"version": {"num": "1.0.0", "license": "MIT/Apache-2.0"}}
            )
        )
        respx.get("https://crates.io/api/v1/crates/dep").mock(
            return_value=httpx.Response(200, json={"crate": {"repository": ""}})
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["license"] == "Apache-2.0 OR MIT"
        assert dep["verdict"] == "compatible"

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_cargo_slash_answered_by_deps_dev_is_a_choice(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text(
            textwrap.dedent("""\
            [package]
            name = "app"
            version = "0.1.0"
            license = "GPL-2.0-only"

            [dependencies]
            dep = "=1.0.0"
            """)
        )
        _mock_batch("CARGO", "dep", "1.0.0", ["MIT/Apache-2.0"])
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["license"] == "Apache-2.0 OR MIT"
        assert dep["verdict"] == "compatible"

    @respx.mock
    def test_composer_license_array_is_a_choice(self, tmp_path):
        (tmp_path / "composer.json").write_text(
            json.dumps({"name": "acme/app", "license": "MIT", "require": {"acme/dep": "^1.0"}})
        )
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "acme/dep",
                            "version": "1.0.0",
                            "license": ["MIT", "GPL-3.0-only"],
                        }
                    ]
                }
            )
        )
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 0
        assert dep["license"] == "GPL-3.0-only OR MIT"
        assert dep["license_raw"] == "MIT OR GPL-3.0-only"
        assert dep["verdict"] == "compatible"

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_deps_dev_array_is_a_conjunction(self, tmp_path):
        _npm_project(tmp_path)
        _mock_batch("NPM", "dep", "1.0.0", ["MIT", "GPL-3.0-only"])
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "GPL-3.0-only AND MIT"
        assert dep["verdict"] == "incompatible"

    @respx.mock
    def test_pom_license_entries_are_a_conjunction(self, tmp_path):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom("MIT", "GPL-3.0-only")
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "MIT AND GPL-3.0-only"
        assert dep["verdict"] == "incompatible"

    @respx.mock
    def test_list_inside_one_pom_entry_is_not_defined_by_the_pom(self, tmp_path):
        _maven_project(tmp_path, "GPL-2.0-only")
        _mock_maven_pom("MIT/Apache-2.0")
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["license"] == "Apache-2.0 OR MIT"
        assert dep["verdict"] == "unknown"
        assert _UNDEFINED_LIST in dep["reason"]


_MIT_CLASSIFIER = "License :: OSI Approved :: MIT License"
_BSD_CLASSIFIER = "License :: OSI Approved :: BSD License"
_APACHE_CLASSIFIER = "License :: OSI Approved :: Apache Software License"
_GPL3_CLASSIFIER = "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"
_AGPL3_CLASSIFIER = "License :: OSI Approved :: GNU Affero General Public License v3"
_PROPRIETARY_CLASSIFIER = "License :: Other/Proprietary License"


class TestPyPILicenseClassifiers:
    """A PyPI release with no usable license field is read from its license
    classifiers — all of them, in an MIT project."""

    @pytest.mark.parametrize(
        "classifiers, license_id",
        [
            ([_BSD_CLASSIFIER, _GPL3_CLASSIFIER], "BSD-3-Clause OR GPL-3.0-only"),
            ([_GPL3_CLASSIFIER, _BSD_CLASSIFIER], "BSD-3-Clause OR GPL-3.0-only"),
            ([_APACHE_CLASSIFIER, _AGPL3_CLASSIFIER], "AGPL-3.0-only OR Apache-2.0"),
            ([_MIT_CLASSIFIER, _PROPRIETARY_CLASSIFIER], "MIT OR Proprietary"),
        ],
    )
    @respx.mock
    def test_classifiers_whose_readings_differ_are_unknown(self, tmp_path, classifiers, license_id):
        _pypi_project(tmp_path)
        _mock_pypi({"classifiers": classifiers})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["verdict"] == "unknown"
        assert dep["license"] == license_id
        assert dep["license_raw"] == ", ".join(classifiers)
        assert _UNDEFINED_LIST in dep["reason"]

    @respx.mock
    def test_classifiers_whose_readings_agree_are_compatible(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"classifiers": [_MIT_CLASSIFIER, _APACHE_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["verdict"] == "compatible"
        assert dep["license"] == "Apache-2.0 OR MIT"

    @respx.mock
    def test_single_classifier_is_that_license(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"classifiers": [_GPL3_CLASSIFIER]})
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["verdict"] == "incompatible"
        assert dep["license"] == "GPL-3.0-only"

    @respx.mock
    def test_explicit_proprietary_license_is_not_overridden_by_a_classifier(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"license": "Proprietary", "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["license"] == "Proprietary"
        assert dep["license_raw"] == "Proprietary"
        assert dep["verdict"] == "unknown"

    @pytest.mark.parametrize("placeholder", ["UNKNOWN", "LICENSE.txt"])
    @respx.mock
    def test_placeholder_license_still_falls_through_to_the_classifier(self, tmp_path, placeholder):
        _pypi_project(tmp_path)
        _mock_pypi({"license": placeholder, "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["license"] == "MIT"
        assert dep["verdict"] == "compatible"


_APACHE_URL = "https://www.apache.org/licenses/LICENSE-2.0"

# A license text that says "commercial" in passing.
_LICENSE_TEXT = """\
Permission to use, modify and distribute this software for any
purpose, commercial or non-commercial, with or without fee, is
granted provided that this notice is kept in every copy.

The software is provided as it is, and its author disclaims all
warranties, implied warranties of merchantability and fitness
included. In no event is the author liable for any damages."""

# A declared value and the license it is reported as.
_PROPRIETARY_DECLARATIONS = [
    ("Commercial License", "Proprietary"),
    ("commercial", "Proprietary"),
    ("Closed source", "Proprietary"),
    ("closed-source software", "Proprietary"),
    ("Internal use only", "Proprietary"),
    ("For internal use only", "Proprietary"),
    ("Proprietary", "Proprietary"),
    ("Acme proprietary terms", "Proprietary"),
    # One word shaped like a license ID is reported as that ID, as before.
    ("Commercial", "Commercial"),
]

# Values that state a license in words licenseal has no license for.
_UNREADABLE_DECLARATIONS = [
    "Apache 2.0 with Commons Clause",
    "MIT (non-commercial use only)",
    "Free for non-commercial use",
    "Project terms",
    # The address of the terms, which is that of no license licenseal knows.
    "https://example.com/licenses/noncommercial/1.0.0",
    # No license is granted.
    "Copyright (c) 2024 Acme. All rights reserved.",
]


class TestDeclaredProprietaryLicense:
    """A license field that says the package is proprietary, commercial,
    closed-source, or for internal use only is the publisher's declaration.
    A second source beside it (a classifier, a license URL, a legacy field)
    does not replace it. All in an MIT project."""

    @pytest.mark.parametrize(("declared", "license_id"), _PROPRIETARY_DECLARATIONS)
    @respx.mock
    def test_pypi_license_field_is_not_replaced_by_a_classifier(
        self, tmp_path, declared, license_id
    ):
        _pypi_project(tmp_path)
        _mock_pypi({"license": declared, "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == (license_id, declared)
        assert dep["verdict"] == "unknown"

    @pytest.mark.parametrize(
        "declared",
        [
            "Proprietary - All rights reserved",
            "Copyright 2024 Acme. Proprietary.",
            "Commercial license. All rights reserved.",
            "Closed source, copyright Acme",
        ],
    )
    @respx.mock
    def test_pypi_declaration_beside_a_notice_is_not_discarded_as_text(self, tmp_path, declared):
        # A copyright notice alone states no license. A declared value that
        # carries one is still the declaration.
        _pypi_project(tmp_path)
        _mock_pypi({"license": declared, "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("Proprietary", declared)
        assert dep["verdict"] == "unknown"

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param("Copyright (c) 2024 Acme", id="notice-alone"),
            pytest.param("(c) 2023 Acme\n(c) 2024 Acme", id="notice-on-two-lines"),
            pytest.param(_LICENSE_TEXT, id="text"),
            pytest.param("Copyright (c) 2024 Acme\n\n" + _LICENSE_TEXT, id="notice-and-text"),
            pytest.param(" ".join(_LICENSE_TEXT.split()) * 3, id="long-text-on-one-line"),
        ],
    )
    @respx.mock
    def test_pypi_notice_or_text_declares_nothing(self, tmp_path, text):
        _pypi_project(tmp_path)
        _mock_pypi({"license": text, "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert (dep["license"], dep["verdict"]) == ("MIT", "compatible")

    @respx.mock
    def test_pypi_wheel_metadata_declaration_beside_a_notice_is_not_discarded(self, tmp_path):
        # The pinned release's JSON declares nothing; its wheel metadata does.
        # Discarding that value would leave the latest release's MIT to answer.
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "app"\nversion = "0.1.0"\nlicense = "MIT"\n'
            'dependencies = ["dep==1.0.0"]\n'
        )
        wheel = "https://files.pythonhosted.org/packages/aa/bb/dep-1.0.0-py3-none-any.whl"
        respx.get("https://pypi.org/pypi/dep/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0", "requires_dist": []},
                    "urls": [{"packagetype": "bdist_wheel", "url": wheel}],
                },
            )
        )
        respx.get(wheel + ".metadata").mock(
            return_value=httpx.Response(
                200, text="Metadata-Version: 2.1\nLicense: Proprietary - All rights reserved\n\n"
            )
        )
        latest = respx.get("https://pypi.org/pypi/dep/json").mock(
            return_value=httpx.Response(200, json={"info": {"version": "2.0.0", "license": "MIT"}})
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == (
            "Proprietary",
            "Proprietary - All rights reserved",
        )
        assert dep["estimated"] == []
        assert not latest.called

    @respx.mock
    def test_pypi_recognised_license_is_the_control(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"license": "Apache-2.0", "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert (dep["license"], dep["license_raw"]) == ("Apache-2.0", "Apache-2.0")

    @pytest.mark.parametrize(("declared", "license_id"), _PROPRIETARY_DECLARATIONS)
    @respx.mock
    def test_pom_license_name_is_not_replaced_by_its_url(self, tmp_path, declared, license_id):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom(declared, url=_APACHE_URL)
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3Adep/versions/1.0.0"
        ).mock(return_value=httpx.Response(404))
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == (license_id, declared)
        assert dep["verdict"] == "unknown"

    @pytest.mark.parametrize(
        "name",
        [
            # A placeholder and a pointer to a bundled file declare nothing.
            "non-standard",
            "N/A",
            "see LICENSE.txt",
            "See the LICENSE file for details.",
            # Neither does a copyright notice.
            "Copyright (c) 2024 Acme",
        ],
    )
    @respx.mock
    def test_pom_license_name_that_declares_nothing_is_read_from_its_url(self, tmp_path, name):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom(name, url=_APACHE_URL)
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert (dep["license"], dep["verdict"]) == ("Apache-2.0", "compatible")

    @pytest.mark.parametrize("declared", _UNREADABLE_DECLARATIONS)
    @respx.mock
    def test_pypi_value_that_names_no_known_license_is_not_overruled(self, tmp_path, declared):
        # The classifier names the license without the condition the
        # declared value puts on it.
        _pypi_project(tmp_path)
        _mock_pypi({"license": declared, "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", declared)
        assert dep["verdict"] == "unknown"

    @respx.mock
    def test_pypi_license_expression_that_cannot_be_read_is_not_overruled(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi(
            {
                "license_expression": "MIT AND house terms",
                "license": "MIT",
                "classifiers": [_MIT_CLASSIFIER],
            }
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", "MIT AND house terms")

    @respx.mock
    def test_pypi_value_is_not_overruled_when_the_wheel_metadata_cannot_be_read(self, tmp_path):
        # No other release and no deps.dev scan answers for the value: neither
        # is mocked beyond the batch, which has no license for the release.
        _pypi_project(tmp_path)
        wheel = "https://files.pythonhosted.org/packages/aa/bb/dep-1.0.0-py3-none-any.whl"
        respx.get("https://pypi.org/pypi/dep/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license": "MIT (non-commercial use only)",
                        "requires_dist": [],
                    },
                    "urls": [{"packagetype": "bdist_wheel", "url": wheel}],
                },
            )
        )
        respx.get(wheel + ".metadata").mock(return_value=httpx.Response(403))
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", "MIT (non-commercial use only)")

    @pytest.mark.parametrize("url", [_APACHE_URL, ""])
    @pytest.mark.parametrize("declared", [*_UNREADABLE_DECLARATIONS, _LICENSE_TEXT])
    @respx.mock
    def test_pom_name_that_names_no_known_license_is_not_overruled(self, tmp_path, declared, url):
        # Neither by the entry's URL nor by a scan of the license file.
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom(declared, url=url)
        deps_dev = respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3Adep/versions/1.0.0"
        ).mock(return_value=httpx.Response(200, json={"licenses": ["Apache-2.0"]}))
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", declared)
        assert dep["verdict"] == "unknown"
        assert "a second source of its metadata names Apache-2.0" in dep["reason"]
        assert deps_dev.called == (not url)

    @pytest.mark.parametrize(
        ("name", "url", "license_id"),
        [
            (
                "Eclipse Public License",
                "https://www.eclipse.org/org/documents/epl-v10.html",
                "EPL-1.0",
            ),
            (
                "The Eclipse Public License (EPL)",
                "https://www.eclipse.org/org/documents/epl-2.0/",
                "EPL-2.0",
            ),
            ("Apache Public License", _APACHE_URL, "Apache-2.0"),
            # The version of the URL, not the one assumed of a bare name.
            (
                "GNU General Public License",
                "https://www.gnu.org/licenses/gpl-2.0.html",
                "GPL-2.0-only",
            ),
            ("Mozilla Public License", "https://www.mozilla.org/MPL/1.1/", "MPL-1.1"),
        ],
    )
    @respx.mock
    def test_pom_name_of_a_family_takes_the_version_its_url_states(
        self, tmp_path, name, url, license_id
    ):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom(name, url=url)
        _, dep = _check(tmp_path)
        assert (dep["license"], dep["license_raw"]) == (license_id, name)

    @pytest.mark.parametrize(
        ("name", "url", "license_id"),
        [
            # A license of another family.
            ("Eclipse Public License", _APACHE_URL, "EPL"),
            ("Eclipse Public License", "https://opensource.org/licenses/MPL-1.1", "EPL"),
            # A page that names no license.
            ("Eclipse Public License", "https://example.com/epl-v10.html", "EPL"),
            ("Eclipse Public License", "", "EPL"),
            # A name that says more than the family.
            (
                "Eclipse Public License, academic use only",
                "https://www.eclipse.org/legal/epl-v10.html",
                "UNKNOWN",
            ),
            (
                "Eclipse Public License (house terms)",
                "https://www.eclipse.org/legal/epl-v10.html",
                "UNKNOWN",
            ),
            (
                "Eclipse Public License 7.0",
                "https://www.eclipse.org/legal/epl-v10.html",
                "UNKNOWN",
            ),
        ],
    )
    @respx.mock
    def test_pom_name_takes_no_version_from_any_other_url(self, tmp_path, name, url, license_id):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom(name, url=url)
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3Adep/versions/1.0.0"
        ).mock(return_value=httpx.Response(404))
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == (license_id, name)
        assert dep["verdict"] != "compatible"

    @respx.mock
    def test_pom_name_of_a_family_takes_the_version_a_scan_finds(self, tmp_path):
        _maven_project(tmp_path, "GPL-3.0-only")
        _mock_maven_pom("GNU General Public License", url="https://example.com/license")
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3Adep/versions/1.0.0"
        ).mock(return_value=httpx.Response(200, json={"licenses": ["GPL-2.0-only"]}))
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == ("GPL-2.0-only", "incompatible")

    @pytest.mark.parametrize("url", ["", "https://example.com/license.html"])
    @pytest.mark.parametrize(
        ("name", "license_id"),
        [
            ("Eclipse Distribution License v. 1.0", "BSD-3-Clause"),
            ("Public Domain, per Creative Commons CC0", "CC0-1.0"),
        ],
    )
    @respx.mock
    def test_pom_name_in_wide_use_needs_no_second_source(self, tmp_path, name, license_id, url):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom(name, url=url)
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert (dep["license"], dep["license_raw"]) == (license_id, name)
        assert dep["verdict"] == "compatible"

    @respx.mock
    def test_pom_that_declares_itself_proprietary_is_not_overruled_by_a_scan(self, tmp_path):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom("Commercial License", url="")
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3Adep/versions/1.0.0"
        ).mock(return_value=httpx.Response(200, json={"licenses": ["Apache-2.0"]}))
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("Proprietary", "Commercial License")

    @pytest.mark.parametrize(
        ("declared", "license_id"),
        [
            ("Commercial License", "Proprietary"),
            ("MIT AND house terms", "UNKNOWN"),
            ("MIT AND\n  house terms", "UNKNOWN"),
            # Longer than a value a person types, and no license text either:
            # the field holds an expression.
            (" AND ".join(["MIT", "Apache-2.0"] * 6) + " AND house terms", "UNKNOWN"),
        ],
    )
    @respx.mock
    def test_nuget_license_is_not_replaced_by_its_license_url(self, tmp_path, declared, license_id):
        _declare_project_license(tmp_path, "MIT")
        (tmp_path / "app.csproj").write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
            '<PackageReference Include="Dep" Version="1.0.0" />'
            "</ItemGroup></Project>"
        )
        respx.get("https://api.nuget.org/v3-flatcontainer/dep/1.0.0/dep.nuspec").mock(
            return_value=httpx.Response(
                200,
                text=(
                    "<package><metadata><id>Dep</id>"
                    f'<license type="expression">{declared}</license>'
                    f"<licenseUrl>{_APACHE_URL}</licenseUrl>"
                    "</metadata></package>"
                ),
            )
        )
        # Nor by a deps.dev scan, which is not asked: the URL names a license.
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == (license_id, " ".join(declared.split()))

    @respx.mock
    def test_npm_license_is_not_replaced_by_the_legacy_licenses_field(self, tmp_path):
        _npm_project(tmp_path)
        respx.get("https://registry.npmjs.org/dep/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json={
                    "version": "1.0.0",
                    "license": "Commercial License",
                    "licenses": [{"type": "MIT"}],
                },
            )
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("Proprietary", "Commercial License")


_DEPS_DEV_MAVEN = "https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3Adep/versions/1.0.0"
_DEPS_DEV_NUGET = "https://api.deps.dev/v3/systems/NUGET/packages/Dep/versions/1.0.0"


def _nuget_project(tmp_path, project_license: str = "MIT") -> None:
    _declare_project_license(tmp_path, project_license)
    (tmp_path / "app.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
        '<PackageReference Include="Dep" Version="1.0.0" />'
        "</ItemGroup></Project>"
    )


def _mock_nuspec(expression: str = "", url: str = "") -> None:
    license_xml = f'<license type="expression">{expression}</license>' if expression else ""
    url_xml = f"<licenseUrl>{url}</licenseUrl>" if url else ""
    respx.get("https://api.nuget.org/v3-flatcontainer/dep/1.0.0/dep.nuspec").mock(
        return_value=httpx.Response(
            200,
            text=(f"<package><metadata><id>Dep</id>{license_xml}{url_xml}</metadata></package>"),
        )
    )


class TestLicenseUrlVersion:
    """A license URL supplies the version it states, and none when it states none."""

    @pytest.mark.parametrize("name", ["GNU Lesser General Public License", "LGPL", "GNU LGPL", ""])
    @pytest.mark.parametrize(
        "url",
        [
            "http://www.gnu.org/copyleft/lesser.html",
            "https://www.gnu.org/licenses/lgpl.html",
            "https://www.gnu.org/licenses/lgpl.txt",
        ],
    )
    @respx.mock
    def test_page_of_the_current_version_states_none(self, tmp_path, name, url):
        # The page has shown LGPL-2.1 and LGPL-3.0, and only one of the two is
        # compatible with the project.
        _maven_project(tmp_path, "GPL-2.0-only")
        _mock_maven_pom(name, url=url)
        respx.get(_DEPS_DEV_MAVEN).mock(return_value=httpx.Response(404))
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == ("LGPL", "unknown")
        assert "its metadata does not say which version" in dep["reason"]

    @pytest.mark.parametrize(
        ("name", "url", "license_id"),
        [
            (
                "GNU General Public License",
                "http://www.gnu.org/licenses/old-licenses/gpl-2.0.html",
                "GPL-2.0-only",
            ),
            (
                "GNU General Public License",
                "https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html",
                "GPL-2.0-only",
            ),
            ("GPL", "https://opensource.org/licenses/GPL-2.0", "GPL-2.0-only"),
            ("GPL", "https://opensource.org/license/gpl-2-0", "GPL-2.0-only"),
            ("GPL", "http://www.opensource.org/licenses/gpl-2.0.php", "GPL-2.0-only"),
            ("Mozilla Public License", "http://www.mozilla.org/MPL/MPL-1.1.html", "MPL-1.1"),
            ("Mozilla Public License", "https://www.mozilla.org/en-US/MPL/1.1/", "MPL-1.1"),
        ],
    )
    @respx.mock
    def test_version_in_the_address_completes_the_name(self, tmp_path, name, url, license_id):
        _maven_project(tmp_path, "GPL-3.0-only")
        _mock_maven_pom(name, url=url)
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == (license_id, "incompatible")

    @pytest.mark.parametrize(
        ("url", "license_id", "verdict"),
        [
            (
                "http://www.gnu.org/licenses/old-licenses/lgpl-2.1.en.html",
                "LGPL-2.1-only",
                "compatible",
            ),
            ("https://opensource.org/licenses/LGPL-3.0", "LGPL-3.0-only", "incompatible"),
            ("https://www.gnu.org/licenses/lgpl.html", "LGPL", "unknown"),
        ],
    )
    @respx.mock
    def test_nuget_license_url_is_read_by_the_same_table(self, tmp_path, url, license_id, verdict):
        _nuget_project(tmp_path, "GPL-2.0-only")
        _mock_nuspec(url=url)
        _, dep = _check(tmp_path)
        assert (dep["license"], dep["verdict"]) == (license_id, verdict)


_GPL2_CLASSIFIER = "License :: OSI Approved :: GNU General Public License v2 (GPLv2)"
_GPL_CLASSIFIER = "License :: OSI Approved :: GNU General Public License (GPL)"
_ZPL_CLASSIFIER = "License :: OSI Approved :: Zope Public License"


class TestLicenseFamilyWithoutAVersion:
    """A license that is only the name of a family takes its version from
    another source of the same family, and from nowhere else."""

    @pytest.mark.parametrize(
        ("info", "license_id", "raw"),
        [
            ({"license": "GPL", "classifiers": [_GPL2_CLASSIFIER]}, "GPL-2.0-only", None),
            (
                {"license": "GNU GPL", "classifiers": [_MIT_CLASSIFIER, _GPL2_CLASSIFIER]},
                "GPL-2.0-only",
                None,
            ),
            ({"classifiers": [_GPL_CLASSIFIER, _GPL2_CLASSIFIER]}, "GPL-2.0-only", None),
            (
                {"license_expression": "GPL-2.0-only", "classifiers": [_GPL_CLASSIFIER]},
                "GPL-2.0-only",
                "GPL-2.0-only",
            ),
            ({"license": "GPLv2", "classifiers": [_GPL_CLASSIFIER]}, "GPL-2.0-only", "GPLv2"),
        ],
    )
    @respx.mock
    def test_pypi_version_comes_from_the_source_that_states_it(
        self, tmp_path, info, license_id, raw
    ):
        _pypi_project(tmp_path, "GPL-3.0-only")
        _mock_pypi(info)
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == (license_id, "incompatible")
        if raw:
            assert dep["license_raw"] == raw
        else:
            assert _GPL2_CLASSIFIER in dep["license_raw"]

    @pytest.mark.parametrize(
        ("info", "license_id"),
        [
            ({"license": "GPL"}, "GPL"),
            ({"license": "GPL", "classifiers": [_GPL_CLASSIFIER]}, "GPL"),
            ({"license": "GPL", "classifiers": [_MIT_CLASSIFIER]}, "GPL"),
            ({"classifiers": [_GPL_CLASSIFIER]}, "GPL"),
            ({"license": "Mozilla Public License"}, "MPL"),
            ({"classifiers": [_ZPL_CLASSIFIER]}, "ZPL"),
        ],
    )
    @respx.mock
    def test_pypi_family_alone_is_unknown(self, tmp_path, info, license_id):
        _pypi_project(tmp_path, "GPL-3.0-only")
        _mock_pypi(info)
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == (license_id, "unknown")
        assert (
            f"dep uses {license_id}, and its metadata does not say which version" in dep["reason"]
        )

    @pytest.mark.parametrize(
        ("info", "license_id", "verdict", "risk"),
        [
            ({"license": "GPL"}, "GPL", "incompatible", "strong-copyleft"),
            ({"license": "LGPL"}, "LGPL", "warning", "weak-copyleft"),
            ({"classifiers": [_ZPL_CLASSIFIER]}, "ZPL", "compatible", "permissive"),
            # Of the two licenses, the stricter one is judged.
            (
                {"license": "LGPL", "classifiers": [_GPL2_CLASSIFIER]},
                "LGPL",
                "incompatible",
                "strong-copyleft",
            ),
        ],
    )
    @respx.mock
    def test_family_whose_versions_get_one_verdict_has_it(
        self, tmp_path, info, license_id, verdict, risk
    ):
        _pypi_project(tmp_path, "MIT")
        _mock_pypi(info)
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == (verdict == "incompatible")
        assert (dep["license"], dep["verdict"], dep["risk"]) == (license_id, verdict, risk)

    @respx.mock
    def test_gem_that_names_a_family_is_a_warning(self, tmp_path):
        _ruby_project(tmp_path)
        _mock_batch("RUBYGEMS", "dep", "1.0.0", ["non-standard"])
        _mock_rubygems(["LGPL"])
        exit_code, dep = _check(tmp_path, transitive=True)
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == ("LGPL", "warning")
        assert "its metadata does not say which version" in dep["reason"]

    @respx.mock
    def test_dev_dependency_under_a_family_is_a_warning(self, tmp_path):
        (tmp_path / "DESCRIPTION").write_text(
            "Package: app\nVersion: 1.0\nLicense: MIT + file LICENSE\nSuggests: dep\n"
        )
        respx.get("https://cran.r-project.org/src/contrib/PACKAGES").mock(
            return_value=httpx.Response(200, text="Package: dep\nVersion: 1.0\nLicense: GPL\n")
        )
        exit_code, dep = _check(tmp_path, "--dev", "--no-strict")
        assert exit_code == 0
        assert (dep["license"], dep["group"], dep["verdict"]) == ("GPL", "dev", "warning")

    @respx.mock
    def test_pypi_wheel_metadata_states_the_version(self, tmp_path):
        _pypi_project(tmp_path, "GPL-3.0-only")
        wheel = "https://files.pythonhosted.org/packages/aa/bb/dep-1.0.0-py3-none-any.whl"
        respx.get("https://pypi.org/pypi/dep/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0", "license": "GPL", "requires_dist": []},
                    "urls": [{"packagetype": "bdist_wheel", "url": wheel}],
                },
            )
        )
        respx.get(wheel + ".metadata").mock(
            return_value=httpx.Response(
                200, text="Metadata-Version: 2.4\nLicense-Expression: GPL-2.0-only\n\n"
            )
        )
        _, dep = _check(tmp_path)
        assert (dep["license"], dep["verdict"]) == ("GPL-2.0-only", "incompatible")

    @respx.mock
    def test_nuget_expression_takes_the_version_of_its_url(self, tmp_path):
        _nuget_project(tmp_path, "GPL-3.0-only")
        _mock_nuspec("GPL", "https://www.gnu.org/licenses/old-licenses/gpl-2.0.html")
        _, dep = _check(tmp_path)
        assert (dep["license"], dep["verdict"]) == ("GPL-2.0-only", "incompatible")

    @pytest.mark.parametrize(
        ("classifiers", "project_license", "verdict"),
        [
            ([_GPL2_CLASSIFIER], "GPL-2.0-only", "compatible"),
            # Nothing states the version: no license to judge against but the
            # strictest.
            ([], "Proprietary", "incompatible"),
            ([_MIT_CLASSIFIER], "Proprietary", "incompatible"),
        ],
    )
    @respx.mock
    def test_license_of_the_project_is_completed_the_same_way(
        self, tmp_path, classifiers, project_license, verdict
    ):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "app"\nversion = "0.1.0"\nlicense = {text = "GPL"}\n'
            f'classifiers = {json.dumps(classifiers)}\ndependencies = ["dep"]\n'
        )
        _mock_pypi({"license": "GPL-2.0-only"})
        result = CliRunner().invoke(
            main, ["check", "--path", str(tmp_path), "--no-transitive", "-f", "json"]
        )
        data = json.loads(result.output[result.output.index("{") :])
        assert data["project_license"] == project_license
        assert data["dependencies"][0]["verdict"] == verdict


class TestDeclaredRestriction:
    """A restriction beside the name of a known license is part of the
    declaration, on one line or two, and at any length."""

    _RESTRICTED = (
        "MIT (non-commercial use only), all rights reserved",
        "Copyright Acme, non-commercial use only",
        "Apache License 2.0\nwith Commons Clause",
        "Apache License 2.0 with Commons Clause License Condition v1.0 "
        "(selling the software is not permitted, see LICENSE)",
    )

    @pytest.mark.parametrize("declared", _RESTRICTED)
    @respx.mock
    def test_pypi_classifier_does_not_replace_it(self, tmp_path, declared):
        _pypi_project(tmp_path)
        _mock_pypi({"license": declared, "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", declared)
        assert dep["verdict"] == "unknown"

    @pytest.mark.parametrize("declared", _RESTRICTED)
    @respx.mock
    def test_pom_url_does_not_replace_it(self, tmp_path, declared):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom(declared, url=_APACHE_URL)
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == ("UNKNOWN", "unknown")

    @respx.mock
    def test_copyleft_named_beside_a_restriction_is_a_violation(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"license": "GPL-3.0-only, no resale", "classifiers": [_MIT_CLASSIFIER]})
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["verdict"] == "incompatible"


class TestWordingOfAKnownLicense:
    """Words that state nothing about the license do not hide its name, and a
    value of nothing else leaves the answer to the next source."""

    @pytest.mark.parametrize(
        ("declared", "classifier", "license_id"),
        [
            ("MIT License (see LICENSE)", _MIT_CLASSIFIER, "MIT"),
            ("Licensed under the Apache License, Version 2.0", _APACHE_CLASSIFIER, "Apache-2.0"),
            ('Apache License, Version 2.0 (the "License")', _APACHE_CLASSIFIER, "Apache-2.0"),
            ("BSD (see LICENSE)", _BSD_CLASSIFIER, "BSD-3-Clause"),
            ("GPLv3 or later", _GPL3_CLASSIFIER, "GPL-3.0-or-later"),
        ],
    )
    @respx.mock
    def test_pypi_value_is_the_license_it_names(self, tmp_path, declared, classifier, license_id):
        _pypi_project(tmp_path, "GPL-3.0-only")
        _mock_pypi({"license": declared, "classifiers": [classifier]})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert (dep["license"], dep["license_raw"]) == (license_id, declared)

    @pytest.mark.parametrize(
        "declared",
        [
            "see LICENSE.md for details",
            "Refer to LICENSE",
            '{file = "LICENSE"}',
            "(c) 2020 Example Inc.",
        ],
    )
    @respx.mock
    def test_pypi_value_that_states_nothing_leaves_it_to_the_classifier(self, tmp_path, declared):
        _pypi_project(tmp_path)
        _mock_pypi({"license": declared, "classifiers": [_GPL3_CLASSIFIER]})
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("GPL-3.0-only", _GPL3_CLASSIFIER)

    @respx.mock
    def test_later_version_clause_is_not_a_choice_that_passes(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"license": "GPLv3 or later"})
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == ("GPL-3.0-or-later", "incompatible")


class TestSecondSourceBesideAnUnreadableDeclaration:
    """What a second source names beside terms nobody can read binds as well:
    it can make the verdict stricter and never clears the row."""

    _GPL3_URL = "https://www.gnu.org/licenses/gpl-3.0.html"

    @staticmethod
    def _assert_violation(tmp_path, declared: str, license_id: str = "UNKNOWN") -> None:
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == (license_id, declared)
        assert (dep["verdict"], dep["risk"]) == ("incompatible", "strong-copyleft")
        assert dep["reason"].startswith(
            f"{dep['name']} declares '{declared}', which did not resolve to a recognized "
            "license, and a second source of its metadata (a classifier, a license URL or a "
            "license scan) names "
            f"GPL-3.0-only — {dep['name']} uses GPL-3.0-only "
        )

    @respx.mock
    @pytest.mark.parametrize(
        "declared", ["Acme terms", "https://example.com/terms", "All rights reserved"]
    )
    def test_pypi_classifier(self, tmp_path, declared):
        _pypi_project(tmp_path)
        _mock_pypi({"license": declared, "classifiers": [_GPL3_CLASSIFIER]})
        self._assert_violation(tmp_path, declared)

    @respx.mock
    def test_pypi_family_beside_a_list_of_classifiers(self, tmp_path):
        _pypi_project(tmp_path)
        classifiers = [
            "License :: OSI Approved :: Artistic License",
            "License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)",
        ]
        _mock_pypi({"license": "Artistic License", "classifiers": classifiers})
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["verdict"]) == ("Artistic", "unknown")
        assert dep["reason"].startswith(
            "dep declares 'Artistic License', which names a license family without a version, "
            "and a second source of its metadata (a classifier, a license URL or a license "
            "scan) names Artistic OR GPL-2.0-or-later — dep lists several licenses "
        )

    @respx.mock
    def test_pypi_field_beside_a_list(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"license_expression": ["MIT"], "license": "GPL-3.0-only"})
        self._assert_violation(tmp_path, "['MIT']")

    @respx.mock
    def test_npm_field_beside_a_list(self, tmp_path):
        _npm_project(tmp_path)
        _mock_npm(["MIT"], licenses=[{"type": "GPL-3.0-only"}])
        self._assert_violation(tmp_path, "['MIT']")

    @respx.mock
    def test_pom_url(self, tmp_path):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom("Acme terms", url=self._GPL3_URL)
        self._assert_violation(tmp_path, "Acme terms")

    @respx.mock
    def test_pom_scan(self, tmp_path):
        _maven_project(tmp_path, "MIT")
        _mock_maven_pom("Commercial License", url="https://example.com/license")
        respx.get(_DEPS_DEV_MAVEN).mock(
            return_value=httpx.Response(200, json={"licenses": ["GPL-3.0-only"]})
        )
        self._assert_violation(tmp_path, "Commercial License", "Proprietary")

    @respx.mock
    def test_nuget_url(self, tmp_path):
        _nuget_project(tmp_path)
        _mock_nuspec("Acme terms", self._GPL3_URL)
        self._assert_violation(tmp_path, "Acme terms")

    @respx.mock
    def test_nuget_scan(self, tmp_path):
        _nuget_project(tmp_path)
        _mock_nuspec("Acme terms", "https://example.com/license")
        respx.get(_DEPS_DEV_NUGET).mock(
            return_value=httpx.Response(200, json={"licenses": ["GPL-3.0-only"]})
        )
        self._assert_violation(tmp_path, "Acme terms")

    @pytest.mark.parametrize(
        ("project_license", "classifiers", "verdict", "exit_code"),
        [
            # A warning for the project.
            (
                "MIT",
                ["License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)"],
                "warning",
                0,
            ),
            # A license the project can take: the terms are still unread.
            ("MIT", [_MIT_CLASSIFIER], "unknown", 0),
            ("GPL-3.0-only", [_GPL3_CLASSIFIER], "unknown", 0),
            # Several classifiers, that do not say they are a choice: under one
            # of the two readings the project could take MIT.
            ("MIT", [_MIT_CLASSIFIER, _GPL3_CLASSIFIER], "unknown", 0),
            ("MIT", [_GPL3_CLASSIFIER, _AGPL3_CLASSIFIER], "incompatible", 1),
            # It names nothing either.
            ("MIT", ["License :: Other/Proprietary License"], "unknown", 0),
        ],
    )
    @respx.mock
    def test_verdict_of_the_second_source(
        self, tmp_path, project_license, classifiers, verdict, exit_code
    ):
        _pypi_project(tmp_path, project_license)
        _mock_pypi({"license": "Acme terms", "classifiers": classifiers})
        code, dep = _check(tmp_path, "--no-strict")
        assert (code, dep["verdict"]) == (exit_code, verdict)
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", "Acme terms")
        assert _check(tmp_path)[0] == 1

    @respx.mock
    def test_review_overrides_both(self, tmp_path):
        _pypi_project(tmp_path)
        _mock_pypi({"license": "Acme terms", "classifiers": [_GPL3_CLASSIFIER]})
        (tmp_path / "licenseal.review.toml").write_text(
            '[[review]]\necosystem = "python"\npackage = "dep"\nversion = "1.0.0"\n'
            'license = "MIT"\nreason = "read"\n'
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert (dep["license"], dep["verdict"]) == ("MIT", "compatible")


_WHEEL = "https://files.pythonhosted.org/packages/aa/bb/dep-1.0.0-py3-none-any.whl"


def _pinned_pypi_release(tmp_path, info: dict, sidecar: str | None) -> respx.Route:
    """A pinned release with ``info``, the metadata of its wheel (``None``: no
    wheel), and a newer release under MIT. Returns the route of the latter."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "0.1.0"\nlicense = "MIT"\n'
        'dependencies = ["dep==1.0.0"]\n'
    )
    urls = [] if sidecar is None else [{"packagetype": "bdist_wheel", "url": _WHEEL}]
    respx.get("https://pypi.org/pypi/dep/1.0.0/json").mock(
        return_value=httpx.Response(
            200,
            json={"info": {"version": "1.0.0", "requires_dist": [], **info}, "urls": urls},
        )
    )
    respx.get(_WHEEL + ".metadata").mock(return_value=httpx.Response(200, text=sidecar or ""))
    return respx.get("https://pypi.org/pypi/dep/json").mock(
        return_value=httpx.Response(200, json={"info": {"version": "2.0.0", "license": "MIT"}})
    )


class TestLongLicenseExpression:
    """A license expression is read as one at any length. The rule for a pasted
    license text is the legacy license field's."""

    # Longer than an expression that is read, with copyleft at its end.
    _EXPRESSION = " AND ".join(["MIT", "BSD-3-Clause", "ISC"] * 50 + ["GPL-3.0-only"])

    @pytest.mark.parametrize(
        ("beside", "verdict"),
        [
            ({}, "unknown"),
            ({"license": "MIT"}, "unknown"),
            ({"classifiers": [_MIT_CLASSIFIER]}, "unknown"),
            ({"classifiers": [_GPL3_CLASSIFIER]}, "incompatible"),
            # Each of the two is a source of its own.
            ({"license": "MIT", "classifiers": [_GPL3_CLASSIFIER]}, "incompatible"),
            ({"license": "GPL-3.0-only", "classifiers": [_MIT_CLASSIFIER]}, "incompatible"),
            ({"license": "MIT/GPL-3.0-only", "classifiers": [_MIT_CLASSIFIER]}, "unknown"),
        ],
    )
    @respx.mock
    def test_no_other_source_replaces_it(self, tmp_path, beside, verdict):
        latest = _pinned_pypi_release(
            tmp_path, {"license_expression": self._EXPRESSION, **beside}, None
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", self._EXPRESSION)
        assert (dep["verdict"], dep["estimated"]) == (verdict, [])
        assert not latest.called

    @respx.mock
    def test_expression_on_many_lines_is_read(self, tmp_path):
        expression = " AND\n".join(["MIT", "BSD-3-Clause", "ISC"] * 15 + ["GPL-3.0-only"])
        _pinned_pypi_release(tmp_path, {"license_expression": expression, "license": "MIT"}, None)
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "BSD-3-Clause AND GPL-3.0-only AND ISC AND MIT"
        assert dep["verdict"] == "incompatible"

    @respx.mock
    def test_wheel_metadata(self, tmp_path):
        latest = _pinned_pypi_release(
            tmp_path,
            {},
            f"Metadata-Version: 2.4\nLicense: MIT\nLicense-Expression: {self._EXPRESSION}\n\n",
        )
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert (dep["license"], dep["license_raw"]) == ("UNKNOWN", self._EXPRESSION)
        assert not latest.called


class TestWheelMetadataBesideADeclaration:
    """The metadata of a release's wheel is one more second source beside a
    license its JSON declares in words nobody can read."""

    @pytest.mark.parametrize(
        ("info", "sidecar", "license_id", "verdict"),
        [
            ({"license": "MIT (non-commercial use only)"}, "License: MIT", "UNKNOWN", "unknown"),
            ({"license": "Acme terms"}, "License-Expression: MIT", "UNKNOWN", "unknown"),
            ({"license": "Acme terms"}, "License: GPL-3.0-only", "UNKNOWN", "incompatible"),
            # What it permits takes nothing from the classifier.
            (
                {"license": "MIT (non-commercial use only)", "classifiers": [_GPL3_CLASSIFIER]},
                "License: MIT",
                "UNKNOWN",
                "incompatible",
            ),
            # A family takes its version, and no other license.
            ({"license": "LGPL"}, "License-Expression: LGPL-2.1-only", "LGPL-2.1-only", "warning"),
            ({"license": "LGPL"}, "License-Expression: MIT", "LGPL", "warning"),
            ({"license": "LGPL"}, "License: GPL-3.0-only", "LGPL", "incompatible"),
            # A field that declares nothing leaves the answer to it.
            ({"license": "Dual License"}, "License: MIT", "MIT", "compatible"),
        ],
    )
    @respx.mock
    def test_it_never_replaces_the_declaration(self, tmp_path, info, sidecar, license_id, verdict):
        latest = _pinned_pypi_release(tmp_path, info, f"Metadata-Version: 2.4\n{sidecar}\n\n")
        _, dep = _check(tmp_path)
        assert (dep["license"], dep["verdict"], dep["estimated"]) == (license_id, verdict, [])
        assert not latest.called

    @pytest.mark.parametrize(
        ("headers", "license_id", "raw", "verdict"),
        [
            (
                "License: MIT\nLicense: GPL-3.0-only",
                "UNKNOWN",
                "['MIT', 'GPL-3.0-only']",
                "unknown",
            ),
            (
                "License-Expression: MIT\nLicense-Expression: MIT AND\n GPL-3.0-only",
                "UNKNOWN",
                "['MIT', 'MIT AND GPL-3.0-only']",
                "unknown",
            ),
            # Another source can only make the verdict stricter.
            (
                f"License: MIT\nLicense: ISC\nClassifier: {_GPL3_CLASSIFIER}",
                "UNKNOWN",
                "['MIT', 'ISC']",
                "incompatible",
            ),
            ("License: MIT\nLicense: MIT", "MIT", "MIT", "compatible"),
            ("License-Expression: MIT\nLicense-Expression: MIT", "MIT", "MIT", "compatible"),
        ],
    )
    @respx.mock
    def test_header_that_is_there_twice_is_read_when_both_agree(
        self, tmp_path, headers, license_id, raw, verdict
    ):
        latest = _pinned_pypi_release(tmp_path, {}, f"Metadata-Version: 2.4\n{headers}\n\n")
        _, dep = _check(tmp_path)
        assert (dep["license"], dep["license_raw"], dep["verdict"]) == (license_id, raw, verdict)
        assert not latest.called

    @respx.mock
    def test_the_same_words_in_both_are_one_source(self, tmp_path):
        _pinned_pypi_release(
            tmp_path, {"license": "LGPL"}, "Metadata-Version: 2.1\nLicense: LGPL\n"
        )
        _, dep = _check(tmp_path)
        assert (dep["license"], dep["verdict"]) == ("LGPL", "warning")
        assert "second source" not in dep["reason"]


class TestFsfListInAGplProject:
    """A copyleft license the FSF's list names as GPL-incompatible is a
    violation in a GPL project, not the warning for two copyleft families."""

    @pytest.mark.parametrize(
        ("declared", "verdict", "exit_code"),
        [
            ("OSL-3.0", "incompatible", 1),
            ("AGPL-1.0-only", "incompatible", 1),
            ("LPPL-1.3c", "incompatible", 1),
            ("EUPL-1.2", "warning", 0),
        ],
    )
    @respx.mock
    def test_check_exit_code(self, tmp_path, declared, verdict, exit_code):
        _npm_project(tmp_path, "GPL-3.0-only")
        _mock_npm(declared)
        code, dep = _check(tmp_path, "--no-strict")
        assert (code, dep["license"], dep["verdict"]) == (exit_code, declared, verdict)


class TestSpellingOfAnExpression:
    """An exception identifier in any case, and a choice written in lower
    case or in a list, come out as the expression they stand for."""

    @respx.mock
    def test_exception_in_another_case(self, tmp_path):
        _npm_project(tmp_path)
        _mock_npm("GPL-2.0-only WITH classpath-exception-2.0")
        _, dep = _check(tmp_path)
        assert dep["license"] == "GPL-2.0-only WITH Classpath-exception-2.0"
        assert (dep["risk"], dep["verdict"]) == ("weak-copyleft", "warning")

    @pytest.mark.parametrize(
        "declared",
        [
            "AGPL-3.0-only OR Commercial",
            "AGPL-3.0 or commercial",
            "AGPL-3.0 or proprietary",
            "AGPL-3.0-only; Proprietary",
        ],
    )
    @respx.mock
    def test_custom_choice_beside_copyleft(self, tmp_path, declared):
        _npm_project(tmp_path)
        _mock_npm(declared)
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["verdict"] == "incompatible"


class TestDepsDevNonStandardBesideALicense:
    """A deps.dev array that mixes a license with its ``non-standard`` marker
    is no answer: the license it names is only part of what applies."""

    @pytest.mark.parametrize(
        "licenses",
        [
            ["Apache-2.0", "non-standard"],
            ["non-standard", "Apache-2.0"],
            ["non-standard OR Apache-2.0"],
        ],
    )
    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_dependency_with_its_own_registry_is_resolved_there(self, tmp_path, licenses):
        _npm_project(tmp_path)
        _mock_batch("NPM", "dep", "1.0.0", licenses)
        _mock_npm("GPL-3.0-only")
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "GPL-3.0-only"
        assert dep["license_raw"] == "GPL-3.0-only"
        assert dep["verdict"] == "incompatible"

    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_array_without_the_marker_is_the_control(self, tmp_path):
        # The batch answer is used and the registry is not asked: no route
        # for it is mocked.
        _npm_project(tmp_path)
        _mock_batch("NPM", "dep", "1.0.0", ["Apache-2.0"])
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["license"] == "Apache-2.0"

    @pytest.mark.parametrize(
        "licenses",
        [
            ["Apache-2.0", "non-standard"],
            ["non-standard", "MIT"],
            ["non-standard"],
            ["non-standard OR MIT"],
        ],
    )
    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_go_module_has_no_other_source_and_is_unknown(self, tmp_path, licenses):
        _declare_project_license(tmp_path, "MIT")
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n"
        )
        _mock_batch("GO", "example.com/dep", "v1.0.0", licenses)
        exit_code, dep = _check(tmp_path)
        assert exit_code == 1
        assert dep["license"] == "UNKNOWN"
        assert dep["license_raw"] == ""
        assert dep["verdict"] == "unknown"
        code, _ = _check(tmp_path, "--no-strict")
        assert code == 0


class TestDepsDevAnswerForSomethingElse:
    """A deps.dev answer whose ``versionKey`` names another version or package
    than the one asked for says nothing of the dependency."""

    @staticmethod
    def _mock_batch(asked: tuple[str, str, str], answered: dict[str, str]) -> None:
        body = _batch_response(*asked, ["Apache-2.0"])
        version = body["responses"][0]["version"]
        version["versionKey"] = {**version["versionKey"], **answered}
        respx.post("https://api.deps.dev/v3alpha/versionbatch").respond(json=body)

    @pytest.mark.parametrize(
        "answered", [{"version": "2.0.0"}, {"name": "other"}, {"system": "PYPI"}]
    )
    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_batch_entry_is_ignored_and_the_registry_is_asked(self, tmp_path, answered):
        _npm_project(tmp_path)
        self._mock_batch(("NPM", "dep", "1.0.0"), answered)
        _mock_npm("GPL-3.0-only")
        exit_code, dep = _check(tmp_path, "--no-strict")
        assert exit_code == 1
        assert dep["license"] == "GPL-3.0-only"
        assert dep["resolved_version"] == "1.0.0"

    @pytest.mark.parametrize(
        ("answered", "license_id"), [("v1.0.0", "MIT"), ("v2.0.0", "UNKNOWN"), (None, "MIT")]
    )
    @pytest.mark.no_default_deps_dev_mock
    @respx.mock
    def test_go_module_is_asked_for_by_itself(self, tmp_path, answered, license_id):
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n"
        )
        self._mock_batch(("GO", "example.com/dep", "v1.0.0"), {"version": "v3.0.0"})
        key = {"versionKey": {"version": answered}} if answered else {}
        respx.get(
            "https://api.deps.dev/v3/systems/GO/packages/example.com%2Fdep/versions/v1.0.0"
        ).respond(json={**key, "licenses": ["MIT"]})
        _, dep = _check(tmp_path)
        assert dep["license"] == license_id
        assert dep["resolved_version"] == "v1.0.0"


class TestCranFileLicenseTerms:
    """``<license> + file LICENSE`` in the CRAN index: the file is never
    fetched, and on a license other than MIT or BSD its terms stay in the
    result as an unknown operand."""

    @staticmethod
    def _r_project(tmp_path, project_license: str = "MIT + file LICENSE") -> None:
        (tmp_path / "DESCRIPTION").write_text(
            f"Package: app\nVersion: 0.1.0\nLicense: {project_license}\nImports: dep\n"
        )

    @staticmethod
    def _mock_index(declared: str) -> None:
        respx.get("https://cran.r-project.org/src/contrib/PACKAGES").mock(
            return_value=httpx.Response(
                200, text=f"Package: dep\nVersion: 1.0.0\nLicense: {declared}\n"
            )
        )

    @pytest.mark.parametrize(
        "declared, extra_args, exit_code, license_id, verdict",
        [
            ("MIT + file LICENSE", [], 0, "MIT", "compatible"),
            ("BSD_3_clause + file LICENSE", [], 0, "BSD-3-Clause", "compatible"),
            ("Apache License (== 2.0)", [], 0, "Apache-2.0", "compatible"),
            (
                "Apache License (== 2.0) + file LICENSE",
                [],
                1,
                "Apache-2.0 AND UNKNOWN",
                "unknown",
            ),
            (
                "Apache License (== 2.0) + file LICENSE",
                ["--no-strict"],
                0,
                "Apache-2.0 AND UNKNOWN",
                "unknown",
            ),
            # A license that is a violation without the file is one with it.
            (
                "GPL-3 + file LICENSE",
                ["--no-strict"],
                1,
                "GPL-3.0-only AND UNKNOWN",
                "incompatible",
            ),
        ],
    )
    @respx.mock
    def test_check_exit_code(self, tmp_path, declared, extra_args, exit_code, license_id, verdict):
        self._r_project(tmp_path)
        self._mock_index(declared)
        code, dep = _check(tmp_path, *extra_args)
        assert code == exit_code
        assert dep["license"] == license_id
        assert dep["license_raw"] == declared
        assert dep["verdict"] == verdict

    @respx.mock
    def test_project_license_with_a_file_is_its_named_license(self, tmp_path):
        # The terms a project adds for its own users do not change which
        # dependencies it can take.
        self._r_project(tmp_path, "GPL-3 + file LICENSE")
        self._mock_index("GPL-3")
        result = CliRunner().invoke(
            main, ["check", "--path", str(tmp_path), "--no-transitive", "-f", "json"]
        )
        assert result.exit_code == 0
        data = json.loads(result.output[result.output.index("{") :])
        assert data["project_license"] == "GPL-3.0-only"
        assert data["dependencies"][0]["verdict"] == "compatible"


class TestUnrecognizedArmOfTheProjectLicense:
    """A dual-licensed project is judged against every arm it offers. An arm
    licenseal does not recognize is the strictest one, like ``Proprietary``."""

    @pytest.mark.parametrize(
        "project_license, exit_code, verdict",
        [
            ("AGPL-3.0-only OR Commercial", 1, "incompatible"),
            ("Commercial OR AGPL-3.0-only", 1, "incompatible"),
            # The same project spelled with the arm licenseal knows.
            ("AGPL-3.0-only OR Proprietary", 1, "incompatible"),
            # Controls: one license, and two recognized arms.
            ("AGPL-3.0-only", 0, "compatible"),
            ("AGPL-3.0-only OR GPL-3.0-only", 0, "compatible"),
        ],
    )
    @respx.mock
    def test_copyleft_dependency(self, tmp_path, project_license, exit_code, verdict):
        _npm_project(tmp_path, project_license)
        _mock_npm("GPL-3.0-only")
        result = CliRunner().invoke(
            main,
            ["check", "--path", str(tmp_path), "--no-transitive", "--no-strict", "-f", "json"],
        )
        assert result.exit_code == exit_code
        data = json.loads(result.output[result.output.index("{") :])
        assert data["dependencies"][0]["verdict"] == verdict

    @respx.mock
    def test_permissive_dependency_clears_every_arm(self, tmp_path):
        _npm_project(tmp_path, "AGPL-3.0-only OR Commercial")
        _mock_npm("MIT")
        exit_code, dep = _check(tmp_path)
        assert exit_code == 0
        assert dep["verdict"] == "compatible"
