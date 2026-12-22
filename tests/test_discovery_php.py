"""Tests for PHP / Composer ``composer.json`` discovery."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.php.composer_json import (
    _license_field_to_raw,
    detect_project_license_composer_json,
    discover_composer_dependencies,
)
from licenseal.models import DependencyGroup, Ecosystem
from tests._helpers import _check_json, _gaps, _write

_FIXTURES = Path(__file__).parent / "fixtures" / "composer"


class TestPlatformPackages:
    """Platform pseudo-packages never contain a ``/``. A vendor that merely
    starts with a platform prefix is an ordinary, installable package."""

    def test_platform_names_are_not_dependencies(self, tmp_path):
        (tmp_path / "composer.json").write_text(
            json.dumps(
                {
                    "require": {
                        "php": "^8.1",
                        "PHP": "^8.1",
                        "php-64bit": "*",
                        "php-ipv6": "*",
                        "ext-mbstring": "*",
                        "ext-json": "*",
                        "lib-openssl": "*",
                        "hhvm": "*",
                        "composer-plugin-api": "^2.0",
                        "composer-runtime-api": "^2.0",
                        "real-vendor/real-lib": "^1.0",
                    }
                }
            )
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["real-vendor/real-lib"]

    def test_vendor_starting_with_a_platform_prefix_is_a_dependency(self, tmp_path):
        (tmp_path / "composer.json").write_text(
            json.dumps(
                {
                    "require": {
                        "php": "^8.1",
                        "php-vendor/client": "^1.0",
                        "ext-vendor/bridge": "^2.0",
                        "lib-vendor/toolkit": "^3.0",
                        "PHP-Vendor/Mixed-Case": "^4.0",
                    },
                    "require-dev": {"php-vendor/dev-tool": "^5.0"},
                }
            )
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: (d.version_constraint, d.group) for d in deps} == {
            "php-vendor/client": ("^1.0", DependencyGroup.PROD),
            "ext-vendor/bridge": ("^2.0", DependencyGroup.PROD),
            "lib-vendor/toolkit": ("^3.0", DependencyGroup.PROD),
            "PHP-Vendor/Mixed-Case": ("^4.0", DependencyGroup.PROD),
            "php-vendor/dev-tool": ("^5.0", DependencyGroup.DEV),
        }


class TestLicenseFieldToRaw:
    def test_bare_string(self):
        assert _license_field_to_raw("MIT") == "MIT"

    def test_single_entry_array(self):
        assert _license_field_to_raw(["MIT"]) == "MIT"

    def test_multi_entry_array_is_disjunctive(self):
        # Composer schema: array semantics = "consumer picks one" = OR.
        assert _license_field_to_raw(["MIT", "Apache-2.0"]) == "MIT OR Apache-2.0"

    def test_empty_array(self):
        assert _license_field_to_raw([]) == ""

    def test_empty_string(self):
        assert _license_field_to_raw("") == ""

    def test_non_string_entries_dropped(self):
        assert _license_field_to_raw(["MIT", None, 42, ""]) == "MIT"

    def test_unsupported_type_returns_empty(self):
        assert _license_field_to_raw({"name": "MIT"}) == ""
        assert _license_field_to_raw(None) == ""


class TestDiscoverComposerDependencies:
    def test_simple_fixture_emits_require_and_dev(self):
        deps, filtered = discover_composer_dependencies(_FIXTURES / "simple")
        assert filtered == 0

        prod_names = {d.name for d in deps if d.group == DependencyGroup.PROD}
        dev_names = {d.name for d in deps if d.group == DependencyGroup.DEV}

        assert "vendor-a/lib-one" in prod_names
        assert "vendor-b/lib-two" in prod_names
        assert "vendor-c/proprietary-lib" in prod_names
        assert "vendor-d/dev-tool" in dev_names

    def test_platform_packages_filtered(self):
        deps, _ = discover_composer_dependencies(_FIXTURES / "simple")
        names = {d.name for d in deps}
        assert "php" not in names
        assert "ext-mbstring" not in names

    def test_ecosystem_and_source_stamped(self):
        deps, _ = discover_composer_dependencies(_FIXTURES / "simple")
        for dep in deps:
            assert dep.ecosystem == Ecosystem.PHP
            assert dep.source == "composer.json"

    def test_version_constraints_preserved(self):
        deps, _ = discover_composer_dependencies(_FIXTURES / "simple")
        by_name = {d.name: d.version_constraint for d in deps}
        assert by_name["vendor-a/lib-one"] == "^1.2"
        assert by_name["vendor-b/lib-two"] == "^2.0"

    def test_monorepo_finds_nested_manifests(self):
        deps, _ = discover_composer_dependencies(_FIXTURES / "monorepo")
        # Root composer.json declares vendor-a/lib-one; nested apps/api
        # composer.json declares vendor-b/lib-two + vendor-d/dev-tool.
        names = {d.name for d in deps}
        assert "vendor-a/lib-one" in names
        assert "vendor-b/lib-two" in names
        assert "vendor-d/dev-tool" in names
        sources = {d.source for d in deps}
        # Nested manifest's source path uses forward-slash POSIX form.
        assert "composer.json" in sources
        assert any("apps/api/composer.json" in s for s in sources)

    def test_packages_without_vendor_slash_skipped(self, tmp_path):
        # Non-vendor/package names aren't real Composer packages — skip them.
        # (Composer would reject the manifest; tolerate gracefully here.)
        (tmp_path / "composer.json").write_text(
            json.dumps({"require": {"badname-no-slash": "^1.0"}})
        )
        deps, _ = discover_composer_dependencies(tmp_path)
        assert deps == []

    def test_malformed_json_skipped(self, tmp_path):
        (tmp_path / "composer.json").write_text("{this is not json")
        deps, filtered = discover_composer_dependencies(tmp_path)
        assert deps == []
        assert filtered == 0

    def test_missing_require_blocks_yields_no_deps(self, tmp_path):
        (tmp_path / "composer.json").write_text(json.dumps({"name": "x/y"}))
        deps, _ = discover_composer_dependencies(tmp_path)
        assert deps == []

    def test_non_dict_root_skipped(self, tmp_path):
        (tmp_path / "composer.json").write_text(json.dumps(["not", "a dict"]))
        deps, _ = discover_composer_dependencies(tmp_path)
        assert deps == []

    def test_non_string_require_value_is_unconstrained_and_a_gap(self, tmp_path):
        # The package is still declared, so it stays in the scan; only the
        # constraint is unreadable, and that is on record.
        manifest = tmp_path / "composer.json"
        manifest.write_text(json.dumps({"require": {"vendor/pkg": 42}}))
        with collect_read_diagnostics() as diags:
            deps, _ = discover_composer_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [("vendor/pkg", "")]
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [
            (manifest, 'an entry of "require" has an unexpected type; ignored', True)
        ]


class TestDetectProjectLicenseComposerJson:
    def test_simple_fixture(self):
        assert detect_project_license_composer_json(_FIXTURES / "simple" / "composer.json") == "MIT"

    def test_array_license_joined_with_or(self):
        manifest = _FIXTURES / "manifest_only" / "composer.json"
        assert detect_project_license_composer_json(manifest) == "MIT OR Apache-2.0"

    def test_missing_license_returns_empty(self, tmp_path):
        (tmp_path / "composer.json").write_text(json.dumps({"require": {}}))
        assert detect_project_license_composer_json(tmp_path / "composer.json") == ""

    def test_malformed_json_returns_empty(self, tmp_path):
        (tmp_path / "composer.json").write_text("not json")
        assert detect_project_license_composer_json(tmp_path / "composer.json") == ""

    def test_non_dict_root_returns_empty(self, tmp_path):
        (tmp_path / "composer.json").write_text(json.dumps([1, 2, 3]))
        assert detect_project_license_composer_json(tmp_path / "composer.json") == ""


def _composer(path: Path, **fields: object) -> Path:
    return _write(path / "composer.json", json.dumps(fields))


def _found(project: Path, **kwargs: bool) -> tuple[set[tuple[str, str, str]], int, set]:
    """``(name, source, origin)`` of each dependency, how many are own code, and the gaps."""
    with collect_read_diagnostics() as diags:
        deps, filtered = discover_composer_dependencies(project, **kwargs)
    return {(d.name, d.source, d.origin) for d in deps}, filtered, _gaps(diags)


_FORK_URL = "https://git.example.org/acme/fork.git"
_VCS = {"type": "vcs", "url": _FORK_URL}
_LOCKED_FORK = {
    "name": "acme/fork",
    "version": "1.0.0",
    "source": {"type": "git", "url": _FORK_URL, "reference": "abc"},
}


def _repository_gap(*kinds: str) -> str:
    listed = ", ".join(f"`{kind}`" for kind in kinds)
    return (
        f"declares repositories ({listed}) without naming their packages, and no composer.lock "
        "was read for it: those packages cannot be told from registry packages and may have "
        "been resolved from Packagist"
    )


class TestPathRepositoryUrl:
    """A ``path`` repository holds the directories ``glob()`` finds for its URL."""

    @pytest.mark.parametrize(
        ("url", "directory", "held"),
        [
            ("packages/core", "packages/core", True),
            ("packages/*", "packages/core", True),
            ("./packages/*/", "packages/core", True),
            ("packages\\*", "packages/core", True),
            ("libs/../packages/*", "packages/core", True),
            ("*/*", "packages/core", True),
            ("packages/c?r[a-e]", "packages/core", True),
            ("packages/{api,core}", "packages/core", True),
            ("packages/{api,{web,core}}", "packages/core", True),
            ("{libs,packages}/{api,co*}", "packages/core", True),
            ("packages/.i*", "packages/.internal", True),
            # A wildcard stays within one segment, and takes no hidden name.
            ("packages/*", "packages/core/tests/stub", False),
            ("*", "packages/core", False),
            ("packages/*", "packages/.internal", False),
            ("packages/{api,web}", "packages/core", False),
            ("packages/{core", "packages/core", False),
            ("Packages/*", "packages/core", False),
            ("/packages/*", "packages/core", False),
            ("", "packages/core", False),
        ],
    )
    def test_requirement_on_a_package_it_holds_is_own_code(self, tmp_path, url, directory, held):
        _composer(tmp_path, repositories=[{"type": "path", "url": url}], require={"acme/core": "*"})
        _composer(tmp_path / directory, name="Acme/Core")
        deps, filtered, _ = _found(tmp_path)
        assert deps == (set() if held else {("acme/core", "composer.json", "")})
        assert filtered == held

    def test_url_is_taken_from_the_directory_of_its_file(self, tmp_path):
        _composer(
            tmp_path / "apps" / "web",
            repositories=[{"type": "path", "url": "../../packages/*"}],
            require={"acme/core": "*"},
        )
        _composer(tmp_path / "packages" / "core", name="acme/core")
        assert _found(tmp_path) == (set(), 1, set())

    @pytest.mark.parametrize("url", ["packages/" + "{a,b}" * 30, "packages/{a}" + "b" * 5000])
    def test_url_that_stands_for_too_many_paths_is_a_gap(self, tmp_path, url):
        manifest = _composer(
            tmp_path, repositories=[{"type": "path", "url": url}], require={"acme/core": "*"}
        )
        deps, _, gaps = _found(tmp_path)
        assert deps == {("acme/core", "composer.json", "")}
        reason = f"references {url!r}, which stands for too many paths; not followed"
        assert gaps == {(manifest, reason)}

    @pytest.mark.parametrize(
        "url", ["packages/{core,missing}", "{packages,vendor/acme}/*", "/srv/packages/*"]
    )
    def test_choice_the_scan_does_not_read_is_a_gap(self, tmp_path, url):
        # The package that is looked up may be one of that directory.
        manifest = _composer(
            tmp_path, repositories=[{"type": "path", "url": url}], require={"acme/lib": "*"}
        )
        _composer(tmp_path / "packages" / "core", name="acme/core")
        _composer(tmp_path / "vendor" / "acme" / "lib", name="acme/lib")
        deps, _, gaps = _found(tmp_path)
        assert deps == {("acme/lib", "composer.json", "")}
        assert gaps == {(manifest, _repository_gap("path"))}

    def test_name_of_the_wrong_type_is_a_gap(self, tmp_path):
        _composer(
            tmp_path,
            repositories=[{"type": "path", "url": "packages/*"}],
            require={"acme/core": "*"},
        )
        own = _composer(tmp_path / "packages" / "core", name=["acme/core"])
        deps, _, gaps = _found(tmp_path)
        assert deps == {("acme/core", "composer.json", "")}
        assert gaps == {(own, '"name" has an unexpected type; ignored')}


class TestPackageOfAMonorepo:
    """A package held by another composer.json is installed from that file's repositories."""

    _HOLDS = {"type": "path", "url": "packages/*"}

    def test_requirement_on_a_sibling_is_own_code(self, tmp_path):
        _composer(tmp_path, repositories=[self._HOLDS], require={"acme/api": "*"})
        _composer(tmp_path / "packages" / "core", name="acme/core")
        _composer(tmp_path / "packages" / "api", name="acme/api", require={"acme/core": "*"})
        # Not one of the packages the root holds: it is installed by itself.
        _composer(tmp_path / "tools", name="acme/tools", require={"acme/core": "*"})
        assert _found(tmp_path) == ({("acme/core", "tools/composer.json", "")}, 2, set())

    def test_inline_package_of_the_holder(self, tmp_path):
        inline = {"type": "package", "package": {**_LOCKED_FORK}}
        _composer(tmp_path, repositories=[self._HOLDS, inline])
        _composer(tmp_path / "packages" / "api", name="acme/api", require={"acme/fork": "*"})
        origin = f"git+{_FORK_URL}@abc"
        assert _found(tmp_path)[0] == {("acme/fork", "packages/api/composer.json", origin)}

    def test_what_the_package_says_itself_comes_first(self, tmp_path):
        inline = {"type": "package", "package": {**_LOCKED_FORK}}
        _composer(tmp_path, repositories=[self._HOLDS, inline])
        api = tmp_path / "packages" / "api"
        _composer(api, name="acme/api", require={"acme/fork": "*"})
        registry = {"name": "acme/fork", "version": "1.0.0"}
        _write(api / "composer.lock", json.dumps({"packages": [registry]}))
        assert _found(tmp_path)[0] == {("acme/fork", "packages/api/composer.json", "")}

    def test_unmapped_repository_of_the_holder_is_a_gap_there(self, tmp_path):
        # The root itself requires nothing the repository could provide.
        root = _composer(tmp_path, repositories=[self._HOLDS, _VCS], require={"acme/api": "*"})
        api = tmp_path / "packages" / "api"
        _composer(api, name="acme/api", require={"acme/fork": "*"})
        row = {("acme/fork", "packages/api/composer.json", "")}
        assert _found(tmp_path) == (row, 1, {(root, _repository_gap("vcs"))})

        # The lockfile of the package names what it requires.
        registry = {"name": "acme/fork", "version": "1.0.0"}
        _write(api / "composer.lock", json.dumps({"packages": [registry]}))
        assert _found(tmp_path) == (row, 1, set())
        (api / "composer.lock").unlink()

        # So does the one of the root.
        _write(tmp_path / "composer.lock", json.dumps({"packages": [_LOCKED_FORK]}))
        origin = f"git+{_FORK_URL}@abc"
        assert _found(tmp_path) == (
            {("acme/fork", "packages/api/composer.json", origin)},
            1,
            set(),
        )


class TestSourceFromTheLockfile:
    """The composer.lock beside a composer.json says where each package came from."""

    def _project(self, tmp_path: Path) -> None:
        _composer(tmp_path, license="MIT", repositories=[_VCS], require={"acme/fork": "1.0.0"})
        _write(
            tmp_path / "composer.lock",
            json.dumps({"packages": [{**_LOCKED_FORK, "license": ["MIT"]}]}),
        )
        _composer(tmp_path / "sub", require={"acme/fork": "1.0.0"})

    def test_requirement_takes_the_locked_source(self, tmp_path):
        self._project(tmp_path)
        origin = f"git+{_FORK_URL}@abc"
        assert _found(tmp_path) == (
            {("acme/fork", "composer.json", origin), ("acme/fork", "sub/composer.json", "")},
            0,
            set(),
        )

    def test_lockfile_is_not_read_in_a_direct_only_scan(self, tmp_path):
        self._project(tmp_path)
        assert _found(tmp_path, lockfiles_read=False) == (
            {("acme/fork", "composer.json", ""), ("acme/fork", "sub/composer.json", "")},
            0,
            {(tmp_path / "composer.json", _repository_gap("vcs"))},
        )

    @respx.mock
    def test_registry_package_beside_a_locked_fork_is_judged_by_its_own_license(self, tmp_path):
        self._project(tmp_path)
        published = [{"version": "1.0.0", "license": ["GPL-3.0-only"]}]
        respx.get("https://repo.packagist.org/p2/acme/fork.json").mock(
            return_value=httpx.Response(200, json={"packages": {"acme/fork": published}})
        )
        result, data = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 1
        assert {(d["source"], d["origin"], d["license"]) for d in data["dependencies"]} == {
            ("composer.json", f"git+{_FORK_URL}@abc", "UNKNOWN"),
            ("sub/composer.json", "", "GPL-3.0-only"),
        }

    @respx.mock
    def test_own_path_package_does_not_hide_a_registry_package_of_its_name(self, tmp_path):
        _composer(
            tmp_path,
            license="MIT",
            repositories=[{"type": "path", "url": "packages/*"}],
            require={"acme/core": "*"},
        )
        _composer(tmp_path / "packages" / "core", name="acme/core")
        own = {
            "name": "acme/core",
            "version": "dev-main",
            "dist": {"type": "path", "url": "packages/core"},
        }
        _write(tmp_path / "composer.lock", json.dumps({"packages": [own]}))
        _composer(tmp_path / "tools", require={"acme/core": "1.0.0"})
        published = [{"version": "1.0.0", "license": ["GPL-3.0-only"]}]
        respx.get("https://repo.packagist.org/p2/acme/core.json").mock(
            return_value=httpx.Response(200, json={"packages": {"acme/core": published}})
        )
        _, data = _check_json(tmp_path, "--no-require-lockfile")
        assert [(d["source"], d["license"]) for d in data["dependencies"]] == [
            ("tools/composer.json", "GPL-3.0-only")
        ]
