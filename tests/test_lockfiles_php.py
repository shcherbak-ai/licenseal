"""Tests for the PHP ``composer.lock`` parser."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.php.lockfiles import (
    extract_composer_lock_licenses,
    find_composer_lockfiles,
    parse_composer_lockfile,
    read_composer_lock_licenses,
)
from licenseal.models import DependencyGroup, Ecosystem
from tests._helpers import _check_json, _gaps, _write

_FIXTURES = Path(__file__).parent / "fixtures" / "composer"


# The packages the simple fixture's composer.json requires.
_PROD_ROOTS = {"vendor-a/lib-one", "vendor-b/lib-two", "vendor-c/proprietary-lib"}
_DEV_ROOTS = {"vendor-d/dev-tool"}


class TestFindComposerLockfiles:
    def test_finds_composer_lock_in_simple_fixture(self):
        locks = find_composer_lockfiles(_FIXTURES / "simple")
        assert len(locks) == 1
        assert locks[0].name == "composer.lock"

    def test_empty_when_absent(self, tmp_path):
        assert find_composer_lockfiles(tmp_path) == []


class TestParseComposerLockfile:
    def test_prod_packages_with_dev_excluded(self):
        deps, _ = parse_composer_lockfile(
            _FIXTURES / "simple" / "composer.lock",
            prod_root_names=_PROD_ROOTS,
            dev_root_names=_DEV_ROOTS,
            include_dev=False,
        )
        names_by_group: dict[DependencyGroup, set[str]] = {
            DependencyGroup.PROD: set(),
            DependencyGroup.DEV: set(),
        }
        for dep in deps:
            names_by_group[dep.group].add(dep.name)

        # Prod packages from the simple fixture.
        assert {
            "vendor-a/lib-one",
            "vendor-b/lib-two",
            "vendor-c/proprietary-lib",
            "vendor-x/transitive-shared",
        } <= names_by_group[DependencyGroup.PROD]
        # Dev packages should be excluded entirely.
        assert names_by_group[DependencyGroup.DEV] == set()

    def test_dev_included_when_flag_set(self):
        deps, _ = parse_composer_lockfile(
            _FIXTURES / "simple" / "composer.lock",
            prod_root_names=_PROD_ROOTS,
            dev_root_names=_DEV_ROOTS,
            include_dev=True,
        )
        dev_names = {d.name for d in deps if d.group == DependencyGroup.DEV}
        assert "vendor-d/dev-tool" in dev_names
        assert "vendor-y/dev-only-transitive" in dev_names

    def test_direct_vs_transitive_depth(self):
        deps, _ = parse_composer_lockfile(
            _FIXTURES / "simple" / "composer.lock",
            prod_root_names=_PROD_ROOTS,
            dev_root_names=_DEV_ROOTS,
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        # Direct (depth=0) — declared in composer.json.
        assert by_name["vendor-a/lib-one"].depth == 0
        # Transitive (depth=1) — reached through require edges.
        assert by_name["vendor-x/transitive-shared"].depth == 1

    def test_pinned_version_uses_double_equals(self):
        deps, _ = parse_composer_lockfile(
            _FIXTURES / "simple" / "composer.lock",
            prod_root_names=_PROD_ROOTS,
            dev_root_names=_DEV_ROOTS,
            include_dev=True,
        )
        by_name = {d.name: d.version_constraint for d in deps}
        assert by_name["vendor-a/lib-one"] == "==1.2.3"
        assert by_name["vendor-b/lib-two"] == "==2.0.1"

    def test_direct_ancestors_populated_for_transitives(self):
        deps, _ = parse_composer_lockfile(
            _FIXTURES / "simple" / "composer.lock",
            prod_root_names=_PROD_ROOTS,
            dev_root_names=_DEV_ROOTS,
            include_dev=True,
        )
        shared = next(d for d in deps if d.name == "vendor-x/transitive-shared")
        # Reached from both vendor-a/lib-one AND vendor-b/lib-two.
        assert set(shared.direct_ancestors) == {"vendor-a/lib-one", "vendor-b/lib-two"}

    def test_ecosystem_stamped_as_php(self):
        deps, _ = parse_composer_lockfile(
            _FIXTURES / "simple" / "composer.lock",
            prod_root_names=_PROD_ROOTS,
            dev_root_names=_DEV_ROOTS,
            include_dev=True,
        )
        assert all(d.ecosystem == Ecosystem.PHP for d in deps)

    def test_path_source_filtered(self, tmp_path):
        # A ``dist.type == "path"`` entry that points at a directory the scan
        # walks is workspace-local — filter out.
        (tmp_path / "packages" / "sibling").mkdir(parents=True)
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "vendor/workspace-sibling",
                            "version": "dev-main",
                            "dist": {"type": "path", "url": "packages/sibling"},
                            "license": ["MIT"],
                        },
                        {
                            "name": "vendor/regular",
                            "version": "1.0.0",
                            "dist": {"type": "zip", "url": "https://example.com/x.zip"},
                            "license": ["MIT"],
                        },
                    ]
                }
            )
        )
        deps, _ = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names={"vendor/regular"},
            dev_root_names=set(),
            include_dev=False,
        )
        names = {d.name for d in deps}
        assert "vendor/regular" in names
        assert "vendor/workspace-sibling" not in names

    def test_malformed_lockfile_returns_empty(self, tmp_path):
        (tmp_path / "composer.lock").write_text("not json")
        deps, stand_ins = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names=set(),
            dev_root_names=set(),
            include_dev=False,
        )
        assert deps == []
        assert stand_ins == []

    def test_non_dict_root_returns_empty(self, tmp_path):
        (tmp_path / "composer.lock").write_text(json.dumps([1, 2, 3]))
        deps, stand_ins = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names=set(),
            dev_root_names=set(),
            include_dev=False,
        )
        assert deps == []
        assert stand_ins == []

    def test_malformed_dev_entries_are_skipped(self, tmp_path):
        # ``packages-dev`` contains malformed entries (non-dict or dict with
        # non-string name): they are skipped and do not touch the others.
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [{"name": "vendor/x", "version": "1.0", "license": ["MIT"]}],
                    "packages-dev": [
                        "not-a-dict",
                        {"name": None, "version": "1.0", "license": ["MIT"]},
                    ],
                }
            )
        )
        deps, _ = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names={"vendor/x"},
            dev_root_names=set(),
            include_dev=False,
        )
        # vendor/x is the only valid package and gets attributed as PROD.
        assert len(deps) == 1
        assert deps[0].group == DependencyGroup.PROD

    def test_packages_dev_inference_when_dev_flag_absent(self, tmp_path):
        # The packages-dev section alone makes a package dev: Composer writes
        # no ``dev`` boolean on the entry.
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [],
                    "packages-dev": [
                        {
                            "name": "vendor/dev-only",
                            "version": "1.0.0",
                            "license": ["MIT"],
                        }
                    ],
                }
            )
        )
        deps, _ = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names=set(),
            dev_root_names={"vendor/dev-only"},
            include_dev=True,
        )
        assert len(deps) == 1
        assert deps[0].group == DependencyGroup.DEV

    def test_edge_to_vendor_with_platform_prefix_is_kept(self, tmp_path):
        # Platform requirements never contain a ``/``. An edge to a package
        # whose vendor merely starts with ``php-`` / ``ext-`` / ``lib-`` is a
        # real edge: the child keeps its ancestor instead of floating at
        # depth 1 with none.
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "acme/lib",
                            "version": "1.0.0",
                            "license": ["MIT"],
                            "require": {
                                "php": ">=8.1",
                                "php-64bit": "*",
                                "ext-json": "*",
                                "lib-openssl": "*",
                                "php-vendor/client": "^1.0",
                                "ext-vendor/bridge": "^2.0",
                                "lib-vendor/toolkit": "^3.0",
                            },
                        },
                        {"name": "php-vendor/client", "version": "1.2.0", "license": ["MIT"]},
                        {"name": "ext-vendor/bridge", "version": "2.1.0", "license": ["MIT"]},
                        {"name": "lib-vendor/toolkit", "version": "3.4.0", "license": ["MIT"]},
                    ]
                }
            )
        )
        deps, _ = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names={"acme/lib"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert {d.name: (d.depth, d.direct_ancestors) for d in deps} == {
            "acme/lib": (0, ()),
            "php-vendor/client": (1, ("acme/lib",)),
            "ext-vendor/bridge": (1, ("acme/lib",)),
            "lib-vendor/toolkit": (1, ("acme/lib",)),
        }


class TestExtractComposerLockLicenses:
    def test_returns_license_map(self):
        project = _FIXTURES / "simple"
        license_map = extract_composer_lock_licenses(project / "composer.lock", project)
        assert license_map["vendor-a/lib-one", "1.2.3", ""] == "MIT"
        # Multi-license array joined with OR.
        assert license_map["vendor-b/lib-two", "2.0.1", ""] == "MIT OR Apache-2.0"
        # Legacy bare-string license form preserved.
        assert license_map["vendor-d/dev-tool", "3.0.0", ""] == "BSD-3-Clause"
        # Proprietary placeholder passes through.
        assert license_map["vendor-c/proprietary-lib", "1.0.0", ""] == "proprietary"
        # Empty license array → empty raw (resolver falls back to Packagist).
        assert license_map["vendor-x/transitive-shared", "4.5.6", ""] == ""

    def test_missing_file_returns_empty(self, tmp_path):
        assert extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path) == {}

    def test_malformed_returns_empty(self, tmp_path):
        (tmp_path / "composer.lock").write_text("{not json")
        assert extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path) == {}

    def test_non_dict_root_returns_empty(self, tmp_path):
        (tmp_path / "composer.lock").write_text(json.dumps([]))
        assert extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path) == {}

    def test_non_list_packages_field_skipped(self, tmp_path):
        # Defensive: ``packages`` carried as a dict instead of a list.
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": {"name": "wrong shape"},
                    "packages-dev": [{"name": "vendor/x", "version": "1.0", "license": ["MIT"]}],
                }
            )
        )
        license_map = extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path)
        assert license_map == {("vendor/x", "1.0", ""): "MIT"}

    def test_non_dict_entry_in_list_skipped(self, tmp_path):
        # Defensive: list contains a non-dict (string).
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        "not-a-dict",
                        {"name": "vendor/x", "version": "1.0", "license": ["MIT"]},
                    ]
                }
            )
        )
        license_map = extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path)
        assert license_map == {("vendor/x", "1.0", ""): "MIT"}

    def test_non_string_name_or_version_skipped(self, tmp_path):
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {"name": None, "version": "1.0"},
                        {"name": "vendor/x", "version": 1.0},
                    ]
                }
            )
        )
        assert extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path) == {}

    def test_non_string_non_list_license_returns_empty(self, tmp_path):
        # Defensive fallthrough: license field is neither a string nor an
        # array (publisher error / older Composer dialect with a dict).
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "vendor/x",
                            "version": "1.0",
                            "license": {"type": "MIT"},
                        }
                    ]
                }
            )
        )
        license_map = extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path)
        assert license_map == {("vendor/x", "1.0", ""): ""}

    def test_v_prefix_stripped_in_keys(self, tmp_path):
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {"packages": [{"name": "vendor/x", "version": "v3.5.0", "license": ["MIT"]}]}
            )
        )
        license_map = extract_composer_lock_licenses(tmp_path / "composer.lock", tmp_path)
        # Key stored without the decorative ``v`` prefix.
        assert license_map == {("vendor/x", "3.5.0", ""): "MIT"}


class TestLicenseMapOfSeveralLockfiles:
    """The license a lockfile records is that of the package it took, from where it took it."""

    _FORK = "https://git.example.org/fork/lib.git"

    def _project(self, tmp_path: Path, second: dict[str, object], licenses: tuple[str, str]):
        """``a/`` locks acme/lib from Packagist; ``b/`` locks the same version of it."""
        for directory, manifest, license_id in zip("ab", ({}, second), licenses, strict=True):
            _write(
                tmp_path / directory / "composer.json",
                json.dumps({"require": {"acme/lib": "^1.0"}, **manifest}),
            )
            entry = _entry("acme/lib", license=[license_id] if license_id else [])
            if manifest:
                entry["source"] = {"type": "git", "url": self._FORK, "reference": "abc"}
            _write(tmp_path / directory / "composer.lock", json.dumps({"packages": [entry]}))
        _write(tmp_path / "composer.json", json.dumps({"license": "MIT"}))

    @respx.mock
    def test_license_of_a_fork_is_not_that_of_the_registry_package(self, tmp_path):
        fork = {"repositories": [{"type": "vcs", "url": self._FORK}]}
        self._project(tmp_path, fork, ("GPL-3.0-only", "MIT"))
        assert read_composer_lock_licenses(tmp_path) == {
            ("acme/lib", "1.0.0", ""): "GPL-3.0-only",
            ("acme/lib", "1.0.0", f"git+{self._FORK}@abc"): "MIT",
        }
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        assert {(d["origin"], d["license"]) for d in data["dependencies"]} == {
            ("", "GPL-3.0-only"),
            (f"git+{self._FORK}@abc", "UNKNOWN"),
        }
        assert respx.calls.call_count == 0

    @respx.mock
    @pytest.mark.parametrize("licenses", [("MIT", "GPL-3.0-only"), ("MIT", ""), ("", "MIT")])
    def test_lockfiles_that_disagree_are_not_believed(self, tmp_path, licenses):
        self._project(tmp_path, {}, licenses)
        respx.get("https://repo.packagist.org/p2/acme/lib.json").mock(
            return_value=httpx.Response(
                200, json={"packages": {"acme/lib": [{"version": "1.0.0", "license": ["ISC"]}]}}
            )
        )
        _, data = _check_json(tmp_path)
        assert [d["license"] for d in data["dependencies"]] == ["ISC"]

    def test_lockfiles_that_agree_are(self, tmp_path):
        self._project(tmp_path, {}, ("MIT", "MIT"))
        assert read_composer_lock_licenses(tmp_path) == {("acme/lib", "1.0.0", ""): "MIT"}

    def test_own_path_package_is_left_out(self, tmp_path):
        own = _entry("acme/own", dist={"type": "path", "url": "packages/own"})
        (tmp_path / "packages" / "own").mkdir(parents=True)
        _write(tmp_path / "composer.lock", json.dumps({"packages": [own]}))
        assert read_composer_lock_licenses(tmp_path) == {}


class TestParseEdgeCases:
    def test_non_list_packages_field_skipped(self, tmp_path):
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": "wrong shape",
                    "packages-dev": [],
                }
            )
        )
        deps, stand_ins = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names=set(),
            dev_root_names=set(),
            include_dev=False,
        )
        assert deps == []
        assert stand_ins == []

    def test_non_dict_entry_in_list_skipped(self, tmp_path):
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        "not-a-dict",
                        {"name": "vendor/x", "version": "1.0", "license": ["MIT"]},
                    ]
                }
            )
        )
        deps, _ = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names={"vendor/x"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert [d.name for d in deps] == ["vendor/x"]

    def test_non_string_name_or_version_skipped(self, tmp_path):
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {"name": None, "version": "1.0", "license": ["MIT"]},
                        {"name": "vendor/y", "version": 42, "license": ["MIT"]},
                    ]
                }
            )
        )
        deps, stand_ins = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names=set(),
            dev_root_names=set(),
            include_dev=False,
        )
        assert deps == []
        assert stand_ins == []

    def test_source_path_type_also_filtered(self, tmp_path):
        # ``source.type == "path"`` (rather than dist.type) — both shapes
        # signal a local path. A directory the scan walks is
        # workspace-local. A path entry that records no path is not shown to
        # be one: it is a row.
        (tmp_path / "sib").mkdir()
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "vendor/workspace-by-source",
                            "version": "1.0.0",
                            "source": {"type": "path", "url": "sib"},
                            "license": ["MIT"],
                        },
                        {
                            "name": "vendor/pathless",
                            "version": "1.0.0",
                            "dist": {"type": "path"},
                        },
                    ]
                }
            )
        )
        deps, stand_ins = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names={"vendor/workspace-by-source"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert [(d.name, d.origin) for d in deps] == [("vendor/pathless", "unrecorded source")]
        assert stand_ins == []

    def test_path_entry_outside_the_scanned_directory_is_a_row(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        (project / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "vendor/by-dist",
                            "version": "dev-main",
                            "dist": {"type": "path", "url": "../by-dist", "reference": "abc"},
                            "license": ["GPL-3.0-only"],
                        },
                        {
                            "name": "vendor/by-source",
                            "version": "v1.2.0",
                            "source": {"type": "path", "url": "../by-source"},
                        },
                    ]
                }
            )
        )
        deps, _ = parse_composer_lockfile(
            project / "composer.lock",
            prod_root_names={"vendor/by-dist"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert [(d.name, d.version_constraint, d.origin, d.depth) for d in deps] == [
            ("vendor/by-dist", "==dev-main", "../by-dist", 0),
            ("vendor/by-source", "==1.2.0", "../by-source", 1),
        ]

    def test_duplicate_entry_is_seen_only_once(self, tmp_path):
        # Defensive: same (name, version) appearing twice — second
        # occurrence is dropped via the ``seen`` set.
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {"name": "vendor/x", "version": "1.0", "license": ["MIT"]},
                        {"name": "vendor/x", "version": "1.0", "license": ["MIT"]},
                    ]
                }
            )
        )
        deps, _ = parse_composer_lockfile(
            tmp_path / "composer.lock",
            prod_root_names={"vendor/x"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert len(deps) == 1


def _entry(name: str, version: str = "1.0.0", **fields: object) -> dict[str, object]:
    return {"name": name, "version": version, "license": ["MIT"], **fields}


class TestGroupFollowsTheRequirements:
    """``packages-dev`` is a package's group only until a production requirement reaches it."""

    _LOCK = {
        "packages": [_entry("acme/app-lib", require={"php": "^8.1"})],
        "packages-dev": [
            _entry("acme/tool", require={"acme/shared": "^1.0", "acme/tool-only": "^1.0"}),
            _entry("acme/Shared", require={"acme/deep": "^1.0"}),
            _entry("acme/deep"),
            _entry("acme/tool-only"),
        ],
    }

    def _groups(self, tmp_path: Path, prod: set[str], dev: set[str], **kw: bool) -> dict[str, str]:
        lock = _write(tmp_path / "composer.lock", json.dumps(self._LOCK))
        rows, _ = parse_composer_lockfile(
            lock, prod_root_names=prod, dev_root_names=dev, include_dev=kw.get("include_dev", True)
        )
        return {row.name: str(row.group) for row in rows}

    def test_dev_requirement_leaves_the_section_in_charge(self, tmp_path):
        assert self._groups(tmp_path, {"acme/app-lib"}, {"acme/tool"}) == {
            "acme/app-lib": "prod",
            "acme/tool": "dev",
            "acme/Shared": "dev",
            "acme/deep": "dev",
            "acme/tool-only": "dev",
        }

    def test_production_requirement_takes_the_package_and_all_it_requires(self, tmp_path):
        roots = {"acme/app-lib", "acme/shared"}
        assert self._groups(tmp_path, roots, {"acme/tool"}) == {
            "acme/app-lib": "prod",
            "acme/tool": "dev",
            "acme/Shared": "prod",
            "acme/deep": "prod",
            "acme/tool-only": "dev",
        }
        # ``--no-dev`` leaves out the dev rows and no other.
        assert self._groups(tmp_path, roots, {"acme/tool"}, include_dev=False) == {
            "acme/app-lib": "prod",
            "acme/Shared": "prod",
            "acme/deep": "prod",
        }

    def test_required_for_both_is_production(self, tmp_path):
        assert self._groups(tmp_path, {"acme/tool"}, {"acme/tool"}, include_dev=False) == {
            "acme/app-lib": "prod",
            "acme/tool": "prod",
            "acme/Shared": "prod",
            "acme/deep": "prod",
            "acme/tool-only": "prod",
        }

    def test_package_in_both_sections_is_production(self, tmp_path):
        both = {"packages": [_entry("acme/x")], "packages-dev": [_entry("acme/x")]}
        lock = _write(tmp_path / "composer.lock", json.dumps(both))
        rows, _ = parse_composer_lockfile(
            lock, prod_root_names=set(), dev_root_names={"acme/x"}, include_dev=False
        )
        assert [(row.name, row.group) for row in rows] == [("acme/x", DependencyGroup.PROD)]


class TestPackagesThatStandInForOthers:
    """A locked package can replace or provide a name that no entry has."""

    def _parse(self, tmp_path: Path, packages: list[object], prod: set[str]):
        lock = _write(tmp_path / "composer.lock", json.dumps({"packages": packages}))
        rows, stand_ins = parse_composer_lockfile(
            lock, prod_root_names=prod, dev_root_names=set(), include_dev=False
        )
        return (
            {row.name: (row.depth, row.direct_ancestors) for row in rows},
            {(d.name, d.version_constraint) for d in stand_ins},
        )

    @pytest.mark.parametrize("field_name", ["replace", "provide"])
    def test_edges_through_the_name_lead_to_the_package(self, tmp_path, field_name):
        rows, _ = self._parse(
            tmp_path,
            [
                _entry("acme/plugin", require={"Parts/Support": "^1.0"}),
                _entry(
                    "acme/whole",
                    "v1.2.0",
                    require={"acme/below": "^1.0"},
                    **{field_name: {"parts/support": "self.version"}},
                ),
                _entry("acme/below"),
            ],
            {"acme/plugin"},
        )
        assert rows == {
            "acme/plugin": (0, ()),
            "acme/whole": (1, ("acme/plugin",)),
            "acme/below": (1, ("acme/plugin",)),
        }

    def test_direct_requirement_on_the_name_is_one_on_the_package(self, tmp_path):
        whole = _entry(
            "acme/whole",
            "v1.2.0",
            require={"acme/below": "^1.0"},
            replace={"parts/support": "self.version", "parts/http": "1.4.*", "ext-parts": "*"},
            provide={"parts/log": "1.0|2.0"},
        )
        rows, stand_ins = self._parse(tmp_path, [whole, _entry("acme/below")], {"parts/support"})
        assert rows == {"acme/whole": (0, ()), "acme/below": (1, ("acme/whole",))}
        # A platform package is not one a manifest's requirement can name.
        assert stand_ins == {
            ("parts/support", "==1.2.0"),
            ("parts/http", "==1.4.*"),
            ("parts/log", "==1.0|2.0"),
        }

    def test_locked_package_is_not_stood_in_for(self, tmp_path):
        # Two packages can both offer a name. One that is itself locked is what
        # a requirement on it installs.
        rows, stand_ins = self._parse(
            tmp_path,
            [
                _entry("acme/plugin", require={"parts/log": "^1.0"}),
                _entry("acme/other", provide={"parts/log": "1.0"}),
                _entry("parts/log"),
            ],
            {"acme/plugin"},
        )
        assert rows == {
            "acme/plugin": (0, ()),
            "acme/other": (1, ()),
            "parts/log": (1, ("acme/plugin",)),
        }
        assert stand_ins == set()

    def test_production_reaches_a_dev_package_through_the_name(self, tmp_path):
        lock = _write(
            tmp_path / "composer.lock",
            json.dumps(
                {
                    "packages": [_entry("acme/plugin", require={"parts/support": "^1.0"})],
                    "packages-dev": [_entry("acme/whole", replace={"parts/support": "1.2.0"})],
                }
            ),
        )
        rows, _ = parse_composer_lockfile(
            lock, prod_root_names={"acme/plugin"}, dev_root_names=set(), include_dev=False
        )
        assert {row.name for row in rows} == {"acme/plugin", "acme/whole"}

    @pytest.mark.parametrize("value", [["parts/support"], "parts/support", {"parts/support": 1}])
    def test_value_of_the_wrong_type_is_a_gap(self, tmp_path, value):
        with collect_read_diagnostics() as diags:
            rows, _ = self._parse(tmp_path, [_entry("acme/whole", replace=value)], set())
        assert rows == {"acme/whole": (1, ())}
        assert _gaps(diags) == {
            (
                tmp_path / "composer.lock",
                'an entry of "packages" has an unexpected type; ignored',
            )
        }


class TestScan:
    """What the lockfile's own graph changes in a report."""

    @respx.mock
    @pytest.mark.parametrize("flag", ["--no-dev", "--dev"])
    @pytest.mark.parametrize(
        ("root", "nested"),
        [
            # The package was moved without an update of the lockfile.
            ({"require": {"acme/gpl": "^1.0"}}, None),
            # Another composer.json of the repository requires it.
            ({"require-dev": {"acme/gpl": "^1.0"}}, {"require": {"acme/gpl": "^1.0"}}),
        ],
    )
    def test_dev_locked_package_required_for_production_is_judged_as_production(
        self, tmp_path, root, nested, flag
    ):
        _write(tmp_path / "composer.json", json.dumps({"license": "MIT", **root}))
        if nested:
            _write(tmp_path / "packages" / "app" / "composer.json", json.dumps(nested))
        gpl = _entry("acme/gpl", license=["GPL-3.0-only"])
        _write(tmp_path / "composer.lock", json.dumps({"packages": [], "packages-dev": [gpl]}))
        result, data = _check_json(tmp_path, flag)
        assert result.exit_code == 1
        rows = [(d["name"], d["group"], d["verdict"]) for d in data["dependencies"]]
        assert rows == [("acme/gpl", "prod", "incompatible")]
        assert respx.calls.call_count == 0

    @respx.mock
    @pytest.mark.parametrize(
        ("constraint", "expected"),
        [("^1.0", (0, "app/composer.json", [])), ("^2.0", (1, "", []))],
        ids=["met", "not-met"],
    )
    def test_package_that_stands_in_for_a_required_one_names_its_manifest(
        self, tmp_path, constraint, expected
    ):
        manifest = {"license": "MIT", "require": {"parts/support": constraint}}
        _write(tmp_path / "composer.json", json.dumps({"license": "MIT"}))
        _write(tmp_path / "app" / "composer.json", json.dumps(manifest))
        replaced = {"parts/other": "self.version", "parts/support": "self.version"}
        whole = _entry("acme/whole", "1.2.0", replace=replaced)
        _write(tmp_path / "app" / "composer.lock", json.dumps({"packages": [whole]}))
        respx.route(url__regex=r"https://.*").mock(return_value=httpx.Response(404))
        _, data = _check_json(tmp_path)
        (row,) = [d for d in data["dependencies"] if d["name"] == "acme/whole"]
        assert (row["depth"], row["source"], row["direct_ancestors"]) == expected

    @respx.mock
    @pytest.mark.parametrize(
        ("constraint", "covered"), [("^1.0", True), ("*", True), ("^2.0", False)]
    )
    def test_requirement_on_a_replaced_name_is_covered_at_its_version(
        self, tmp_path, constraint, covered
    ):
        require = {"acme/whole": "^1.0", "parts/support": constraint}
        _write(tmp_path / "composer.json", json.dumps({"license": "MIT", "require": require}))
        whole = _entry("acme/whole", "1.2.0", replace={"parts/support": "self.version"})
        _write(tmp_path / "composer.lock", json.dumps({"packages": [whole]}))
        asked = respx.get("https://repo.packagist.org/p2/parts/support.json").mock(
            return_value=httpx.Response(404)
        )
        result, data = _check_json(tmp_path)
        names = [d["name"] for d in data["dependencies"]]
        assert asked.called is not covered
        if covered:
            assert result.exit_code == 0
            assert names == ["acme/whole"]
            assert data["summary"]["gaps"] == 0
        else:
            assert result.exit_code == 1
            assert names == ["acme/whole", "parts/support"]
