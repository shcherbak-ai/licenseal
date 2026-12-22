"""Tests for npm lockfile parsers (package-lock.json, pnpm-lock.yaml, yarn.lock)."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import NamedTuple

import httpx
import pytest

from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import ReadDiagnostic, collect_read_diagnostics
from licenseal.discovery.npm._specs import unpack_alias
from licenseal.discovery.npm.lockfiles import (
    _is_in_test_dir,
    _pnpm_edge_target,
    _split_descriptor,
    find_npm_lockfiles,
    parse_bun_lock,
    parse_npm_lockfile,
    parse_package_lock_json,
    parse_pnpm_lock,
    parse_yarn_lock,
)
from licenseal.models import DependencyGroup, Ecosystem
from licenseal.transitive import resolve_transitive
from tests._helpers import _dirs, _gaps, _no_registry, _write


class TestFindNpmLockfilesSkipTest:
    """Lockfiles inside ``test``/``tests`` directories are typically
    test-fixture sub-projects with their own pinned versions that differ
    from the real project's deps. Left in, their pins win the
    ``_drop_phantom_unresolved`` race against the root's unpinned spec and
    silently overwrite the root project's resolved versions with a
    fixture-only value."""

    def test_skips_lockfile_inside_test_dir(self, tmp_path):
        (tmp_path / "package-lock.json").write_text("{}")
        test_lock = tmp_path / "test" / "fixture-app" / "package-lock.json"
        test_lock.parent.mkdir(parents=True)
        test_lock.write_text("{}")
        from licenseal.discovery.npm.lockfiles import find_npm_lockfiles

        found = find_npm_lockfiles(tmp_path)
        # Only the root lockfile survives.
        assert len(found) == 1
        assert found[0].parent == tmp_path

    def test_skips_lockfile_inside_tests_dir(self, tmp_path):
        (tmp_path / "package-lock.json").write_text("{}")
        nested_lock = tmp_path / "tests" / "integration" / "yarn.lock"
        nested_lock.parent.mkdir(parents=True)
        nested_lock.write_text("")
        from licenseal.discovery.npm.lockfiles import find_npm_lockfiles

        found = find_npm_lockfiles(tmp_path)
        assert len(found) == 1
        assert found[0].name == "package-lock.json"

    def test_keeps_workspace_lockfile_not_in_test_dir(self, tmp_path):
        # Real workspace members in non-test paths must still be picked up.
        (tmp_path / "package-lock.json").write_text("{}")
        ws_lock = tmp_path / "packages" / "client" / "pnpm-lock.yaml"
        ws_lock.parent.mkdir(parents=True)
        ws_lock.write_text("lockfileVersion: '6.0'\n")
        from licenseal.discovery.npm.lockfiles import find_npm_lockfiles

        found = find_npm_lockfiles(tmp_path)
        assert len(found) == 2


class TestFindNpmLockfiles:
    """Tree-wide lockfile discovery — needed for monorepos that ship more
    than one lockfile (e.g. a root one plus per-app nested ones, or a
    vendored subproject next to a different stack)."""

    def test_returns_empty_when_no_lockfile(self, tmp_path):
        assert find_npm_lockfiles(tmp_path) == []

    def test_returns_root_only_when_no_nested(self, tmp_path):
        (tmp_path / "package-lock.json").write_text("{}")
        found = find_npm_lockfiles(tmp_path)
        assert [p.name for p in found] == ["package-lock.json"]

    def test_returns_root_plus_nested(self, tmp_path):
        (tmp_path / "package-lock.json").write_text("{}")
        (tmp_path / "apps" / "cli").mkdir(parents=True)
        (tmp_path / "apps" / "cli" / "package-lock.json").write_text("{}")
        (tmp_path / "apps" / "web").mkdir(parents=True)
        (tmp_path / "apps" / "web" / "pnpm-lock.yaml").write_text("")
        found = {p.relative_to(tmp_path).as_posix() for p in find_npm_lockfiles(tmp_path)}
        assert found == {
            "package-lock.json",
            "apps/cli/package-lock.json",
            "apps/web/pnpm-lock.yaml",
        }

    def test_priority_within_single_dir(self, tmp_path):
        # Mixed-format dir (project mid-migration): only the highest-priority
        # lockfile is selected for that directory.
        (tmp_path / "package-lock.json").write_text("{}")
        (tmp_path / "yarn.lock").write_text("")
        found = find_npm_lockfiles(tmp_path)
        assert [p.name for p in found] == ["package-lock.json"]

    def test_honors_exclude_paths(self, tmp_path):
        # ``--exclude-dirs`` is plumbed through to lockfile discovery so the
        # flag's effect is consistent across discovery + transitive resolution.
        (tmp_path / "package-lock.json").write_text("{}")
        (tmp_path / "vendor").mkdir()
        (tmp_path / "vendor" / "package-lock.json").write_text("{}")
        excluded = frozenset({(tmp_path / "vendor").resolve()})
        result = find_npm_lockfiles(tmp_path, exclude_paths=excluded)
        found = {p.relative_to(tmp_path).as_posix() for p in result}
        assert found == {"package-lock.json"}


class TestParsePackageLockJson:
    def _write(self, tmp_path, data):
        path = tmp_path / "package-lock.json"
        path.write_text(json.dumps(data))
        return path

    def test_parses_simple_lock(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "myapp", "version": "1.0.0"},
                    "node_modules/react": {
                        "version": "18.2.0",
                        "dependencies": {"scheduler": "^0.23.0"},
                    },
                    "node_modules/react/node_modules/scheduler": {"version": "0.23.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name: d for d in deps}
        assert names["react"].depth == 0
        assert names["react"].version_constraint == "==18.2.0"
        assert names["scheduler"].depth >= 1
        assert names["scheduler"].is_transitive

    @pytest.mark.parametrize(
        ("entry", "origin"),
        [
            (
                {"version": "git+ssh://git@git.example.org/team/edge.git#0123abcd"},
                "git+ssh://git.example.org/team/edge.git@0123abcd",
            ),
            ({"version": "github:team/edge#v1"}, "git+https://github.com/team/edge@v1"),
            (
                {"version": "https://dl.example.org/edge.tgz"},
                "https://dl.example.org/edge.tgz",
            ),
            # Where the package was fetched from says more than the spec.
            (
                {
                    "version": "github:team/edge",
                    "resolved": "git+https://github.com/team/edge.git#0123abcd",
                },
                "git+https://github.com/team/edge.git@0123abcd",
            ),
        ],
    )
    def test_a_version_that_is_a_spec_is_the_source_and_no_version(self, tmp_path, entry, origin):
        # An entry taken over from a version 1 lockfile can hold the spec there.
        path = self._write(
            tmp_path, {"lockfileVersion": 3, "packages": {"node_modules/edge": entry}}
        )
        (dep,) = parse_package_lock_json(path, {"edge"}, set(), include_dev=False)
        assert (dep.name, dep.version_constraint, dep.origin) == ("edge", "", origin)

    def test_skips_dev_when_no_include_dev(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "myapp", "version": "1.0.0"},
                    "node_modules/react": {"version": "18.2.0"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"react"}

    def test_includes_dev_when_flag_set(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/react": {"version": "18.2.0"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"react"}, dev_root_names={"jest"}, include_dev=True
        )
        assert {d.name for d in deps} == {"react", "jest"}
        groups = {d.name: d.group for d in deps}
        assert groups["jest"] == DependencyGroup.DEV

    @pytest.mark.parametrize(
        ("prod", "dev"),
        [(set(), set()), ({"vue"}, {"jest"})],
        ids=["no-roots", "roots-not-in-lockfile"],
    )
    def test_keeps_every_package_when_no_root_is_in_the_lockfile(self, tmp_path, prod, dev):
        # None of the discovered direct deps is in this lockfile, so nothing
        # can be attributed. Every installed package is kept as PROD with no
        # ancestors instead of the whole lockfile being dropped as orphans.
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "myapp", "version": "1.0.0"},
                    "packages/sibling": {"name": "sibling-pkg", "version": "0.1.0"},
                    "node_modules/react": {
                        "version": "18.2.0",
                        "dependencies": {"scheduler": "^0.23.0"},
                    },
                    "node_modules/scheduler": {"version": "0.23.0", "dev": True},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names=prod, dev_root_names=dev, include_dev=False
        )
        assert {(d.name, d.group, d.depth, d.direct_ancestors) for d in deps} == {
            ("react", DependencyGroup.PROD, 1, ()),
            ("scheduler", DependencyGroup.PROD, 1, ()),
        }

    def test_orphans_still_dropped_when_a_root_is_in_the_lockfile(self, tmp_path):
        # Control: with one root present, attribution works and a package no
        # root reaches is dropped as before.
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "myapp", "version": "1.0.0"},
                    "node_modules/react": {"version": "18.2.0"},
                    "node_modules/lonely": {"version": "1.0.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["react"]

    def test_skips_non_node_modules_workspace_entries(self, tmp_path):
        """Workspace lockfiles include metadata-only entries keyed by
        workspace-relative paths (``packages/foo``) or out-of-tree refs
        (``../sibling/pkg``). These are sibling-workspace records whose
        ``name`` field is the workspace's own package name, NOT a published
        registry dep — emitting them poisons resolution (the published-name
        twin gets cross-pinned to the workspace's old version). Only keys
        that traverse ``node_modules/`` represent installed deps."""
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "myapp", "version": "1.0.0"},
                    "packages/sibling": {"name": "sibling-pkg", "version": "0.1.0"},
                    "../external/extra": {
                        "name": "external-pkg",
                        "version": "1.673.0",
                        "extraneous": True,
                    },
                    "node_modules/external-pkg": {"version": "1.695.0"},
                    "node_modules/react": {"version": "18.2.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path,
            prod_root_names={"react", "external-pkg"},
            dev_root_names=set(),
            include_dev=False,
        )
        by_name: dict[str, list[str]] = {}
        for d in deps:
            by_name.setdefault(d.name, []).append(d.version_constraint)
        # Sibling workspace records are filtered.
        assert "sibling-pkg" not in by_name
        # The published external-pkg keeps its installed version — the
        # out-of-tree workspace ref's 1.673.0 must NOT leak as a second pin.
        assert by_name.get("external-pkg") == ["==1.695.0"]

    def test_handles_invalid_json(self, tmp_path):
        path = tmp_path / "package-lock.json"
        path.write_text("not json at all {{{")
        assert (
            parse_package_lock_json(
                path, prod_root_names=set(), dev_root_names=set(), include_dev=False
            )
            == []
        )

    def test_handles_missing_packages_map(self, tmp_path):
        path = self._write(tmp_path, {"lockfileVersion": 3})
        assert (
            parse_package_lock_json(
                path, prod_root_names=set(), dev_root_names=set(), include_dev=False
            )
            == []
        )

    def test_handles_non_object_root(self, tmp_path):
        path = tmp_path / "package-lock.json"
        path.write_text("[]")
        assert (
            parse_package_lock_json(
                path, prod_root_names=set(), dev_root_names=set(), include_dev=False
            )
            == []
        )

    def test_handles_packages_not_a_dict(self, tmp_path):
        path = self._write(tmp_path, {"packages": "oops"})
        assert (
            parse_package_lock_json(
                path, prod_root_names=set(), dev_root_names=set(), include_dev=False
            )
            == []
        )

    def test_dedupes_same_name_version(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/react": {"version": "18.2.0"},
                    "node_modules/foo/node_modules/react": {"version": "18.2.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        names = [d.name for d in deps]
        assert names.count("react") == 1

    def test_skips_non_dict_package_entries(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "": "ignored",
                    "node_modules/bad": "not-a-dict",
                    "node_modules/valid": {"version": "1.0.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_skips_entries_missing_version(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/no-version": {"resolved": "https://example.com"},
                    "node_modules/valid": {"version": "1.0.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_skips_entry_with_empty_extracted_name(self, tmp_path):
        # A trailing-slash key would parse to an empty name segment.
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/": {"version": "1.0.0"},
                    "node_modules/valid": {"version": "1.0.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_dev_root_dropped_without_include_dev(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/react": {"version": "18.2.0"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True},
                },
            },
        )
        deps = parse_package_lock_json(
            path,
            prod_root_names={"react"},
            dev_root_names={"jest"},
            include_dev=False,
        )
        assert {d.name for d in deps} == {"react"}

    def test_dev_only_transitive_attributed_via_dev_path(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/react": {"version": "18.2.0"},
                    "node_modules/jest": {
                        "version": "29.0.0",
                        "dependencies": {"chalk": "^5"},
                    },
                    "node_modules/chalk": {"version": "5.0.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path,
            prod_root_names={"react"},
            dev_root_names={"jest"},
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert by_name["chalk"].group == DependencyGroup.DEV
        assert by_name["chalk"].direct_ancestors == ("jest",)

    def test_prod_wins_when_reachable_from_both_groups(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/react": {
                        "version": "18.2.0",
                        "dependencies": {"shared": "^1"},
                    },
                    "node_modules/jest": {
                        "version": "29.0.0",
                        "dependencies": {"shared": "^1"},
                    },
                    "node_modules/shared": {"version": "1.0.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path,
            prod_root_names={"react"},
            dev_root_names={"jest"},
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert by_name["shared"].group == DependencyGroup.PROD

    def test_root_not_present_in_lockfile_ignored(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/react": {"version": "18.2.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path,
            prod_root_names={"react", "absent-prod"},
            dev_root_names={"absent-dev"},
            include_dev=True,
        )
        assert {d.name for d in deps} == {"react"}

    def test_populates_direct_ancestors_from_dep_fields(self, tmp_path):
        path = self._write(
            tmp_path,
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "myapp", "version": "1.0.0"},
                    "node_modules/express": {
                        "version": "4.18.0",
                        "dependencies": {"body-parser": "^1.20.0"},
                    },
                    "node_modules/body-parser": {
                        "version": "1.20.0",
                        "dependencies": {"depd": "2.0.0"},
                    },
                    "node_modules/depd": {"version": "2.0.0"},
                },
            },
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"express"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["express"].direct_ancestors == ()
        assert by_name["body-parser"].direct_ancestors == ("express",)
        assert by_name["depd"].direct_ancestors == ("express",)

    def test_npm_alias_uses_canonical_name(self, tmp_path):
        # An ``node_modules/<alias>`` entry whose meta dict carries a
        # different ``name`` field is an npm package-alias resolution. We
        # must emit the dep under the canonical name from ``meta["name"]``;
        # looking up the alias name in the registry 404s and the dep
        # surfaces as UNKNOWN instead.
        path = tmp_path / "package-lock.json"
        path.write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "root"},
                        "node_modules/glob": {
                            "version": "10.0.0",
                            "dependencies": {"string-width-cjs": "npm:string-width@^4.2.0"},
                        },
                        "node_modules/string-width-cjs": {
                            "name": "string-width",
                            "version": "4.2.3",
                        },
                    },
                }
            )
        )
        deps = parse_package_lock_json(
            path,
            prod_root_names={"glob"},
            dev_root_names=set(),
            include_dev=False,
        )
        names = {d.name: d for d in deps}
        # Emitted under canonical name.
        assert "string-width" in names
        assert names["string-width"].version_constraint == "==4.2.3"
        # Alias name does NOT leak through as a phantom dep.
        assert "string-width-cjs" not in names
        # Reachability survived alias rewriting: glob → string-width.
        assert names["string-width"].direct_ancestors == ("glob",)

    def test_npm_alias_with_exact_pin_still_resolved_through_name_field(self, tmp_path):
        # A package-lock dependency value can look like `npm:target@1.2.3`.
        # It is a declared spec, not a lockfile reference: the alias is
        # resolved through the entry's `name` field, as for a ranged spec.
        path = tmp_path / "package-lock.json"
        path.write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "root"},
                        "node_modules/parent": {
                            "version": "1.0.0",
                            "dependencies": {"aliaschild": "npm:realchild@1.0.0"},
                        },
                        "node_modules/aliaschild": {"name": "realchild", "version": "1.0.0"},
                    },
                }
            )
        )
        deps = parse_package_lock_json(
            path, prod_root_names={"parent"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"parent", "realchild"}
        assert by_name["realchild"].direct_ancestors == ("parent",)

    def test_normal_name_field_does_not_rename(self, tmp_path):
        # When meta["name"] equals the key-derived name, behavior is unchanged
        # — this is the non-alias common case.
        path = tmp_path / "package-lock.json"
        path.write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "node_modules/react": {
                            "name": "react",
                            "version": "18.2.0",
                        }
                    },
                }
            )
        )
        deps = parse_package_lock_json(
            path,
            prod_root_names={"react"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert deps[0].name == "react"


class TestParsePnpmLock:
    def _write(self, tmp_path, content):
        path = tmp_path / "pnpm-lock.yaml"
        path.write_text(textwrap.dedent(content))
        return path

    def test_skips_non_registry_specs(self, tmp_path):
        # pnpm encodes the source spec after `@` for non-registry deps:
        # local tarballs (``file:``), workspace links (``link:`` /
        # ``workspace:``), git, HTTP. None of these are resolvable on npmjs.org.
        # The version-extracting regex truncates the spec at the first ``/``
        # (``file:../../tmp/x-0.0.0.tgz`` → ``file:..``) and would emit a
        # phantom-pinned Dependency whose ``==file:..`` constraint masks a
        # genuine unresolved entry of the same name from being dropped.
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              '@scope/tarball-pkg@file:../../tmp/tarball-pkg-0.0.0.tgz':
                resolution: { tarball: file:../../tmp/tarball-pkg-0.0.0.tgz }
              'mypkg@link:../sibling':
                resolution: { directory: ../sibling, type: directory }
              'wkpkg@workspace:^1.0':
                resolution: { directory: packages/wkpkg, type: directory }
              'git-pkg@git+ssh://git@github.com/foo/bar.git#sha':
                resolution: { type: git }
              'real@1.0.0':
                resolution: { integrity: sha512-... }
            """,
        )
        deps = parse_pnpm_lock(
            path,
            prod_root_names={"real"},
            dev_root_names=set(),
            include_dev=False,
        )
        names = {d.name for d in deps}
        # Only the genuine registry entry survives.
        assert names == {"real"}
        # Phantom-pinned constraints (==file:.., ==link:.., …) must NOT leak.
        constraints = {d.version_constraint for d in deps}
        assert not any(
            c.startswith(("==file:", "==link:", "==workspace:", "==git", "==http"))
            for c in constraints
        )

    def test_parses_simple_lock(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '6.0'
            packages:
              /react@18.2.0:
                version: 18.2.0
              /scheduler@0.23.0:
                version: 0.23.0
                dev: true
            """,
        )
        deps = parse_pnpm_lock(
            path,
            prod_root_names={"react"},
            dev_root_names={"scheduler"},
            include_dev=True,
        )
        names = {d.name for d in deps}
        assert names == {"react", "scheduler"}

    def test_skips_dev_when_flag_off(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            packages:
              /react@18.2.0:
                version: 18.2.0
              /jest@29.0.0:
                version: 29.0.0
                dev: true
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"react"}

    def test_handles_scoped_packages(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            packages:
              /@types/node@20.10.0:
                version: 20.10.0
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"@types/node"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "@types/node"

    def test_handles_invalid_yaml(self, tmp_path):
        path = tmp_path / "pnpm-lock.yaml"
        path.write_text(":\n:\nbad: : : yaml")
        assert (
            parse_pnpm_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_missing_packages(self, tmp_path):
        path = self._write(tmp_path, "lockfileVersion: '6.0'\n")
        assert (
            parse_pnpm_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_unparseable_key(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            packages:
              not-a-valid-key:
                version: 1.0.0
            """,
        )
        assert (
            parse_pnpm_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_non_dict_root(self, tmp_path):
        path = tmp_path / "pnpm-lock.yaml"
        path.write_text("- item\n- item2\n")
        assert (
            parse_pnpm_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_packages_not_a_dict(self, tmp_path):
        path = self._write(tmp_path, "packages:\n  - foo\n  - bar\n")
        assert (
            parse_pnpm_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_dedupes_same_name_version(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            packages:
              /react@18.2.0:
                version: 18.2.0
              /react@18.2.0(scheduler@0.23.0):
                version: 18.2.0
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert len([d for d in deps if d.name == "react"]) == 1

    def test_skips_non_string_keys_and_non_dict_entries(self, tmp_path):
        path = tmp_path / "pnpm-lock.yaml"
        # Hand-craft YAML with a non-string key and non-dict entry.
        path.write_text("packages:\n  42: not-a-dict\n  /valid@1.0.0:\n    version: 1.0.0\n")
        deps = parse_pnpm_lock(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_skips_non_string_dependency_keys(self, tmp_path):
        # YAML can produce non-string keys (e.g., `42:`); they must be skipped.
        path = self._write(
            tmp_path,
            """\
            packages:
              /react@18.2.0:
                version: 18.2.0
                dependencies:
                  ? 42
                  : "1.0.0"
                  loose-envify: 1.4.0
              /loose-envify@1.4.0:
                version: 1.4.0
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["loose-envify"].direct_ancestors == ("react",)

    def test_populates_direct_ancestors(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            packages:
              /react@18.2.0:
                version: 18.2.0
                dependencies:
                  loose-envify: 1.4.0
              /loose-envify@1.4.0:
                version: 1.4.0
                dependencies:
                  js-tokens: 4.0.0
              /js-tokens@4.0.0:
                version: 4.0.0
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["react"].direct_ancestors == ()
        assert by_name["loose-envify"].direct_ancestors == ("react",)
        assert by_name["js-tokens"].direct_ancestors == ("react",)

    def test_parses_v9_snapshots_for_edges(self, tmp_path):
        # pnpm-lock v9: `packages:` holds only resolution metadata; the
        # dependency edges live in a separate `snapshots:` block. The parser
        # must read both, otherwise transitives have no reachability from
        # roots and `_finalize` drops them.
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              root@1.0.0:
                resolution: {integrity: sha512-fake==}
              child@2.0.0:
                resolution: {integrity: sha512-fake==}
            snapshots:
              root@1.0.0:
                dependencies:
                  child: 2.0.0
              child@2.0.0: {}
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"root"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"root", "child"}
        assert by_name["child"].group == DependencyGroup.PROD
        assert by_name["child"].direct_ancestors == ("root",)

    def test_parses_v9_peer_suffixed_snapshot_keys(self, tmp_path):
        # v9 snapshots can carry a `(peer@version)` suffix on the key to
        # disambiguate peer-resolved variants of the same package. The
        # existing `_PNPM_KEY_RE` already strips this suffix; edges across
        # all variants union via `setdefault(...).update(...)`.
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              ajv-formats@2.1.1:
                resolution: {integrity: sha512-fake==}
              ajv@8.18.0:
                resolution: {integrity: sha512-fake==}
              ajv@7.0.0:
                resolution: {integrity: sha512-fake==}
            snapshots:
              ajv-formats@2.1.1(ajv@8.18.0):
                dependencies:
                  ajv: 8.18.0
              ajv-formats@2.1.1(ajv@7.0.0):
                dependencies:
                  ajv: 7.0.0
              ajv@8.18.0: {}
              ajv@7.0.0: {}
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"ajv-formats"}, dev_root_names=set(), include_dev=False
        )
        ajv_entries = [d for d in deps if d.name == "ajv"]
        assert {d.version_constraint for d in ajv_entries} == {"==8.18.0", "==7.0.0"}
        assert all(d.group == DependencyGroup.PROD for d in ajv_entries)

    def test_v9_transitive_peer_dependencies_create_edges(self, tmp_path):
        # `transitivePeerDependencies` in v9 snapshots is a list[str] of peer
        # names that propagate through the resolution closure. They ship with
        # the package so their licenses apply — the parser must extract them
        # as edges despite the field's shape differing from
        # dependencies/peerDependencies/optionalDependencies (which are dicts).
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              pkg@1.0.0:
                resolution: {integrity: sha512-fake==}
              peer-x@2.0.0:
                resolution: {integrity: sha512-fake==}
            snapshots:
              pkg@1.0.0:
                transitivePeerDependencies:
                  - peer-x
              peer-x@2.0.0: {}
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"pkg"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert "peer-x" in by_name
        assert by_name["peer-x"].group == DependencyGroup.PROD

    def test_v9_snapshots_defensive_guards(self, tmp_path):
        # Malformed snapshot entries shouldn't crash the parser:
        #   * non-string keys (YAML allows integer keys)
        #   * non-dict values
        #   * unparseable snapshot keys (no ``@``)
        #   * `transitivePeerDependencies` entries that aren't strings
        # All four guarded paths must skip cleanly without affecting the
        # valid entries' edges.
        path = tmp_path / "pnpm-lock.yaml"
        path.write_text(
            "lockfileVersion: '9.0'\n"
            "packages:\n"
            "  good@1.0.0:\n"
            "    resolution: {integrity: sha512-fake==}\n"
            "  child@2.0.0:\n"
            "    resolution: {integrity: sha512-fake==}\n"
            "snapshots:\n"
            "  42: not-a-dict\n"  # non-string key + non-dict value
            "  unparseable-key:\n"  # parseable type, but no @version
            "    dependencies:\n"
            "      something: 1.0.0\n"
            "  good@1.0.0:\n"
            "    dependencies:\n"
            "      child: 2.0.0\n"
            "    transitivePeerDependencies:\n"
            "      - real-peer\n"
            "      - 42\n"  # non-string tpd entry
            "  child@2.0.0: {}\n"
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"good"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        # `good` and `child` survive; nothing crashed on the bad entries.
        assert "good" in by_name
        assert by_name["child"].direct_ancestors == ("good",)

    # An npm alias in a dependency map: the key is the alias, the value names
    # the real package. Only the real package has a `packages` entry, and it is
    # reachable only through the alias here, so the edge must follow the value.

    def test_v9_alias_edge_points_at_real_package(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              parent@1.0.0:
                resolution: {integrity: sha512-fake==}
              realchild@1.0.0:
                resolution: {integrity: sha512-fake==}
              grandchild@3.0.0:
                resolution: {integrity: sha512-fake==}
            snapshots:
              parent@1.0.0:
                dependencies:
                  aliaschild: realchild@1.0.0
              realchild@1.0.0:
                dependencies:
                  grandchild: 3.0.0
              grandchild@3.0.0: {}
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"parent"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"parent", "realchild", "grandchild"}
        assert by_name["realchild"].version_constraint == "==1.0.0"
        assert by_name["realchild"].direct_ancestors == ("parent",)
        assert by_name["grandchild"].direct_ancestors == ("parent",)

    def test_v6_alias_edge_points_at_real_package(self, tmp_path):
        # v6 writes the reference as a dependency path with a leading slash,
        # and keeps edges inside `packages:`.
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '6.0'
            packages:
              /parent@1.0.0:
                resolution: {integrity: sha512-fake==}
                dependencies:
                  aliaschild: /realchild@1.0.0
              /realchild@1.0.0:
                resolution: {integrity: sha512-fake==}
                dependencies:
                  grandchild: 3.0.0
              /grandchild@3.0.0:
                resolution: {integrity: sha512-fake==}
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"parent"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"parent", "realchild", "grandchild"}
        assert by_name["realchild"].direct_ancestors == ("parent",)
        assert by_name["grandchild"].direct_ancestors == ("parent",)

    def test_alias_edge_to_scoped_target(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              parent@1.0.0:
                resolution: {integrity: sha512-fake==}
              '@scope/real@2.0.0':
                resolution: {integrity: sha512-fake==}
              legacy-parent@1.0.0:
                resolution: {integrity: sha512-fake==}
              '@scope/other@4.0.0':
                resolution: {integrity: sha512-fake==}
            snapshots:
              parent@1.0.0:
                dependencies:
                  aliaschild: '@scope/real@2.0.0'
              '@scope/real@2.0.0': {}
              legacy-parent@1.0.0:
                dependencies:
                  '@alias/other': /@scope/other@4.0.0
              '@scope/other@4.0.0': {}
            """,
        )
        deps = parse_pnpm_lock(
            path,
            prod_root_names={"parent", "legacy-parent"},
            dev_root_names=set(),
            include_dev=False,
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"parent", "legacy-parent", "@scope/real", "@scope/other"}
        assert by_name["@scope/real"].direct_ancestors == ("parent",)
        assert by_name["@scope/other"].direct_ancestors == ("legacy-parent",)

    def test_alias_edge_with_peer_suffix(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              parent@1.0.0:
                resolution: {integrity: sha512-fake==}
              realchild@1.0.0:
                resolution: {integrity: sha512-fake==}
              '@scope/real@2.0.0':
                resolution: {integrity: sha512-fake==}
              peer@3.0.0:
                resolution: {integrity: sha512-fake==}
            snapshots:
              parent@1.0.0:
                dependencies:
                  aliaschild: realchild@1.0.0(peer@3.0.0)
                  scopedalias: '@scope/real@2.0.0(peer@3.0.0)(@types/node@20.0.0)'
              realchild@1.0.0(peer@3.0.0):
                dependencies:
                  peer: 3.0.0
              '@scope/real@2.0.0(peer@3.0.0)(@types/node@20.0.0)': {}
              peer@3.0.0: {}
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"parent"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"parent", "realchild", "@scope/real", "peer"}
        assert by_name["realchild"].direct_ancestors == ("parent",)
        assert by_name["@scope/real"].direct_ancestors == ("parent",)
        assert by_name["peer"].direct_ancestors == ("parent",)

    def test_alias_edge_in_optional_dependencies(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              parent@1.0.0:
                resolution: {integrity: sha512-fake==}
              realchild@1.0.0:
                resolution: {integrity: sha512-fake==}
            snapshots:
              parent@1.0.0:
                optionalDependencies:
                  aliaschild: realchild@1.0.0
              realchild@1.0.0: {}
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"parent"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"parent", "realchild"}

    def test_non_reference_values_keep_pointing_at_the_key(self, tmp_path):
        # Plain versions (with and without a peer suffix), link:, workspace:,
        # file: and URL values are not references: the edge stays on the key.
        path = self._write(
            tmp_path,
            """\
            lockfileVersion: '9.0'
            packages:
              parent@1.0.0:
                resolution: {integrity: sha512-fake==}
              plain@2.0.0:
                resolution: {integrity: sha512-fake==}
              peered@3.0.0:
                resolution: {integrity: sha512-fake==}
              linked@4.0.0:
                resolution: {integrity: sha512-fake==}
              worked@5.0.0:
                resolution: {integrity: sha512-fake==}
              tarred@6.0.0:
                resolution: {integrity: sha512-fake==}
              hosted@7.0.0:
                resolution: {integrity: sha512-fake==}
              cloned@8.0.0:
                resolution: {integrity: sha512-fake==}
            snapshots:
              parent@1.0.0:
                dependencies:
                  plain: 2.0.0
                  peered: 3.0.0(plain@2.0.0)
                  linked: link:../linked
                  worked: workspace:*
                  tarred: file:vendor@6.0.0.tgz
                  hosted: https://codeload.example.invalid/org/repo/tar.gz/abc123
                  cloned: git+ssh://git@example.invalid/org/repo.git#abc123
            """,
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"parent"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {
            "parent",
            "plain",
            "peered",
            "linked",
            "worked",
            "tarred",
            "hosted",
            "cloned",
        }
        for name in set(by_name) - {"parent"}:
            assert by_name[name].direct_ancestors == ("parent",)


class TestPnpmEdgeTarget:
    @pytest.mark.parametrize(
        ("value", "target"),
        [
            ("real@1.0.0", "real"),
            ("/real@1.0.0", "real"),
            ("@scope/real@2.0.0", "@scope/real"),
            ("/@scope/real@2.0.0", "@scope/real"),
            ("real@1.0.0(peer@3.0.0)", "real"),
            ("/real@1.0.0(peer@3.0.0)", "real"),
            ("@scope/real@2.0.0(@types/node@20.0.0)(peer@3.0.0)", "@scope/real"),
            ("3d-real@1.0.0", "3d-real"),
            ("real@1.0.0-beta.1", "real"),
            # A package that is not a registry release, under another name.
            ("real@https://codeload.example.invalid/org/repo/tar.gz/abc123", "real"),
            ("real@file:../local", "real"),
        ],
    )
    def test_reference_value_resolves_to_real_package(self, value, target):
        assert _pnpm_edge_target("alias", value) == target

    @pytest.mark.parametrize(
        "value",
        [
            "1.0.0",
            "1.0.0-beta.1",
            "1.0.0(peer@3.0.0)",
            "1.0.0(@types/node@20.0.0)(peer@3.0.0)",
            # Peer suffix in the older underscore style.
            "1.0.0_peer@3.0.0",
            "link:../sibling",
            "link:packages/@scope/sibling",
            "workspace:*",
            "workspace:^1.0.0",
            "file:../local",
            "file:vendor@1.0.0.tgz",
            "https://codeload.example.invalid/org/repo/tar.gz/abc123",
            "http://example.invalid/pkg@1.0.0.tgz",
            "git+ssh://git@example.invalid/org/repo.git#abc123",
            "git+https://example.invalid/org/repo.git#abc123",
            "github:org/repo#abc123",
            "example.invalid/org/repo/abc123",
            # scp-style remote: has an `@`, but what follows is not a version.
            "git@example.invalid:org/repo.git",
            "",
        ],
    )
    def test_non_reference_value_keeps_the_key(self, value):
        assert _pnpm_edge_target("alias", value) == "alias"

    def test_reference_naming_the_key_itself(self):
        assert _pnpm_edge_target("real", "real@1.0.0") == "real"


class TestParseYarnLock:
    def test_empty_or_comments_only_file_routes_to_v1(self, tmp_path):
        # File with only blank lines and comments has no content line to
        # signal Berry vs v1. The format dispatcher exits its scan loop
        # without breaking and falls through to the v1 parser (which then
        # finds no dep descriptors and returns an empty list).
        path = tmp_path / "yarn.lock"
        path.write_text("# yarn lockfile v1\n# This file is generated by yarn install.\n\n")
        deps = parse_yarn_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
        assert deps == []

    def test_parses_v1(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                # yarn lockfile v1

                react@^18.0, react@18.2.0:
                  version "18.2.0"
                  resolved "https://registry.yarnpkg.com/react/-/react-18.2.0.tgz"
                  dependencies:
                    scheduler "^0.23.0"

                scheduler@^0.23.0:
                  version "0.23.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name: d for d in deps}
        assert "react" in names
        assert names["react"].version_constraint == "==18.2.0"
        assert names["react"].depth == 0
        assert names["scheduler"].depth == 1

    def test_v1_malformed_repeated_header_does_not_block_parse(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            "# yarn lockfile v1\n"
            + "!,"
            + " ," * 1000
            + "\n"
            + textwrap.dedent(
                """\
                react@18.2.0:
                  version "18.2.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["react"]

    def test_parses_v1_scoped_package(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                "@types/node@^20.0.0":
                  version "20.10.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"@types/node"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "@types/node"

    def test_parses_berry(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6
                  cacheKey: 8

                "react@npm:18.2.0, react@npm:^18.0":
                  version: 18.2.0
                  resolution: "react@npm:18.2.0"
                  dependencies:
                    scheduler: ^0.23.0

                "scheduler@npm:0.23.0":
                  version: 0.23.0
                  resolution: "scheduler@npm:0.23.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name for d in deps}
        assert names == {"react", "scheduler"}

    _BERRY_WITH_WORKSPACES = """\
        __metadata:
          version: 8

        "my-app@workspace:.":
          version: 0.0.0-use.local
          resolution: "my-app@workspace:."
          dependencies:
            "@me/lib": "workspace:^"
          languageName: unknown
          linkType: soft

        "@me/lib@workspace:packages/lib":
          version: 0.0.0-use.local
          resolution: "@me/lib@workspace:packages/lib"
          dependencies:
            react: "npm:^18.0.0"
          languageName: unknown
          linkType: soft

        "react@npm:^18.0.0":
          version: 18.2.0
          resolution: "react@npm:18.2.0"
          languageName: node
          linkType: hard
        """

    @pytest.mark.parametrize("prod", [set(), {"react"}, {"@me/lib"}], ids=str)
    def test_berry_workspace_entries_are_not_packages(self, tmp_path, prod):
        # ``name@workspace:path`` entries are the project's own packages.
        # They are never rows: not when no root is in the lockfile (every
        # package kept), not when a root is, and not when a root names one.
        # Their edges still count, so react is reached through @me/lib.
        (tmp_path / "packages" / "lib").mkdir(parents=True)
        path = tmp_path / "yarn.lock"
        path.write_text(textwrap.dedent(self._BERRY_WITH_WORKSPACES))
        deps = parse_yarn_lock(path, prod_root_names=prod, dev_root_names=set(), include_dev=False)
        assert [(d.name, d.version_constraint) for d in deps] == [("react", "==18.2.0")]

    def test_berry_lock_of_a_project_without_dependencies_is_empty(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 8

                "my-app@workspace:.":
                  version: 0.0.0-use.local
                  resolution: "my-app@workspace:."
                  languageName: unknown
                  linkType: soft
                """
            )
        )
        deps = parse_yarn_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=True)
        assert deps == []

    def test_parses_berry_npm_alias(self, tmp_path):
        # Berry alias form: `alias@npm:target@spec`. The dep must be emitted
        # under the canonical target name AND child references from other
        # packages must rewrite the alias to the canonical name so
        # reachability attribution works.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "glob@npm:^10.0":
                  version: 10.0.0
                  dependencies:
                    string-width-cjs: "npm:string-width@^4.2.0"

                "string-width-cjs@npm:string-width@^4.2.0":
                  version: 4.2.3
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"glob"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name: d for d in deps}
        assert "string-width" in names
        assert "string-width-cjs" not in names
        assert names["string-width"].direct_ancestors == ("glob",)

    def test_parses_v1_npm_alias(self, tmp_path):
        # Yarn v1 alias entry: same alias→canonical handling needed in the
        # custom non-YAML format.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                # yarn lockfile v1

                glob@^10.0.0:
                  version "10.0.0"
                  dependencies:
                    string-width-cjs "npm:string-width@^4.2.0"

                "string-width-cjs@npm:string-width@^4.2.0":
                  version "4.2.3"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"glob"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name: d for d in deps}
        assert "string-width" in names
        assert "string-width-cjs" not in names
        assert names["string-width"].direct_ancestors == ("glob",)

    def test_parses_berry_when_file_starts_with_comments(self, tmp_path):
        # Real Yarn 2/Berry lockfiles (and the canonical ``yarn install``
        # output) open with two comment lines before the ``__metadata`` key.
        # The format dispatcher must skip the comment block before checking
        # for the Berry marker, otherwise the file routes to the v1 parser
        # and produces zero deps.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                # This file is generated by running "yarn install" inside your project.
                # Manual changes might be lost - proceed with caution!

                __metadata:
                  version: 8
                  cacheKey: 10

                "react@npm:18.2.0":
                  version: 18.2.0
                  resolution: "react@npm:18.2.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"react"}

    def test_berry_handles_invalid_yaml(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text("__metadata:\n:\n:\n: : invalid")
        assert (
            parse_yarn_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_berry_handles_yaml_returning_a_list(self, tmp_path):
        path = tmp_path / "yarn.lock"
        # Starts with __metadata so dispatcher routes to berry parser, but
        # the YAML body is a list (after metadata key) — root won't be a dict.
        path.write_text("__metadata\n- 1\n- 2\n")
        assert (
            parse_yarn_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_berry_handles_non_dict_root(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text("__metadata: just-a-string\n")
        assert (
            parse_yarn_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_v1_dedupes_same_name_version(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                react@^18.0:
                  version "18.2.0"

                react@18.2.0:
                  version "18.2.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert len([d for d in deps if d.name == "react"]) == 1

    def test_v1_skips_malformed_version_line(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                broken@^1.0:
                  version garbage
                """
            )
        )
        assert (
            parse_yarn_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_berry_skips_metadata_and_non_dict_entries(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "non-dict-entry": just-a-string

                "valid@npm:1.0.0":
                  version: 1.0.0
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_berry_skips_entries_without_string_version(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "no-version@npm:1.0":
                  resolution: "no-version@npm:1.0.0"

                "valid@npm:1.0":
                  version: 1.0.0
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_berry_dedupes_same_name_version(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "react@npm:18.2.0":
                  version: 18.2.0

                "react@npm:^18.0":
                  version: 18.2.0
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert len([d for d in deps if d.name == "react"]) == 1

    def test_berry_dedupe_via_seen_set_yields_single_entry(self, tmp_path):
        # Two different descriptor keys both resolving to the same (name, version)
        # — the seen-set branch in the loop body skips the duplicate.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "react@npm:18.2.0, react@npm:^18.0":
                  version: 18.2.0

                "react@npm:18.2.0":
                  version: 18.2.0
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert len([d for d in deps if d.name == "react"]) == 1

    def test_v1_ignores_indented_lines_before_first_header(self, tmp_path):
        # An indented line at the top of the file (before any header) has no
        # current_name; the parser should skip it cleanly.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                  orphan-line "before any header"

                react@^18.0:
                  version "18.2.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"react"}

    def test_v1_exits_deps_block_on_unmatched_line(self, tmp_path):
        # After a `dependencies:` block, the next 2-space-indented field that
        # is not an edge block (here an integrity line) doesn't match the dep
        # regex; the parser must exit the deps block cleanly, so a 4-space
        # line below it is not read as an edge.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                react@^18.0:
                  version "18.2.0"
                  dependencies:
                    loose-envify "^1.1.0"
                  integrity sha512-fake==
                    object-assign "^4.0.0"

                loose-envify@^1.1.0:
                  version "1.4.0"

                object-assign@^4.0.0:
                  version "4.1.1"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["loose-envify"].direct_ancestors == ("react",)
        assert "object-assign" not in by_name

    def test_v1_optional_dependencies_block_is_an_edge_block(self, tmp_path):
        # An entry with both blocks: children of each are edges.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                # yarn lockfile v1

                react@^18.0:
                  version "18.2.0"
                  resolved "https://registry.yarnpkg.com/react/-/react-18.2.0.tgz"
                  integrity sha512-fake==
                  dependencies:
                    loose-envify "^1.1.0"
                  optionalDependencies:
                    object-assign "^4.0.0"

                loose-envify@^1.1.0:
                  version "1.4.0"

                object-assign@^4.0.0:
                  version "4.1.1"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"react", "loose-envify", "object-assign"}
        assert by_name["object-assign"].direct_ancestors == ("react",)
        assert by_name["object-assign"].group == DependencyGroup.PROD

    def test_v1_descendants_of_an_optional_only_package_survive(self, tmp_path):
        # The platform-specific build is reachable only through an
        # `optionalDependencies:` block, and it has dependencies of its own.
        # The whole subtree must be kept, not only the direct optional child.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                # yarn lockfile v1

                bundler@^1.0.0:
                  version "1.0.0"
                  optionalDependencies:
                    bundler-native "1.0.0"

                bundler-native@1.0.0:
                  version "1.0.0"
                  dependencies:
                    native-helper "^2.0.0"

                native-helper@^2.0.0:
                  version "2.3.0"
                  optionalDependencies:
                    deep-optional "^0.1.0"

                deep-optional@^0.1.0:
                  version "0.1.4"

                unrelated@^9.0.0:
                  version "9.0.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"bundler"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"bundler", "bundler-native", "native-helper", "deep-optional"}
        for name in ("bundler-native", "native-helper", "deep-optional"):
            assert by_name[name].direct_ancestors == ("bundler",)
            assert by_name[name].group == DependencyGroup.PROD

    def test_v1_optional_only_chain_from_dev_root_is_dev(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                watcher@^3.0.0:
                  version "3.5.0"
                  optionalDependencies:
                    watcher-native "~2.3.0"

                watcher-native@~2.3.0:
                  version "2.3.3"
                """
            )
        )
        with_dev = parse_yarn_lock(
            path, prod_root_names=set(), dev_root_names={"watcher"}, include_dev=True
        )
        assert {d.name: d.group for d in with_dev} == {
            "watcher": DependencyGroup.DEV,
            "watcher-native": DependencyGroup.DEV,
        }
        without_dev = parse_yarn_lock(
            path, prod_root_names=set(), dev_root_names={"watcher"}, include_dev=False
        )
        assert without_dev == []

    def test_berry_handles_non_dict_dependencies_field(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "react@npm:18.2.0":
                  version: 18.2.0
                  dependencies: "oops"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"react"}

    def test_berry_skips_non_string_dependency_keys(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "react@npm:18.2.0":
                  version: 18.2.0
                  dependencies:
                    ? 42
                    : "1.0.0"
                    "loose-envify": 1.4.0

                "loose-envify@npm:1.4.0":
                  version: 1.4.0
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["loose-envify"].direct_ancestors == ("react",)

    def test_v1_populates_direct_ancestors(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                react@^18.0:
                  version "18.2.0"
                  dependencies:
                    loose-envify "^1.1.0"

                loose-envify@^1.1.0:
                  version "1.4.0"
                  dependencies:
                    js-tokens "^3.0.0 || ^4.0.0"

                js-tokens@^3.0.0 || ^4.0.0:
                  version "4.0.0"
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["react"].direct_ancestors == ()
        assert by_name["loose-envify"].direct_ancestors == ("react",)
        assert by_name["js-tokens"].direct_ancestors == ("react",)

    def test_berry_populates_direct_ancestors(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                "react@npm:18.2.0":
                  version: 18.2.0
                  dependencies:
                    loose-envify: ^1.1.0

                "loose-envify@npm:1.4.0":
                  version: 1.4.0
                  dependencies:
                    js-tokens: ^4.0.0

                "js-tokens@npm:4.0.0":
                  version: 4.0.0
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["react"].direct_ancestors == ()
        assert by_name["loose-envify"].direct_ancestors == ("react",)
        assert by_name["js-tokens"].direct_ancestors == ("react",)

    def test_berry_ignores_an_empty_descriptor(self, tmp_path):
        # A leading comma in the descriptor list yields an empty first segment,
        # which names no package. The entry is the next descriptor's.
        path = tmp_path / "yarn.lock"
        path.write_text(
            textwrap.dedent(
                """\
                __metadata:
                  version: 6

                ",valid@npm:1.0":
                  version: 1.0.0

                "real@npm:1.0":
                  version: 1.0.0
                """
            )
        )
        deps = parse_yarn_lock(
            path, prod_root_names={"real"}, dev_root_names=set(), include_dev=False
        )
        # No root reaches "valid", so only "real" is a row.
        assert {d.name for d in deps} == {"real"}


class TestParseBunLock:
    """Bun's text lockfile (``bun.lock``) replaced the binary ``bun.lockb``
    in late 2024 specifically so license/audit tools can read it. The format
    is JSONC (JSON-with-trailing-commas) — Python's ``json`` module rejects
    those, so the parser strips them before parsing."""

    def _write(self, tmp_path, content):
        path = tmp_path / "bun.lock"
        path.write_text(textwrap.dedent(content))
        return path

    def test_parses_basic_lock(self, tmp_path):
        # Note the trailing commas — characteristic of bun.lock's JSONC.
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "workspaces": {
                "": {
                  "name": "host",
                  "dependencies": {
                    "react": "^18.0.0",
                  },
                },
              },
              "packages": {
                "react": ["react@18.2.0", "",
                          { "dependencies": { "scheduler": "^0.23.0" } },
                          "sha512-..."],
                "scheduler": ["scheduler@0.23.0", "", {}, "sha512-..."],
              },
            }
            """,
        )
        deps = parse_bun_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name: d for d in deps}
        assert "react" in names
        assert names["react"].version_constraint == "==18.2.0"
        assert "scheduler" in names
        assert names["scheduler"].direct_ancestors == ("react",)

    @pytest.mark.parametrize("prod", [set(), {"react"}], ids=["no-roots", "root-in-lockfile"])
    def test_workspace_entries_are_not_packages(self, tmp_path, prod):
        # ``name@workspace:path`` is one of the project's own packages. It is
        # never a row: not when no root is in the lockfile (every package
        # kept), and not when a root is.
        (tmp_path / "packages" / "my-lib").mkdir(parents=True)
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "workspaces": {
                "": { "name": "host" },
                "packages/my-lib": { "name": "my-lib", "dependencies": { "react": "^18.0.0" } },
              },
              "packages": {
                "my-lib": ["my-lib@workspace:packages/my-lib"],
                "react": ["react@18.2.0", "", {}, "sha512-..."],
              },
            }
            """,
        )
        deps = parse_bun_lock(path, prod_root_names=prod, dev_root_names=set(), include_dev=False)
        assert [(d.name, d.version_constraint) for d in deps] == [("react", "==18.2.0")]

    def test_parses_scoped_package(self, tmp_path):
        # Scoped names have multiple `@`; the resolved id split must use
        # the LAST `@` not the first.
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "workspaces": {
                "": { "name": "host", "dependencies": { "@types/node": "^20.0.0" } }
              },
              "packages": {
                "@types/node": ["@types/node@20.10.0", "", {}, "sha512-..."],
              },
            }
            """,
        )
        deps = parse_bun_lock(
            path, prod_root_names={"@types/node"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "@types/node"
        assert deps[0].version_constraint == "==20.10.0"

    def test_jsonc_trailing_commas_accepted(self, tmp_path):
        # Stripping trailing commas must not be regex-greedy in a way that
        # collapses legitimate JSON structure. Lots of trailing-comma cases.
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "workspaces": {
                "": {
                  "name": "host",
                  "dependencies": { "a": "^1.0", "b": "^2.0", },
                  "devDependencies": { "c": "^3.0", },
                },
              },
              "packages": {
                "a": ["a@1.0.0", "", {}, "sha512-..."],
                "b": ["b@2.0.0", "", {}, "sha512-..."],
                "c": ["c@3.0.0", "", {}, "sha512-..."],
              },
            }
            """,
        )
        deps = parse_bun_lock(
            path,
            prod_root_names={"a", "b"},
            dev_root_names={"c"},
            include_dev=False,
        )
        names = {d.name for d in deps}
        assert names == {"a", "b"}

    def test_malformed_returns_empty(self, tmp_path):
        path = self._write(tmp_path, "this is not json")
        assert (
            parse_bun_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_dispatcher_routes_to_bun(self, tmp_path):
        # ``parse_npm_lockfile`` must dispatch ``bun.lock`` to the bun parser.
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "workspaces": { "": { "name": "host", "dependencies": { "react": "^18.0.0" } } },
              "packages": {
                "react": ["react@18.2.0", "", {}, "sha512-..."],
              },
            }
            """,
        )
        deps = parse_npm_lockfile(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "react"


class TestDescriptors:
    """`name@spec` texts, and the aliases among the specs."""

    @pytest.mark.parametrize(
        ("descriptor", "parts"),
        [
            ("react@npm:18.2.0", ("react", "npm:18.2.0")),
            ("@types/node@npm:18.0", ("@types/node", "npm:18.0")),
            ("alias@npm:@scope/pkg@^1.0", ("alias", "npm:@scope/pkg@^1.0")),
            ("@scope/alias@npm:target@^1.0", ("@scope/alias", "npm:target@^1.0")),
            ("@scope/foo", ("@scope/foo", "")),
            ("plain-name", ("plain-name", "")),
            ("", ("", "")),
        ],
    )
    def test_split_descriptor(self, descriptor, parts):
        assert _split_descriptor(descriptor) == parts

    @pytest.mark.parametrize(
        ("spec", "target"),
        [
            ("npm:real@^4.2.0", ("real", "^4.2.0")),
            ("npm:@scope/pkg@^1.0", ("@scope/pkg", "^1.0")),
            # Without a range: any version of the package.
            ("npm:real", ("real", "")),
            ("npm:@scope/pkg", ("@scope/pkg", "")),
            # A name that starts with a digit is not a range.
            ("npm:7zip-like", ("7zip-like", "")),
            ("npm:2-way", ("2-way", "")),
            # A range behind the protocol of Yarn Berry.
            ("npm:^18.0", None),
            ("npm:18", None),
            ("npm:18.x", None),
            ("npm:v18.0.0", None),
            ("npm:>=1 <2", None),
            ("npm:*", None),
            ("npm:", None),
            ("^1.0.0", None),
            ("github:user/repo", None),
        ],
    )
    def test_unpack_alias(self, spec, target):
        assert unpack_alias(spec) == target


class TestParseNpmLockfileDispatch:
    def test_dispatches_to_package_lock(self, tmp_path):
        path = tmp_path / "package-lock.json"
        path.write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"node_modules/react": {"version": "18.2.0"}},
                }
            )
        )
        deps = parse_npm_lockfile(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].ecosystem == Ecosystem.NPM

    def test_dispatches_to_pnpm(self, tmp_path):
        path = tmp_path / "pnpm-lock.yaml"
        path.write_text(
            textwrap.dedent(
                """\
                packages:
                  /react@18.2.0:
                    version: 18.2.0
                """
            )
        )
        deps = parse_npm_lockfile(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "react"

    def test_dispatches_to_yarn(self, tmp_path):
        path = tmp_path / "yarn.lock"
        path.write_text('react@^18.0:\n  version "18.2.0"\n')
        deps = parse_npm_lockfile(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "react"

    def test_unsupported_filename_raises(self, tmp_path):
        path = tmp_path / "Pipfile.lock"
        path.write_text("{}")
        with pytest.raises(ValueError, match="Unsupported"):
            parse_npm_lockfile(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)


class TestLockfileVersion1:
    def _write_v1_lockfile(self, tmp_path):
        path = tmp_path / "package-lock.json"
        path.write_text(
            json.dumps(
                {
                    "name": "legacy-app",
                    "version": "0.1.0",
                    "lockfileVersion": 1,
                    "requires": True,
                    "dependencies": {
                        "lodash": {"version": "4.17.21"},
                        "mocha": {
                            "version": "10.7.0",
                            "dev": True,
                            "requires": {"ms": "2.1.3"},
                        },
                        "ms": {"version": "2.1.3", "dev": True},
                    },
                }
            )
        )
        return path

    def test_parses_v1_flat(self, tmp_path):
        path = self._write_v1_lockfile(tmp_path)
        deps = parse_npm_lockfile(
            path,
            prod_root_names={"lodash"},
            dev_root_names={"mocha"},
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert "lodash" in by_name
        assert "mocha" in by_name
        assert "ms" in by_name
        assert by_name["lodash"].version_constraint == "==4.17.21"
        # mocha → ms via `requires`; reachability puts ms in DEV group
        assert by_name["ms"].group == DependencyGroup.DEV
        assert "mocha" in by_name["ms"].direct_ancestors

    def test_parses_v1_nested_dependencies(self, tmp_path):
        """v1 nests sub-resolved versions under a parent's `dependencies`
        block when npm couldn't dedupe. Walker should recurse and emit
        the nested entries with their own (name, version)."""
        path = tmp_path / "package-lock.json"
        path.write_text(
            json.dumps(
                {
                    "lockfileVersion": 1,
                    "dependencies": {
                        "left-pad": {"version": "1.3.0"},
                        "parent-pkg": {
                            "version": "2.0.0",
                            "requires": {"left-pad": "1.2.0"},
                            "dependencies": {
                                "left-pad": {"version": "1.2.0"},
                            },
                        },
                    },
                }
            )
        )
        deps = parse_npm_lockfile(
            path,
            prod_root_names={"left-pad", "parent-pkg"},
            dev_root_names=set(),
            include_dev=False,
        )
        left_pads = sorted(d.version_constraint for d in deps if d.name == "left-pad")
        # Both versions surface as distinct entries.
        assert left_pads == ["==1.2.0", "==1.3.0"]

    def test_v1_include_dev_false_drops_dev_chain(self, tmp_path):
        path = self._write_v1_lockfile(tmp_path)
        deps = parse_npm_lockfile(
            path,
            prod_root_names={"lodash"},
            dev_root_names={"mocha"},
            include_dev=False,
        )
        names = {d.name for d in deps}
        assert "lodash" in names
        assert "mocha" not in names
        assert "ms" not in names

    def test_v1_skips_malformed_entries(self, tmp_path):
        # Defensive: real lockfiles have been seen with non-dict values or
        # missing/non-string `version` fields. The walker must skip those
        # entries rather than crash. Includes a same-(name, version) duplicate
        # to exercise the seen-set short-circuit.
        path = tmp_path / "package-lock.json"
        path.write_text(
            json.dumps(
                {
                    "lockfileVersion": 1,
                    "dependencies": {
                        "good-pkg": {"version": "1.0.0"},
                        "string-value": "not-a-dict",
                        "missing-version": {"name": "no-version-field"},
                        "non-string-version": {"version": 123},
                        "duplicate-parent": {
                            "version": "1.0.0",
                            "dependencies": {
                                # Same (name, version) as the outer good-pkg —
                                # the seen-set must skip the second emission.
                                "good-pkg": {"version": "1.0.0"},
                            },
                        },
                    },
                }
            )
        )
        deps = parse_npm_lockfile(
            path,
            prod_root_names={"good-pkg", "duplicate-parent"},
            dev_root_names=set(),
            include_dev=False,
        )
        names = [d.name for d in deps]
        assert names.count("good-pkg") == 1
        assert "string-value" not in names
        assert "missing-version" not in names
        assert "non-string-version" not in names


class TestNpmLockfileHelperEdges:
    def test_is_in_test_dir_outside_project_returns_false(self, tmp_path):
        # _is_in_test_dir handles paths that don't resolve relative to the
        # project — treats them as "not in test dir" rather than raising.
        outside = tmp_path.parent / "elsewhere" / "package-lock.json"
        assert _is_in_test_dir(outside, tmp_path) is False


class TestParsePnpmLockMalformedScopedKey:
    def test_scoped_key_without_slash_does_not_crash_parser(self, tmp_path):
        # A pnpm packages-map key like `@scopeOnly@1.0.0` (no `/` between
        # scope and name) is malformed — the parser must keep going on the
        # well-formed entries rather than blow up on the bad key.
        path = tmp_path / "pnpm-lock.yaml"
        path.write_text(
            textwrap.dedent(
                """\
                packages:
                  '@scopeOnly@1.0.0':
                    version: 1.0.0
                  /react@18.2.0:
                    version: 18.2.0
                """
            )
        )
        deps = parse_pnpm_lock(
            path, prod_root_names={"react"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name for d in deps}
        assert "react" in names


class TestParseBunLockMalformedInput:
    def _write(self, tmp_path, content: str):
        path = tmp_path / "bun.lock"
        path.write_text(textwrap.dedent(content))
        return path

    def test_missing_file_returns_empty(self, tmp_path):
        missing = tmp_path / "does-not-exist" / "bun.lock"
        assert (
            parse_bun_lock(
                missing,
                prod_root_names=set(),
                dev_root_names=set(),
                include_dev=False,
            )
            == []
        )

    def test_non_dict_json_root_returns_empty(self, tmp_path):
        path = self._write(tmp_path, "[]")
        assert (
            parse_bun_lock(
                path,
                prod_root_names=set(),
                dev_root_names=set(),
                include_dev=False,
            )
            == []
        )

    def test_non_dict_packages_field_returns_empty(self, tmp_path):
        path = self._write(tmp_path, '{ "lockfileVersion": 1, "packages": "junk" }')
        assert (
            parse_bun_lock(
                path,
                prod_root_names=set(),
                dev_root_names=set(),
                include_dev=False,
            )
            == []
        )

    def test_invalid_entries_skipped(self, tmp_path):
        # Mix of malformed package entries (empty list, non-list value) —
        # parser must skip them and continue on valid ones.
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "packages": {
                "react": ["react@18.2.0", "", {}, "sha512-..."],
                "bad-empty-list": [],
                "bad-non-list": "junk",
              },
            }
            """,
        )
        deps = parse_bun_lock(
            path,
            prod_root_names={"react"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert [d.name for d in deps] == ["react"]

    def test_unparseable_resolved_id_skipped(self, tmp_path):
        # An empty id under an empty key names no package.
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "packages": {
                "react": ["react@18.2.0", "", {}, "sha512-..."],
                "": ["", "", {}, ""],
              },
            }
            """,
        )
        deps = parse_bun_lock(
            path,
            prod_root_names={"react"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert [d.name for d in deps] == ["react"]

    def test_duplicate_name_version_entry_deduped(self, tmp_path):
        # Two packages keys resolving to the same (name, version) — the
        # second is skipped to avoid duplicating the Dependency.
        path = self._write(
            tmp_path,
            """\
            {
              "lockfileVersion": 1,
              "packages": {
                "react": ["react@18.2.0", "", {}, "sha512-aaa"],
                "react-dup": ["react@18.2.0", "", {}, "sha512-bbb"],
              },
            }
            """,
        )
        deps = parse_bun_lock(
            path,
            prod_root_names={"react"},
            dev_root_names=set(),
            include_dev=False,
        )
        assert sum(1 for d in deps if d.name == "react") == 1


_SHA = "0123456789abcdef0123456789abcdef01234567"
_CODELOAD = f"https://codeload.github.com/team/forked/tar.gz/{_SHA}"
_GIT = f"git+https://github.com/team/forked.git@{_SHA}"


def _registry(version: str, **more: object) -> dict[str, object]:
    return {"version": version, "integrity": "sha512-x", **more}


_WHOLE_PACKAGE_LOCK_V3 = json.dumps(
    {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "../linked": {"version": "0.1.0", "dependencies": {"via-link": "^1.0.0"}},
            "node_modules/bundler": _registry(
                "1.0.0", name="bundler-fork", dependencies={"fork-core": "^1.0.0"}
            ),
            "node_modules/fork-core": _registry("1.0.0"),
            # npm writes no version when the repository's package.json has none.
            "node_modules/forked": {
                "resolved": f"git+ssh://git@github.com/team/forked.git#{_SHA}",
                "dependencies": {"via-git": "^1.0.0"},
            },
            "node_modules/inner": _registry("1.0.0"),
            "node_modules/linked": {"resolved": "../linked", "link": True},
            "node_modules/native-core": _registry("1.0.0"),
            "node_modules/shared": _registry("1.0.0"),
            "node_modules/strings-cjs": _registry(
                "4.0.0", name="strings", dependencies={"inner": "^1.0.0"}
            ),
            "node_modules/tool": _registry(
                "1.0.0", dev=True, dependencies={"shared": "^2.0.0", "tool-only": "^1.0.0"}
            ),
            "node_modules/tool-only": _registry("1.0.0", dev=True),
            "node_modules/tool/node_modules/shared": _registry("2.0.0", dev=True),
            "node_modules/top": _registry(
                "1.0.0",
                dependencies={
                    "bundler": "^5.0.0",
                    "forked": "github:team/forked",
                    "shared": "^1.0.0",
                    "strings-cjs": "npm:strings@^4.0.0",
                },
            ),
            "node_modules/top/node_modules/bundler": _registry(
                "5.0.0", dependencies={"native-core": "^1.0.0"}
            ),
            "node_modules/via-git": _registry("1.0.0"),
            "node_modules/via-link": _registry("1.0.0"),
        },
    }
)

_WHOLE_PACKAGE_LOCK_V1 = json.dumps(
    {
        "name": "app",
        "lockfileVersion": 1,
        "requires": True,
        "dependencies": {
            "bundler": {
                "version": "npm:bundler-fork@1.0.0",
                "requires": {"fork-core": "^1.0.0"},
            },
            "fork-core": {"version": "1.0.0"},
            "forked": {
                "version": f"github:team/forked#{_SHA}",
                "from": "github:team/forked",
                "requires": {"via-git": "^1.0.0"},
            },
            "inner": {"version": "1.0.0"},
            "linked": {"version": "file:../linked", "requires": {"via-link": "^1.0.0"}},
            "native-core": {"version": "1.0.0"},
            "shared": {"version": "1.0.0"},
            "strings-cjs": {"version": "npm:strings@4.0.0", "requires": {"inner": "^1.0.0"}},
            "tool": {
                "version": "1.0.0",
                "dev": True,
                "requires": {"shared": "^2.0.0", "tool-only": "^1.0.0"},
                "dependencies": {"shared": {"version": "2.0.0", "dev": True}},
            },
            "tool-only": {"version": "1.0.0", "dev": True},
            "top": {
                "version": "1.0.0",
                "requires": {
                    "bundler": "^5.0.0",
                    "forked": "github:team/forked",
                    "shared": "^1.0.0",
                    "strings-cjs": "npm:strings@^4.0.0",
                },
                "dependencies": {
                    "bundler": {"version": "5.0.0", "requires": {"native-core": "^1.0.0"}}
                },
            },
            "via-git": {"version": "1.0.0"},
            "via-link": {"version": "1.0.0"},
        },
    }
)

_WHOLE_PNPM_V6 = f"""\
    lockfileVersion: '6.0'
    dependencies:
      bundler: {{specifier: npm:bundler-fork@^1.0.0, version: /bundler-fork@1.0.0}}
      linked: {{specifier: file:../linked, version: file:../linked}}
      top: {{specifier: ^1.0.0, version: 1.0.0}}
    devDependencies:
      tool: {{specifier: ^1.0.0, version: 1.0.0}}
    packages:
      /bundler-fork@1.0.0:
        resolution: {{integrity: sha512-x}}
        dependencies: {{fork-core: 1.0.0}}
      /bundler@5.0.0:
        resolution: {{integrity: sha512-x}}
        dependencies: {{native-core: 1.0.0}}
      /fork-core@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      /inner@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      /native-core@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      /shared@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      /shared@2.0.0: {{resolution: {{integrity: sha512-x}}, dev: true}}
      /strings@4.0.0:
        resolution: {{integrity: sha512-x}}
        dependencies: {{inner: 1.0.0}}
      /tool-only@1.0.0: {{resolution: {{integrity: sha512-x}}, dev: true}}
      /tool@1.0.0:
        resolution: {{integrity: sha512-x}}
        dependencies: {{shared: 2.0.0, tool-only: 1.0.0}}
        dev: true
      /top@1.0.0(shared@1.0.0):
        resolution: {{integrity: sha512-x}}
        dependencies:
          bundler: 5.0.0
          forked: github.com/team/forked/{_SHA}
          shared: 1.0.0
          strings-cjs: /strings@4.0.0
      /via-git@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      /via-link@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      file:../linked:
        resolution: {{directory: ../linked, type: directory}}
        name: linked
        version: 0.1.0
        dependencies: {{via-link: 1.0.0}}
      github.com/team/forked/{_SHA}:
        resolution: {{tarball: {_CODELOAD}}}
        name: forked
        version: 1.2.0
        dependencies: {{via-git: 1.0.0}}
"""

_WHOLE_PNPM_V9 = f"""\
    lockfileVersion: '9.0'
    importers:
      .:
        dependencies:
          bundler: {{specifier: npm:bundler-fork@^1.0.0, version: bundler-fork@1.0.0}}
          linked: {{specifier: file:../linked, version: file:../linked}}
          top: {{specifier: ^1.0.0, version: 1.0.0(shared@1.0.0)}}
        devDependencies:
          tool: {{specifier: ^1.0.0, version: 1.0.0}}
    packages:
      bundler-fork@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      bundler@5.0.0: {{resolution: {{integrity: sha512-x}}}}
      fork-core@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      forked@{_CODELOAD}:
        resolution: {{tarball: {_CODELOAD}}}
        version: 1.2.0
      inner@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      linked@file:../linked:
        resolution: {{directory: ../linked, type: directory}}
      native-core@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      shared@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      shared@2.0.0: {{resolution: {{integrity: sha512-x}}}}
      strings@4.0.0: {{resolution: {{integrity: sha512-x}}}}
      tool-only@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      tool@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      top@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      via-git@1.0.0: {{resolution: {{integrity: sha512-x}}}}
      via-link@1.0.0: {{resolution: {{integrity: sha512-x}}}}
    snapshots:
      bundler-fork@1.0.0:
        dependencies: {{fork-core: 1.0.0}}
      bundler@5.0.0:
        dependencies: {{native-core: 1.0.0}}
      fork-core@1.0.0: {{}}
      forked@{_CODELOAD}:
        dependencies: {{via-git: 1.0.0}}
      inner@1.0.0: {{}}
      linked@file:../linked:
        dependencies: {{via-link: 1.0.0}}
      native-core@1.0.0: {{}}
      shared@1.0.0: {{}}
      shared@2.0.0: {{}}
      strings@4.0.0:
        dependencies: {{inner: 1.0.0}}
      tool-only@1.0.0: {{}}
      tool@1.0.0:
        dependencies: {{shared: 2.0.0, tool-only: 1.0.0}}
      top@1.0.0(shared@1.0.0):
        dependencies:
          bundler: 5.0.0
          forked: {_CODELOAD}
          shared: 1.0.0
          strings-cjs: strings@4.0.0
      via-git@1.0.0: {{}}
      via-link@1.0.0: {{}}
"""

_WHOLE_YARN_V1 = f"""\
    # THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
    # yarn lockfile v1


    "bundler@npm:bundler-fork@^1.0.0":
      version "1.0.0"
      resolved "https://registry.yarnpkg.com/bundler-fork/-/bundler-fork-1.0.0.tgz#abc"
      integrity sha512-x
      dependencies:
        fork-core "^1.0.0"

    bundler@^5.0.0:
      version "5.0.0"
      dependencies:
        native-core "^1.0.0"

    fork-core@^1.0.0:
      version "1.0.0"

    "forked@github:team/forked":
      version "1.2.0"
      resolved "{_CODELOAD}"
      dependencies:
        via-git "^1.0.0"

    inner@^1.0.0:
      version "1.0.0"

    "linked@file:../linked":
      version "0.1.0"
      dependencies:
        via-link "^1.0.0"

    native-core@^1.0.0:
      version "1.0.0"

    shared@^1.0.0:
      version "1.0.0"

    shared@^2.0.0:
      version "2.0.0"

    "strings-cjs@npm:strings@^4.0.0":
      version "4.0.0"
      dependencies:
        inner latest

    inner@latest:
      version "1.0.0"

    tool-only@^1.0.0:
      version "1.0.0"

    tool@^1.0.0:
      version "1.0.0"
      dependencies:
        shared "^2.0.0"
        tool-only "^1.0.0"

    top@^1.0.0:
      version "1.0.0"
      dependencies:
        bundler "^5.0.0"
        forked "github:team/forked"
        shared "^1.0.0"
        strings-cjs "npm:strings@^4.0.0"

    via-git@^1.0.0:
      version "1.0.0"

    via-link@^1.0.0:
      version "1.0.0"
"""


def _berry_entry(descriptor: str, resolution: str, version: str, **dependencies: str) -> str:
    lines = [f'"{descriptor}":', f"  version: {version}", f'  resolution: "{resolution}"']
    if dependencies:
        lines.append("  dependencies:")
        lines += [f'    {name.replace("_", "-")}: "{v}"' for name, v in dependencies.items()]
    return "\n".join([*lines, "  linkType: hard", "", ""])


_WHOLE_YARN_BERRY = "__metadata:\n  version: 8\n\n" + "".join(
    [
        _berry_entry(
            "app@workspace:.",
            "app@workspace:.",
            "0.0.0-use.local",
            bundler="npm:bundler-fork@^1.0.0",
            linked="file:../linked",
            tool="npm:^1.0.0",
            top="npm:^1.0.0",
        ),
        _berry_entry(
            "bundler@npm:bundler-fork@^1.0.0",
            "bundler-fork@npm:1.0.0",
            "1.0.0",
            fork_core="npm:^1.0.0",
        ),
        _berry_entry("bundler@npm:^5.0.0", "bundler@npm:5.0.0", "5.0.0", native_core="npm:^1.0.0"),
        _berry_entry("fork-core@npm:^1.0.0", "fork-core@npm:1.0.0", "1.0.0"),
        _berry_entry(
            "forked@github:team/forked",
            f"forked@https://github.com/team/forked.git#commit={_SHA}",
            "1.2.0",
            via_git="npm:^1.0.0",
        ),
        _berry_entry("inner@npm:^1.0.0", "inner@npm:1.0.0", "1.0.0"),
        _berry_entry(
            "linked@file:../linked::locator=app%40workspace%3A.",
            "linked@file:../linked#../linked::hash=abc123&locator=app%40workspace%3A.",
            "0.1.0",
            via_link="npm:^1.0.0",
        ),
        _berry_entry("native-core@npm:^1.0.0", "native-core@npm:1.0.0", "1.0.0"),
        _berry_entry("shared@npm:^1.0.0", "shared@npm:1.0.0", "1.0.0"),
        _berry_entry("shared@npm:^2.0.0", "shared@npm:2.0.0", "2.0.0"),
        _berry_entry(
            "strings-cjs@npm:strings@^4.0.0", "strings@npm:4.0.0", "4.0.0", inner="npm:^1.0.0"
        ),
        _berry_entry("tool-only@npm:^1.0.0", "tool-only@npm:1.0.0", "1.0.0"),
        _berry_entry(
            "tool@npm:^1.0.0",
            "tool@npm:1.0.0",
            "1.0.0",
            shared="npm:^2.0.0",
            tool_only="npm:^1.0.0",
        ),
        # Before version 8 the protocol of a range is not written here.
        _berry_entry(
            "top@npm:^1.0.0",
            "top@npm:1.0.0",
            "1.0.0",
            bundler="^5.0.0",
            forked="github:team/forked",
            shared="^1.0.0",
            strings_cjs="npm:strings@^4.0.0",
        ),
        _berry_entry("via-git@npm:^1.0.0", "via-git@npm:1.0.0", "1.0.0"),
        _berry_entry("via-link@npm:^1.0.0", "via-link@npm:1.0.0", "1.0.0"),
    ]
)

_WHOLE_BUN = """\
    {
      "lockfileVersion": 1,
      "workspaces": {
        "": {
          "name": "app",
          "dependencies": {
            "bundler": "npm:bundler-fork@^1.0.0",
            "linked": "file:../linked",
            "top": "^1.0.0",
          },
          "devDependencies": { "tool": "^1.0.0" },
        },
      },
      "packages": {
        "bundler": ["bundler-fork@1.0.0", "", { "dependencies": { "fork-core": "^1.0.0" } }, "x"],
        "fork-core": ["fork-core@1.0.0", "", {}, "sha512-x"],
        "forked": [
          "forked@github:team/forked#0123456",
          { "dependencies": { "via-git": "^1.0.0" } },
          "team-forked-0123456",
        ],
        "inner": ["inner@1.0.0", "", {}, "sha512-x"],
        "linked": ["linked@file:../linked", { "dependencies": { "via-link": "^1.0.0" } }],
        "native-core": ["native-core@1.0.0", "", {}, "sha512-x"],
        "shared": ["shared@1.0.0", "", {}, "sha512-x"],
        "strings-cjs": ["strings@4.0.0", "", { "dependencies": { "inner": "^1.0.0" } }, "x"],
        "tool": [
          "tool@1.0.0",
          "",
          { "dependencies": { "shared": "^2.0.0", "tool-only": "^1.0.0" } },
          "sha512-x",
        ],
        "tool-only": ["tool-only@1.0.0", "", {}, "sha512-x"],
        "top": [
          "top@1.0.0",
          "",
          {
            "dependencies": {
              "bundler": "^5.0.0",
              "forked": "github:team/forked",
              "shared": "^1.0.0",
              "strings-cjs": "npm:strings@^4.0.0",
            },
          },
          "sha512-x",
        ],
        "via-git": ["via-git@1.0.0", "", {}, "sha512-x"],
        "via-link": ["via-link@1.0.0", "", {}, "sha512-x"],
        "tool/shared": ["shared@2.0.0", "", {}, "sha512-x"],
        "top/bundler": ["bundler@5.0.0", "", { "dependencies": { "native-core": "^1.0.0" } }, "x"],
      },
    }
"""


class _Row(NamedTuple):
    name: str
    version: str
    origin: str = ""
    group: DependencyGroup = DependencyGroup.PROD
    ancestors: tuple[str, ...] = ()


def _scan(project: Path, *, include_dev: bool) -> tuple[list[_Row], list[ReadDiagnostic]]:
    """The rows of a scan from the files alone, sorted, and everything it recorded."""
    with collect_read_diagnostics() as diags, httpx.Client() as client:
        direct, _ = discover_all_dependencies(project)
        deps = resolve_transitive(
            direct,
            project,
            include_dev=include_dev,
            max_depth=50,
            client=client,
            fetcher=_no_registry,
        )
    rows = [_Row(d.name, d.version_constraint, d.origin, d.group, d.direct_ancestors) for d in deps]
    return sorted(rows), list(diags)


class TestWholeProject:
    """One project, locked by each package manager in its own format.

    ``bundler`` is an alias of another package, and also the real package of
    that name, which ``top`` needs. ``top`` needs a second package under an
    alias and one from a git repository, the project one from a directory
    outside the scan; each has a dependency of its own. ``shared`` is
    installed at two versions, one of them for the dev dependency only.
    """

    _MANIFEST = {
        "name": "app",
        "dependencies": {
            "bundler": "npm:bundler-fork@^1.0.0",
            "linked": "file:../linked",
            "top": "^1.0.0",
        },
        "devDependencies": {"tool": "^1.0.0"},
    }
    _SHARED = [
        # The versions of a package share its group and ancestors.
        _Row("shared", "==1.0.0", ancestors=("top",)),
        _Row("shared", "==2.0.0", ancestors=("top",)),
    ]
    _PROD = [
        _Row("bundler", "==5.0.0", ancestors=("top",)),
        _Row("bundler-fork", "==1.0.0"),
        _Row("fork-core", "==1.0.0", ancestors=("bundler-fork",)),
        _Row("inner", "==1.0.0", ancestors=("top",)),
        _Row("native-core", "==1.0.0", ancestors=("top",)),
        _Row("strings", "==4.0.0", ancestors=("top",)),
        _Row("top", "==1.0.0"),
        _Row("via-git", "==1.0.0", ancestors=("top",)),
        _Row("via-link", "==1.0.0", ancestors=("linked",)),
    ]
    _DEV = [
        _Row("tool", "==1.0.0", group=DependencyGroup.DEV),
        _Row("tool-only", "==1.0.0", group=DependencyGroup.DEV, ancestors=("tool",)),
    ]

    @pytest.mark.parametrize(
        ("filename", "content", "forked", "linked"),
        [
            pytest.param(
                "package-lock.json",
                _WHOLE_PACKAGE_LOCK_V3,
                ("", f"git+ssh://github.com/team/forked.git@{_SHA}"),
                "==0.1.0",
                id="package-lock-v3",
            ),
            pytest.param(
                "package-lock.json",
                _WHOLE_PACKAGE_LOCK_V1,
                ("", f"git+https://github.com/team/forked@{_SHA}"),
                "",
                id="package-lock-v1",
            ),
            pytest.param(
                "pnpm-lock.yaml", _WHOLE_PNPM_V6, ("==1.2.0", _CODELOAD), "==0.1.0", id="pnpm-v6"
            ),
            pytest.param(
                "pnpm-lock.yaml", _WHOLE_PNPM_V9, ("==1.2.0", _CODELOAD), "", id="pnpm-v9"
            ),
            pytest.param(
                "yarn.lock", _WHOLE_YARN_V1, ("==1.2.0", _CODELOAD), "==0.1.0", id="yarn-v1"
            ),
            pytest.param(
                "yarn.lock", _WHOLE_YARN_BERRY, ("==1.2.0", _GIT), "==0.1.0", id="yarn-berry"
            ),
            pytest.param(
                "bun.lock",
                _WHOLE_BUN,
                ("", "git+https://github.com/team/forked@0123456"),
                "",
                id="bun",
            ),
        ],
    )
    def test_every_package_is_a_row(self, tmp_path, filename, content, forked, linked):
        project = tmp_path / "project"
        _write(project / "package.json", json.dumps(self._MANIFEST))
        _write(project / filename, content)
        prod = [
            *self._PROD,
            _Row("forked", *forked, ancestors=("top",)),
            _Row("linked", linked, "../linked"),
        ]
        assert _scan(project, include_dev=False) == (sorted(prod + self._SHARED), [])
        shared = [row._replace(ancestors=("tool", "top")) for row in self._SHARED]
        assert _scan(project, include_dev=True) == (sorted(prod + shared + self._DEV), [])


_UNLISTED_ALIAS = (
    "holds an npm alias of a package that it does not list, which is not read; "
    "dependencies may be missing or incomplete"
)
_UNREAD_ENTRY = (
    "holds an entry without a package name or a version, which is not read; "
    "dependencies may be missing or incomplete"
)
_UNREAD_LINE = (
    "holds a line in a form Yarn does not write, which is not read; "
    "dependencies may be missing or incomplete"
)
_UNDESCRIBED_LINK = (
    "links packages to directories that are not scanned and does not describe them; what they "
    "depend on is not in this report (scan a directory that holds them as well)"
)


def _project(
    tmp_path: Path, dependencies: dict[str, str], filename: str, content: object
) -> tuple[Path, Path]:
    """A project with the lockfile ``content`` (text, or JSON); its directory and the lockfile."""
    project = tmp_path / "project"
    _write(project / "package.json", json.dumps({"name": "app", "dependencies": dependencies}))
    text = content if isinstance(content, str) else json.dumps(content)
    return project, _write(project / filename, text)


def _v3(**packages: dict[str, object]) -> dict[str, object]:
    return {"lockfileVersion": 3, "packages": {"": {"name": "app"}, **packages}}


class TestAliasNotInLockfile:
    """An alias whose package the lockfile does not list is a gap, never a package."""

    @staticmethod
    def _locks(field: str) -> dict[str, tuple[str, object]]:
        """``top`` needs ``nick``, an alias of ``real``, under ``field``."""
        alias = {field: {"nick": "npm:real@^1.0.0"}}
        return {
            "package-lock-v3": (
                "package-lock.json",
                _v3(**{"node_modules/top": _registry("1.0.0", **alias)}),
            ),
            "pnpm-v6": (
                "pnpm-lock.yaml",
                f"""\
                lockfileVersion: '6.0'
                packages:
                  /top@1.0.0:
                    {field}: {{nick: /real@1.0.0}}
                """,
            ),
            "pnpm-v9": (
                "pnpm-lock.yaml",
                f"""\
                lockfileVersion: '9.0'
                packages:
                  top@1.0.0: {{}}
                snapshots:
                  top@1.0.0:
                    {field}: {{nick: real@1.0.0}}
                """,
            ),
            "yarn-v1": (
                "yarn.lock",
                f"""\
                # yarn lockfile v1


                top@^1.0.0:
                  version "1.0.0"
                  {field}:
                    nick "npm:real@^1.0.0"
                """,
            ),
            "bun": (
                "bun.lock",
                {"lockfileVersion": 1, "packages": {"top": ["top@1.0.0", "", alias, "x"]}},
            ),
        }

    @pytest.mark.parametrize("fmt", ["package-lock-v3", "pnpm-v6", "pnpm-v9", "yarn-v1", "bun"])
    def test_required_alias_is_a_gap(self, tmp_path, fmt):
        project, lock = _project(tmp_path, {"top": "^1.0.0"}, *self._locks("dependencies")[fmt])
        rows, diags = _scan(project, include_dev=False)
        assert rows == [_Row("top", "==1.0.0")]
        assert _gaps(diags) == {(lock, _UNLISTED_ALIAS)}

    @pytest.mark.parametrize("fmt", ["package-lock-v3", "pnpm-v6", "pnpm-v9", "yarn-v1", "bun"])
    def test_optional_alias_is_clean(self, tmp_path, fmt):
        # A package manager may leave an optional dependency out.
        locks = self._locks("optionalDependencies")
        project, _ = _project(tmp_path, {"top": "^1.0.0"}, *locks[fmt])
        assert _scan(project, include_dev=False) == ([_Row("top", "==1.0.0")], [])

    @pytest.mark.parametrize(
        ("filename", "content"),
        [
            pytest.param(
                "package-lock.json",
                {
                    "lockfileVersion": 1,
                    "dependencies": {
                        "top": {"version": "1.0.0", "requires": {"nick": "npm:real@^1.0.0"}}
                    },
                },
                id="package-lock-v1",
            ),
            pytest.param(
                "yarn.lock",
                "__metadata:\n  version: 8\n\n"
                + _berry_entry("top@npm:^1.0.0", "top@npm:1.0.0", "1.0.0", nick="npm:real@^1.0.0"),
                id="yarn-berry",
            ),
        ],
    )
    def test_formats_that_do_not_tell_optional_dependencies(self, tmp_path, filename, content):
        project, lock = _project(tmp_path, {"top": "^1.0.0"}, filename, content)
        rows, diags = _scan(project, include_dev=False)
        assert rows == [_Row("top", "==1.0.0")]
        assert _gaps(diags) == {(lock, _UNLISTED_ALIAS)}

    def test_package_with_the_name_of_the_alias_is_not_its_target(self, tmp_path):
        # ``nick`` is a package as well, which only ``other`` needs.
        project, lock = _project(
            tmp_path,
            {"other": "^1.0.0", "top": "^1.0.0"},
            "yarn.lock",
            """\
            # yarn lockfile v1


            nick@^2.0.0:
              version "2.0.0"

            other@^1.0.0:
              version "1.0.0"
              dependencies:
                nick "^2.0.0"

            top@^1.0.0:
              version "1.0.0"
              dependencies:
                nick "npm:real@^1.0.0"
            """,
        )
        rows, diags = _scan(project, include_dev=False)
        assert rows == [
            _Row("nick", "==2.0.0", ancestors=("other",)),
            _Row("other", "==1.0.0"),
            _Row("top", "==1.0.0"),
        ]
        assert _gaps(diags) == {(lock, _UNLISTED_ALIAS)}


class TestAliasScope:
    def test_nested_alias_is_for_its_dependents_only(self, tmp_path):
        # ``nick`` is ``real`` in the directory of ``top`` and below it, and
        # the package ``nick`` everywhere else.
        project, _ = _project(
            tmp_path,
            {"other": "^1.0.0", "top": "^1.0.0"},
            "package-lock.json",
            _v3(
                **{
                    "node_modules/nick": _registry("2.0.0"),
                    "node_modules/other": _registry("1.0.0", dependencies={"nick": "^2.0.0"}),
                    "node_modules/top": _registry("1.0.0", dependencies={"deep": "^1.0.0"}),
                    "node_modules/top/node_modules/deep": _registry(
                        "1.0.0", dependencies={"nick": "npm:real@^1.0.0"}
                    ),
                    "node_modules/top/node_modules/nick": _registry("1.0.0", name="real"),
                }
            ),
        )
        assert _scan(project, include_dev=False) == (
            [
                _Row("deep", "==1.0.0", ancestors=("top",)),
                _Row("nick", "==2.0.0", ancestors=("other",)),
                _Row("other", "==1.0.0"),
                _Row("real", "==1.0.0", ancestors=("top",)),
                _Row("top", "==1.0.0"),
            ],
            [],
        )

    def test_scoped_names_under_a_dependent_in_a_bun_lock(self, tmp_path):
        packages = {
            "@s/nick": ["@s/nick@2.0.0", "", {}, "x"],
            "@s/other": ["@s/other@1.0.0", "", {"dependencies": {"@s/nick": "^2.0.0"}}, "x"],
            "@s/top": ["@s/top@1.0.0", "", {"dependencies": {"@s/nick": "npm:@s/real@^1"}}, "x"],
            "@s/top/@s/nick": ["@s/real@1.0.0", "", {"dependencies": {"leaf": "^1.0.0"}}, "x"],
            "@s/top/@s/nick/leaf": ["leaf@1.0.0", "", {}, "x"],
        }
        project, _ = _project(
            tmp_path,
            {"@s/other": "^1.0.0", "@s/top": "^1.0.0"},
            "bun.lock",
            {"lockfileVersion": 1, "packages": packages},
        )
        assert _scan(project, include_dev=False) == (
            [
                _Row("@s/nick", "==2.0.0", ancestors=("@s/other",)),
                _Row("@s/other", "==1.0.0"),
                _Row("@s/real", "==1.0.0", ancestors=("@s/top",)),
                _Row("@s/top", "==1.0.0"),
                _Row("leaf", "==1.0.0", ancestors=("@s/top",)),
            ],
            [],
        )

    def test_alias_without_a_version_in_a_yarn_v1_lock(self, tmp_path):
        project, _ = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "yarn.lock",
            """\
            # yarn lockfile v1


            "nick@npm:real":
              version "2.0.0"

            top@^1.0.0:
              version "1.0.0"
              dependencies:
                nick "npm:real"
            """,
        )
        assert _scan(project, include_dev=False) == (
            [_Row("real", "==2.0.0", ancestors=("top",)), _Row("top", "==1.0.0")],
            [],
        )

    def test_yarn_resolutions(self, tmp_path):
        # ``resolutions`` replaces what a dependent asks for and leaves the
        # dependent's entry as it was. ``moved`` is asked for as ``^1.0.0``
        # and locked under the version it was moved to; ``swapped`` is another
        # package for one dependent, and the lockfile does not say for which.
        project, _ = _project(
            tmp_path,
            {"other": "^1.0.0", "top": "^1.0.0"},
            "yarn.lock",
            """\
            # yarn lockfile v1


            moved@3.0.0:
              version "3.0.0"

            other@^1.0.0:
              version "1.0.0"
              dependencies:
                swapped "^1.0.0"

            swapped@^1.0.0:
              version "1.0.0"

            "swapped@npm:swapped-fork@1.0.0":
              version "1.0.0"

            top@^1.0.0:
              version "1.0.0"
              dependencies:
                moved "^1.0.0"
                swapped "^1.0.0"
            """,
        )
        assert _scan(project, include_dev=False) == (
            [
                _Row("moved", "==3.0.0", ancestors=("top",)),
                _Row("other", "==1.0.0"),
                _Row("swapped", "==1.0.0", ancestors=("other", "top")),
                _Row("swapped-fork", "==1.0.0", ancestors=("other", "top")),
                _Row("top", "==1.0.0"),
            ],
            [],
        )


class TestUnreadEntries:
    """What a lockfile holds in a form that is not read is a gap, and the rest is rows."""

    @pytest.mark.parametrize(
        ("filename", "content"),
        [
            pytest.param(
                "package-lock.json",
                _v3(
                    **{
                        "node_modules/bare": {"dependencies": {"leaf": "^1.0.0"}},
                        "node_modules/leaf": _registry("1.0.0"),
                        "node_modules/top": _registry("1.0.0", dependencies={"bare": "^1.0.0"}),
                        "packages/x/node_modules/": _registry("1.0.0"),
                    }
                ),
                id="package-lock-v3",
            ),
            pytest.param(
                "package-lock.json",
                {
                    "lockfileVersion": 1,
                    "dependencies": {
                        "": {"version": "1.0.0"},
                        "bare": {"requires": {"leaf": "^1.0.0"}},
                        "leaf": {"version": "1.0.0"},
                        "top": {"version": "1.0.0", "requires": {"bare": "^1.0.0"}},
                    },
                },
                id="package-lock-v1",
            ),
            pytest.param(
                "yarn.lock",
                """\
                # yarn lockfile v1


                bare@^1.0.0:
                  dependencies:
                    leaf "^1.0.0"

                leaf@^1.0.0:
                  version "1.0.0"

                top@^1.0.0:
                  version "1.0.0"
                  dependencies:
                    bare "^1.0.0"

                "":
                  version "1.0.0"
                """,
                id="yarn-v1",
            ),
            pytest.param(
                "yarn.lock",
                """\
                __metadata:
                  version: 8

                "bare@npm:^1.0.0":
                  resolution: "bare@npm:1.0.0"
                  dependencies:
                    leaf: "npm:^1.0.0"

                "leaf@npm:^1.0.0":
                  version: 1.0.0

                "top@npm:^1.0.0":
                  version: 1.0.0
                  dependencies:
                    bare: "npm:^1.0.0"

                ",":
                  version: 1.0.0
                """,
                id="yarn-berry",
            ),
        ],
    )
    def test_entry_without_a_version_keeps_its_edges(self, tmp_path, filename, content):
        project, lock = _project(tmp_path, {"top": "^1.0.0"}, filename, content)
        rows, diags = _scan(project, include_dev=False)
        assert rows == [_Row("leaf", "==1.0.0", ancestors=("top",)), _Row("top", "==1.0.0")]
        assert _gaps(diags) == {(lock, _UNREAD_ENTRY)}

    @pytest.mark.parametrize(
        ("filename", "content"),
        [
            pytest.param(
                "pnpm-lock.yaml",
                """\
                lockfileVersion: '9.0'
                packages:
                  top@1.0.0: {}
                  bare: {}
                  bare@latest: {}
                snapshots:
                  top@1.0.0: {}
                  file:../unnamed: {}
                """,
                id="pnpm",
            ),
            pytest.param(
                "bun.lock",
                {
                    "lockfileVersion": 1,
                    "packages": {"top": ["top@1.0.0", "", {}, "x"], "bare": ["bare", "", {}, "x"]},
                },
                id="bun",
            ),
        ],
    )
    def test_key_that_names_no_version(self, tmp_path, filename, content):
        project, lock = _project(tmp_path, {"top": "^1.0.0"}, filename, content)
        rows, diags = _scan(project, include_dev=False)
        assert rows == [_Row("top", "==1.0.0")]
        assert _gaps(diags) == {(lock, _UNREAD_ENTRY)}

    @pytest.mark.parametrize(
        "line",
        ["    broken", '    a "b" c', '    "unclosed ^1.0.0', "    {"],
        ids=["one-word", "three-words", "unclosed-quote", "brace"],
    )
    def test_line_yarn_does_not_write_does_not_end_the_entry(self, tmp_path, line):
        project, lock = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "yarn.lock",
            '# yarn lockfile v1\n\n\nleaf@^1.0.0:\n  version "1.0.0"\n\ntop@^1.0.0:\n'
            f'  version "1.0.0"\n  dependencies:\n{line}\n    leaf "^1.0.0"\n',
        )
        rows, diags = _scan(project, include_dev=False)
        assert rows == [_Row("leaf", "==1.0.0", ancestors=("top",)), _Row("top", "==1.0.0")]
        assert _gaps(diags) == {(lock, _UNREAD_LINE)}

    def test_lines_outside_an_entry_or_a_block(self, tmp_path):
        project, lock = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "yarn.lock",
            '# yarn lockfile v1\n\n\n  version "1.0.0"\n\ntop@^1.0.0:\n'
            '  version "1.0.0"\n    leaf "^1.0.0"\n',
        )
        rows, diags = _scan(project, include_dev=False)
        assert rows == [_Row("top", "==1.0.0")]
        assert _gaps(diags) == {(lock, _UNREAD_LINE)}

    def test_every_form_yarn_v1_writes_is_read(self, tmp_path):
        # Yarn quotes a value only when its own syntax needs it: a tag, a
        # hosting shorthand, and a bare name are written as they are.
        project, _ = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "yarn.lock",
            """\
            # yarn lockfile v1


            "@s/scoped@^1.0.0", "@s/scoped@>= 1 < 2":
              version "1.0.0"

            hosted@team/hosted:
              version "1.0.0"
              resolved "https://codeload.github.com/team/hosted/tar.gz/abc"

            starred@*:
              version "1.0.0"

            tagged@latest, tagged@next:
              version "1.0.0"
              prebuiltVariants:
                darwin-x64 "abc"
                broken

            top@^1.0.0:
              version "1.0.0"
              uid abc
              dependencies:
                "@s/scoped" ">= 1 < 2"
                hosted team/hosted
                starred "*"
              optionalDependencies:
                tagged next
            """,
        )
        origin = "https://codeload.github.com/team/hosted/tar.gz/abc"
        assert _scan(project, include_dev=False) == (
            [
                _Row("@s/scoped", "==1.0.0", ancestors=("top",)),
                _Row("hosted", "==1.0.0", origin, ancestors=("top",)),
                _Row("starred", "==1.0.0", ancestors=("top",)),
                _Row("tagged", "==1.0.0", ancestors=("top",)),
                _Row("top", "==1.0.0"),
            ],
            [],
        )


class TestLinksAndRepositories:
    """A package that is not a registry release is a row with its origin and its edges."""

    @pytest.mark.parametrize(
        ("link", "origin"),
        [
            ({"resolved": "../outside", "link": True}, "../outside"),
            ({"link": True}, "unrecorded source"),
        ],
        ids=["target-not-listed", "no-target"],
    )
    def test_link_whose_target_is_not_described_is_a_gap(self, tmp_path, link, origin):
        project, lock = _project(
            tmp_path,
            {"outside": "file:../outside"},
            "package-lock.json",
            _v3(**{"node_modules/outside": link}),
        )
        rows, diags = _scan(project, include_dev=False)
        assert rows == [_Row("outside", "", origin)]
        assert _gaps(diags) == {(lock, _UNDESCRIBED_LINK)}

    def test_what_is_not_installed_is_clean(self, tmp_path):
        # A peer that is not installed, and a link to a scanned directory
        # that the lockfile does not describe: its package.json is read.
        project, _ = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "package-lock.json",
            _v3(
                **{
                    "node_modules/member": {"resolved": "packages/member", "link": True},
                    "node_modules/top": _registry("1.0.0", peerDependencies={"peer": "^1.0.0"}),
                }
            ),
        )
        _dirs(project, "packages/member")
        assert _scan(project, include_dev=False) == ([_Row("top", "==1.0.0")], [])

    def test_edges_of_a_member_start_from_its_own_directory(self, tmp_path):
        # ``plugin`` needs ``member``, which the scan reads. The member's own
        # copy of ``leaf`` is the one it depends on.
        project, _ = _project(
            tmp_path,
            {"plugin": "^1.0.0"},
            "package-lock.json",
            _v3(
                **{
                    "node_modules/leaf": _registry("1.0.0", name="other-leaf"),
                    "node_modules/member": {"resolved": "packages/member", "link": True},
                    "node_modules/plugin": _registry("1.0.0", dependencies={"member": "^1.0.0"}),
                    "packages/member": {"version": "1.0.0", "dependencies": {"leaf": "^2.0.0"}},
                    "packages/member/node_modules/leaf": _registry("2.0.0"),
                }
            ),
        )
        _dirs(project, "packages/member")
        assert _scan(project, include_dev=False) == (
            [_Row("leaf", "==2.0.0", ancestors=("plugin",)), _Row("plugin", "==1.0.0")],
            [],
        )

    def test_pnpm_link_of_a_package(self, tmp_path):
        # An override can make a package depend on a directory. A member that
        # the project's own manifest declares is linked in ``importers`` only.
        project, lock = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "pnpm-lock.yaml",
            """\
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  inside: {specifier: workspace:^, version: link:packages/inside}
                  top: {specifier: ^1.0.0, version: 1.0.0}
                  unversioned: {specifier: ^1.0.0}
            packages:
              top@1.0.0: {}
            snapshots:
              top@1.0.0:
                dependencies:
                  inside: link:packages/inside
                  outside: link:../outside
            """,
        )
        _dirs(project, "packages/inside")
        rows, diags = _scan(project, include_dev=False)
        assert rows == [
            _Row("outside", "", "../outside", ancestors=("top",)),
            _Row("top", "==1.0.0"),
        ]
        assert _gaps(diags) == {(lock, _UNDESCRIBED_LINK)}

    @pytest.mark.parametrize(
        ("filename", "content", "version", "origin"),
        [
            pytest.param(
                "package-lock.json",
                _v3(
                    **{
                        "node_modules/leaf": _registry("1.0.0"),
                        "node_modules/nick": {
                            "name": "real-name",
                            "version": "2.0.0",
                            "resolved": f"git+ssh://git@github.com/team/forked.git#{_SHA}",
                            "dependencies": {"leaf": "^1.0.0"},
                        },
                    }
                ),
                "==2.0.0",
                f"git+ssh://github.com/team/forked.git@{_SHA}",
                id="package-lock-v3",
            ),
            pytest.param(
                "pnpm-lock.yaml",
                f"""\
                lockfileVersion: '6.0'
                dependencies:
                  nick:
                    specifier: github:team/forked
                    version: git@github.com+team/forked/{_SHA}
                packages:
                  /leaf@1.0.0: {{}}
                  git@github.com+team/forked/{_SHA}:
                    resolution: {{commit: {_SHA}, repo: git@github.com:team/forked.git, type: git}}
                    name: real-name
                    version: 2.0.0
                    dependencies: {{leaf: 1.0.0}}
                """,
                "==2.0.0",
                f"git+github.com:team/forked.git@{_SHA}",
                id="pnpm-v6",
            ),
            pytest.param(
                "pnpm-lock.yaml",
                f"""\
                lockfileVersion: '9.0'
                importers:
                  .:
                    dependencies:
                      nick:
                        specifier: github:team/forked
                        version: real-name@{_CODELOAD}
                packages:
                  leaf@1.0.0: {{}}
                  real-name@{_CODELOAD}:
                    resolution: {{tarball: {_CODELOAD}}}
                    version: 2.0.0
                snapshots:
                  leaf@1.0.0: {{}}
                  real-name@{_CODELOAD}:
                    dependencies: {{leaf: 1.0.0}}
                """,
                "==2.0.0",
                _CODELOAD,
                id="pnpm-v9",
            ),
            pytest.param(
                "yarn.lock",
                f"""\
                # yarn lockfile v1


                leaf@^1.0.0:
                  version "1.0.0"

                "nick@github:team/forked":
                  name real-name
                  version "2.0.0"
                  resolved "{_CODELOAD}"
                  dependencies:
                    leaf "^1.0.0"
                """,
                "==2.0.0",
                _CODELOAD,
                id="yarn-v1",
            ),
            pytest.param(
                "yarn.lock",
                "__metadata:\n  version: 8\n\n"
                + _berry_entry("leaf@npm:^1.0.0", "leaf@npm:1.0.0", "1.0.0")
                + _berry_entry(
                    "nick@github:team/forked",
                    f"real-name@https://github.com/team/forked.git#commit={_SHA}",
                    "2.0.0",
                    leaf="npm:^1.0.0",
                ),
                "==2.0.0",
                _GIT,
                id="yarn-berry",
            ),
            pytest.param(
                "bun.lock",
                {
                    "lockfileVersion": 1,
                    "packages": {
                        "leaf": ["leaf@1.0.0", "", {}, "x"],
                        "nick": [
                            "real-name@github:team/forked#0123456",
                            {"dependencies": {"leaf": "^1.0.0"}},
                            "team-forked-0123456",
                        ],
                    },
                },
                "",
                "git+https://github.com/team/forked@0123456",
                id="bun",
            ),
        ],
    )
    def test_repository_with_a_package_of_another_name(
        self, tmp_path, filename, content, version, origin
    ):
        # Declared, it is the declaration's row, under the declared name. A
        # package that nobody declares goes by its own.
        project, lock = _project(tmp_path, {"nick": "github:team/forked"}, filename, content)
        assert _scan(project, include_dev=False) == (
            [_Row("leaf", "==1.0.0", ancestors=("nick",)), _Row("nick", version, origin)],
            [],
        )
        undeclared = parse_npm_lockfile(lock, set(), set(), include_dev=False)
        assert {(d.name, d.origin) for d in undeclared} == {("leaf", ""), ("real-name", origin)}

    def test_snapshot_that_the_packages_do_not_hold_is_a_row(self, tmp_path):
        project, _ = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "pnpm-lock.yaml",
            """\
            lockfileVersion: '9.0'
            packages:
              top@1.0.0: {}
            snapshots:
              leaf@1.0.0: {}
              top@1.0.0:
                dependencies: {leaf: 1.0.0}
            """,
        )
        assert _scan(project, include_dev=False) == (
            [_Row("leaf", "==1.0.0", ancestors=("top",)), _Row("top", "==1.0.0")],
            [],
        )

    def test_one_package_from_the_registry_and_from_a_repository_is_two_rows(self, tmp_path):
        project, _ = _project(
            tmp_path,
            {"top": "^1.0.0"},
            "package-lock.json",
            _v3(
                **{
                    "node_modules/other": _registry("1.0.0", dependencies={"twin": "^1.0.0"}),
                    "node_modules/other/node_modules/twin": _registry(
                        "1.0.0", dependencies={"leaf": "^1.0.0"}
                    ),
                    "node_modules/leaf": _registry("1.0.0"),
                    "node_modules/top": _registry(
                        "1.0.0", dependencies={"other": "^1.0.0", "twin": "github:team/forked"}
                    ),
                    "node_modules/twin": {
                        "version": "1.0.0",
                        "resolved": f"git+ssh://git@github.com/team/forked.git#{_SHA}",
                    },
                }
            ),
        )
        origin = f"git+ssh://github.com/team/forked.git@{_SHA}"
        assert _scan(project, include_dev=False) == (
            [
                _Row("leaf", "==1.0.0", ancestors=("top",)),
                _Row("other", "==1.0.0", ancestors=("top",)),
                _Row("top", "==1.0.0"),
                _Row("twin", "==1.0.0", ancestors=("top",)),
                _Row("twin", "==1.0.0", origin, ancestors=("top",)),
            ],
            [],
        )


class TestWorkspaceMembers:
    """A member is the project's own code by where its entry leads, not by its name."""

    _BERRY = "__metadata:\n  version: 8\n\n" + "".join(
        [
            _berry_entry("leaf@npm:^1.0.0", "leaf@npm:1.0.0", "1.0.0"),
            _berry_entry("plugin@npm:^1.0.0", "plugin@npm:1.0.0", "1.0.0", core="npm:^1.0.0"),
        ]
    )

    def test_published_range_that_a_member_satisfies(self, tmp_path):
        lock = self._BERRY + _berry_entry(
            "core@npm:^1.0.0, core@workspace:packages/core",
            "core@workspace:packages/core",
            "0.0.0-use.local",
            leaf="npm:^1.0.0",
        )
        project, _ = _project(tmp_path, {"plugin": "^1.0.0"}, "yarn.lock", lock)
        _write(project / "packages" / "core" / "package.json", '{"name": "core"}')
        assert _scan(project, include_dev=False) == (
            [_Row("leaf", "==1.0.0", ancestors=("plugin",)), _Row("plugin", "==1.0.0")],
            [],
        )

    def test_published_version_beside_the_member_is_a_row(self, tmp_path):
        lock = (
            self._BERRY
            + _berry_entry("core@npm:^1.0.0", "core@npm:1.0.0", "1.0.0")
            + _berry_entry(
                "core@workspace:packages/core", "core@workspace:packages/core", "0.0.0-use.local"
            )
        )
        project, _ = _project(tmp_path, {"plugin": "^1.0.0"}, "yarn.lock", lock)
        _write(project / "packages" / "core" / "package.json", '{"name": "core"}')
        assert _scan(project, include_dev=False) == (
            [_Row("core", "==1.0.0", ancestors=("plugin",)), _Row("plugin", "==1.0.0")],
            [],
        )

    @pytest.mark.parametrize("fmt", ["yarn-berry", "bun"])
    def test_member_in_a_directory_that_is_not_scanned_is_a_row(self, tmp_path, fmt):
        locks = {
            "yarn-berry": (
                "yarn.lock",
                self._BERRY
                + _berry_entry(
                    "core@workspace:^, core@workspace:examples/core",
                    "core@workspace:examples/core",
                    "0.0.0-use.local",
                    leaf="npm:^1.0.0",
                ),
            ),
            "bun": (
                "bun.lock",
                {
                    "lockfileVersion": 1,
                    "workspaces": {
                        "": {"name": "app"},
                        "examples/core": {"name": "core", "dependencies": {"leaf": "^1.0.0"}},
                    },
                    "packages": {
                        "core": ["core@workspace:examples/core"],
                        "leaf": ["leaf@1.0.0", "", {}, "x"],
                    },
                },
            ),
        }
        project, _ = _project(tmp_path, {"core": "workspace:^"}, *locks[fmt])
        _write(project / "examples" / "core" / "package.json", '{"name": "core"}')
        assert _scan(project, include_dev=False) == (
            [_Row("core", "", "examples/core"), _Row("leaf", "==1.0.0", ancestors=("core",))],
            [],
        )
