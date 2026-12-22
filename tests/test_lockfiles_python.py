"""Tests for Python lockfile parsers (uv.lock, poetry.lock)."""

from __future__ import annotations

import re
import textwrap

import pytest

from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.python.lockfiles import (
    find_python_lockfiles,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_python_lockfile,
    parse_uv_lock,
)
from licenseal.models import DependencyGroup, Ecosystem
from tests._helpers import _link, _record_path_io, _resolve, _write


class TestFindPythonLockfiles:
    """Tree-wide Python lockfile discovery — polyglot setups often nest a
    Python lockfile under a service subdir (e.g. ``ml/uv.lock``) next to
    JS/Rust code."""

    def test_returns_empty_when_no_lockfile(self, tmp_path):
        assert find_python_lockfiles(tmp_path) == []

    def test_returns_root_plus_nested(self, tmp_path):
        (tmp_path / "uv.lock").write_text("version = 1\n")
        (tmp_path / "ml").mkdir()
        (tmp_path / "ml" / "uv.lock").write_text("version = 1\n")
        found = {p.relative_to(tmp_path).as_posix() for p in find_python_lockfiles(tmp_path)}
        assert found == {"uv.lock", "ml/uv.lock"}

    def test_priority_within_single_dir(self, tmp_path):
        # uv.lock wins over poetry.lock in the same directory.
        (tmp_path / "uv.lock").write_text("version = 1\n")
        (tmp_path / "poetry.lock").write_text("")
        found = find_python_lockfiles(tmp_path)
        assert [p.name for p in found] == ["uv.lock"]


class TestParseUvLock:
    def _write(self, tmp_path, content):
        path = tmp_path / "uv.lock"
        path.write_text(textwrap.dedent(content))
        return path

    def test_parses_simple_lock(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"
            dependencies = [
                { name = "requests" },
            ]

            [[package]]
            name = "requests"
            version = "2.31.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name: d for d in deps}
        assert names["click"].version_constraint == "==8.3.3"
        assert names["click"].depth == 0
        assert names["click"].is_transitive is False
        assert names["requests"].depth == 1
        assert names["requests"].is_transitive is True

    def test_pep503_separator_divergent_edge_connects(self, tmp_path):
        # PEP 503 folds runs of -_. and lowercases, so "my.pkg" / "my_pkg" /
        # "my-pkg" are one distribution. A parent that spells a child's name
        # with a different separator than the package node must still connect
        # the edge. Plain .lower() left the child unreachable → orphan-dropped;
        # canonicalize_name reconnects it.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "app"
            version = "1.0.0"
            dependencies = [
                { name = "my.pkg" },
            ]

            [[package]]
            name = "my_pkg"
            version = "2.0.0"
            """,
        )
        deps = parse_uv_lock(path, prod_root_names={"app"}, dev_root_names=set(), include_dev=False)
        names = {d.name: d for d in deps}
        assert "my_pkg" in names  # was orphan-dropped before the PEP 503 fix
        assert names["my_pkg"].depth == 1
        assert names["my_pkg"].group == DependencyGroup.PROD
        assert names["my_pkg"].direct_ancestors == ("app",)

    def test_pep503_root_name_separator_divergence_matches(self, tmp_path):
        # Direct-dep root names come from the manifest (e.g. "zope-interface");
        # the lock may spell the same distribution "zope.interface". PEP 503
        # canonicalization makes the root match so it's depth-0, not dropped.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "zope.interface"
            version = "6.1.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"zope-interface"}, dev_root_names=set(), include_dev=False
        )
        names = {d.name: d for d in deps}
        assert "zope.interface" in names
        assert names["zope.interface"].depth == 0

    def test_dedupes_same_name_version(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"

            [[package]]
            name = "click"
            version = "8.3.3"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert len(deps) == 1

    def test_skips_non_table_entries(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"
            """,
        )
        # This should parse cleanly even though we don't have malformed entries.
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert len(deps) == 1

    def test_handles_empty_or_missing_packages(self, tmp_path):
        path = self._write(tmp_path, "version = 1\n")
        assert (
            parse_uv_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_non_list_packages_field(self, tmp_path):
        # Manually craft TOML where 'package' isn't an array.
        path = tmp_path / "uv.lock"
        path.write_text("version = 1\npackage = 'oops'\n")
        assert (
            parse_uv_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_skips_non_table_entries_in_array(self, tmp_path):
        path = tmp_path / "uv.lock"
        path.write_text("version = 1\npackage = [42, 'oops']\n")
        assert (
            parse_uv_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_skips_entries_missing_name_or_version(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            version = "1.0.0"

            [[package]]
            name = "click"

            [[package]]
            name = "valid"
            version = "2.0.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_skips_editable_workspace_root(self, tmp_path):
        # uv.lock includes the project itself with `source = { editable = "." }`.
        # That entry is the project being scanned, not an external dep.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "myproject"
            version = "1.0.0"
            source = { editable = "." }

            [[package]]
            name = "click"
            version = "8.3.3"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["click"]

    def test_skips_virtual_workspace_member(self, tmp_path):
        # uv workspaces use `source = { virtual = true }` for sub-packages.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "submodule"
            version = "1.0.0"
            source = { virtual = true }

            [[package]]
            name = "click"
            version = "8.3.3"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["click"]

    def test_populates_direct_ancestors_from_uv_dependencies(self, tmp_path):
        # httpx -> httpcore -> certifi. Expect certifi to attribute to httpx.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "httpx"
            version = "0.28.1"
            dependencies = [
                { name = "httpcore" },
            ]

            [[package]]
            name = "httpcore"
            version = "1.0.9"
            dependencies = [
                { name = "certifi" },
            ]

            [[package]]
            name = "certifi"
            version = "2026.4.22"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"httpx"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["httpx"].direct_ancestors == ()
        assert by_name["httpcore"].direct_ancestors == ("httpx",)
        assert by_name["certifi"].direct_ancestors == ("httpx",)

    def test_handles_malformed_dependencies_field(self, tmp_path):
        # `dependencies = "oops"` (string instead of array) — must not crash.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"
            dependencies = "oops"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["click"]

    def test_skips_malformed_dependency_entries(self, tmp_path):
        # Non-dict entries in the dependencies array are skipped; entries
        # whose `name` isn't a string are also ignored.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"
            dependencies = [
                "oops",
                { name = 42 },
                { name = "real-dep" },
            ]

            [[package]]
            name = "real-dep"
            version = "1.0.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["real-dep"].direct_ancestors == ("click",)

    def test_drops_orphan_packages_not_reachable_from_any_root(self, tmp_path):
        # `lonely` is in the lockfile but no root reaches it — must be dropped.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"

            [[package]]
            name = "lonely"
            version = "1.0.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"click"}

    @pytest.mark.parametrize(
        ("prod", "dev"),
        [(set(), set()), ({"requests"}, {"pytest"})],
        ids=["no-roots", "roots-not-in-lockfile"],
    )
    def test_keeps_every_package_when_no_root_is_in_the_lockfile(self, tmp_path, prod, dev):
        # None of the discovered direct deps is in this lockfile, so nothing
        # can be attributed. Every package is kept as PROD with no ancestors
        # instead of the whole lockfile being dropped as orphans.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "myproject"
            version = "0.1.0"
            source = { virtual = "." }

            [[package]]
            name = "click"
            version = "8.3.3"
            dependencies = [{ name = "colorama" }]

            [[package]]
            name = "colorama"
            version = "0.4.6"
            """,
        )
        deps = parse_uv_lock(path, prod_root_names=prod, dev_root_names=dev, include_dev=False)
        assert {(d.name, d.group, d.depth, d.direct_ancestors) for d in deps} == {
            ("click", DependencyGroup.PROD, 1, ()),
            ("colorama", DependencyGroup.PROD, 1, ()),
        }

    def test_dev_dep_dropped_without_include_dev(self, tmp_path):
        # `pytest` is a dev root; without include_dev, it's dropped.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"

            [[package]]
            name = "pytest"
            version = "8.0.0"
            """,
        )
        deps = parse_uv_lock(
            path,
            prod_root_names={"click"},
            dev_root_names={"pytest"},
            include_dev=False,
        )
        assert {d.name for d in deps} == {"click"}

    def test_dev_only_transitive_attributed_via_reachability(self, tmp_path):
        # `dev-only-shared` is reachable only from a dev root → DEV.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"

            [[package]]
            name = "pytest"
            version = "8.0.0"
            dependencies = [
                { name = "dev-only-shared" },
            ]

            [[package]]
            name = "dev-only-shared"
            version = "1.0.0"
            """,
        )
        deps = parse_uv_lock(
            path,
            prod_root_names={"click"},
            dev_root_names={"pytest"},
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert by_name["dev-only-shared"].group == DependencyGroup.DEV
        assert by_name["dev-only-shared"].direct_ancestors == ("pytest",)

    def test_prod_wins_when_reachable_from_both_groups(self, tmp_path):
        # `shared` is reachable from a prod root AND a dev root → PROD takes precedence.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"
            dependencies = [
                { name = "shared" },
            ]

            [[package]]
            name = "pytest"
            version = "8.0.0"
            dependencies = [
                { name = "shared" },
            ]

            [[package]]
            name = "shared"
            version = "1.0.0"
            """,
        )
        deps = parse_uv_lock(
            path,
            prod_root_names={"click"},
            dev_root_names={"pytest"},
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert by_name["shared"].group == DependencyGroup.PROD

    def test_root_not_present_in_lockfile_is_ignored(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "click"
            version = "8.3.3"
            """,
        )
        deps = parse_uv_lock(
            path,
            prod_root_names={"click", "absent-prod"},
            dev_root_names={"absent-dev"},
            include_dev=True,
        )
        assert {d.name for d in deps} == {"click"}

    def test_populates_direct_ancestors_with_multiple_roots(self, tmp_path):
        # Two roots converging on one transitive.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "a"
            version = "1.0.0"
            dependencies = [
                { name = "shared" },
            ]

            [[package]]
            name = "b"
            version = "1.0.0"
            dependencies = [
                { name = "shared" },
            ]

            [[package]]
            name = "shared"
            version = "2.0.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"a", "b"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["shared"].direct_ancestors == ("a", "b")

    def test_malformed_toml_returns_empty_without_crashing(self, tmp_path):
        # Real-world case: another tool's UV-parser test fixture ships a
        # ``testdata/broken-lock/uv.lock`` that's literally one byte (``!``).
        # licenseal's walker picks it up by name; the parser must skip it
        # without crashing the whole scan with TOMLDecodeError.
        path = tmp_path / "uv.lock"
        path.write_text("!", encoding="utf-8")
        deps = parse_uv_lock(
            path,
            prod_root_names=set(),
            dev_root_names=set(),
            include_dev=True,
        )
        assert deps == []

    def test_follows_extras_requested_by_the_project(self, tmp_path):
        # The project asks for `django[argon2]`; argon2-cffi lives only in
        # django's [package.optional-dependencies] table. Its whole subtree
        # must be attributed to django instead of dropped as orphans.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "myproject"
            version = "0.1.0"
            source = { virtual = "." }
            dependencies = [
                { name = "django", extra = ["argon2"] },
            ]

            [[package]]
            name = "django"
            version = "6.1.1"
            dependencies = [
                { name = "asgiref" },
            ]

            [package.optional-dependencies]
            argon2 = [
                { name = "argon2-cffi" },
            ]
            bcrypt = [
                { name = "bcrypt" },
            ]

            [[package]]
            name = "asgiref"
            version = "3.12.1"

            [[package]]
            name = "argon2-cffi"
            version = "25.1.0"
            dependencies = [
                { name = "cffi" },
            ]

            [[package]]
            name = "cffi"
            version = "2.1.1"

            [[package]]
            name = "bcrypt"
            version = "5.0.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"django"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"django", "asgiref", "argon2-cffi", "cffi"}
        for name in ("argon2-cffi", "cffi"):
            assert by_name[name].group == DependencyGroup.PROD
            assert by_name[name].direct_ancestors == ("django",)
        # bcrypt is behind an extra nobody requested: not installed.
        assert "bcrypt" not in by_name

    def test_follows_extras_requested_by_transitive_packages(self, tmp_path):
        # Extras requested deeper in the graph count too, and an extra's
        # optional dependencies can request further extras of their own.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "app"
            version = "1.0.0"
            dependencies = [
                { name = "client", extra = ["http2"] },
                { name = "helper" },
            ]

            [[package]]
            name = "helper"
            version = "1.0.0"
            dependencies = [
                { name = "client", extra = ["http2"] },
            ]

            [[package]]
            name = "client"
            version = "1.0.0"

            [package.optional-dependencies]
            http2 = [
                { name = "codec", extra = ["fast"] },
            ]

            [[package]]
            name = "codec"
            version = "1.0.0"

            [package.optional-dependencies]
            fast = [
                { name = "accelerator" },
            ]

            [[package]]
            name = "accelerator"
            version = "1.0.0"
            """,
        )
        deps = parse_uv_lock(path, prod_root_names={"app"}, dev_root_names=set(), include_dev=False)
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"app", "helper", "client", "codec", "accelerator"}
        assert by_name["accelerator"].direct_ancestors == ("app",)

    @pytest.mark.parametrize(
        "source",
        [
            '{ editable = "." }',
            # A non-package project (`tool.uv.package = false`): uv records
            # `virtual` as a path, and the entry must still count as the
            # project, or the extras its dependency groups request are missed.
            '{ virtual = "." }',
        ],
    )
    def test_extras_requested_by_a_dependency_group_stay_dev(self, tmp_path, source):
        # A project's dependency groups are recorded under
        # [package.dev-dependencies]; extras requested there only install
        # dev-side packages.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "myproject"
            version = "0.1.0"
            source = SOURCE

            [package.dev-dependencies]
            dev = [
                { name = "server", extra = ["standard"] },
            ]

            [[package]]
            name = "server"
            version = "1.0.0"

            [package.optional-dependencies]
            standard = [
                { name = "reloader" },
            ]

            [[package]]
            name = "reloader"
            version = "1.0.0"
            """.replace("SOURCE", source),
        )
        with_dev = parse_uv_lock(
            path, prod_root_names=set(), dev_root_names={"server"}, include_dev=True
        )
        by_name = {d.name: d for d in with_dev}
        assert by_name["reloader"].group == DependencyGroup.DEV
        assert by_name["reloader"].direct_ancestors == ("server",)
        without_dev = parse_uv_lock(
            path, prod_root_names=set(), dev_root_names={"server"}, include_dev=False
        )
        assert without_dev == []

    @pytest.mark.parametrize("source", ['{ editable = "." }', '{ virtual = "." }'])
    def test_follows_extras_requested_in_the_projects_own_extras(self, tmp_path, source):
        # `[project.optional-dependencies] server = ["server[standard]"]` is
        # recorded in the project entry's [package.optional-dependencies];
        # the extra it requests must be followed like any other.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "myproject"
            version = "0.1.0"
            source = SOURCE

            [package.optional-dependencies]
            server = [
                { name = "server", extra = ["standard"] },
            ]

            [[package]]
            name = "server"
            version = "1.0.0"

            [package.optional-dependencies]
            standard = [
                { name = "reloader" },
            ]

            [[package]]
            name = "reloader"
            version = "1.0.0"
            """.replace("SOURCE", source),
        )
        deps = parse_uv_lock(
            path, prod_root_names={"server"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"server", "reloader"}
        assert by_name["reloader"].direct_ancestors == ("server",)

    def test_ignores_malformed_extras(self, tmp_path):
        # Non-list `extra` values, non-string extra names and non-table
        # optional-dependencies are skipped rather than crashing the scan.
        path = self._write(
            tmp_path,
            """\
            version = 1

            [[package]]
            name = "myproject"
            version = "0.1.0"
            source = { editable = "." }
            optional-dependencies = "not-a-table"
            dependencies = [
                { name = "a", extra = "not-a-list" },
                { name = "b", extra = [1, "real"] },
            ]

            [[package]]
            name = "a"
            version = "1.0.0"

            [[package]]
            name = "b"
            version = "1.0.0"

            [package.optional-dependencies]
            real = [
                { name = "c" },
            ]

            [[package]]
            name = "c"
            version = "1.0.0"
            """,
        )
        deps = parse_uv_lock(
            path, prod_root_names={"a", "b"}, dev_root_names=set(), include_dev=False
        )
        assert {d.name for d in deps} == {"a", "b", "c"}

    @pytest.mark.parametrize("reverse", [False, True])
    def test_one_version_from_two_sources_is_two_rows(self, tmp_path, reverse):
        # uv writes an entry for each source of a package. What any of them
        # requires is reported, whichever comes first.
        forks = [
            """
            [[package]]
            name = "lib"
            version = "1.0.0"
            source = { git = "https://example.org/team/lib?tag=v1#abc123" }
            dependencies = [{ name = "only-in-fork" }]

            [package.optional-dependencies]
            fast = [{ name = "fork-speedups" }]
            """,
            """
            [[package]]
            name = "lib"
            version = "1.0.0"
            source = { registry = "https://pypi.org/simple" }
            dependencies = [{ name = "only-in-release" }]

            [package.optional-dependencies]
            fast = [{ name = "release-speedups" }]
            """,
            """
            [[package]]
            name = "Lib"
            version = "1.0.0"
            source = { registry = "https://download.example.org/simple" }
            dependencies = [{ name = "only-in-mirror" }]
            """,
        ]
        children = ("only-in-fork", "fork-speedups", "only-in-release", "release-speedups")
        path = self._write(
            tmp_path,
            'version = 1\n[[package]]\nname = "app"\nsource = { virtual = "." }\n'
            'dependencies = [{ name = "lib", extra = ["fast"] }]\n'
            + "".join(textwrap.dedent(e) for e in (reversed(forks) if reverse else forks))
            + "".join(
                f'[[package]]\nname = "{name}"\nversion = "2.0"\n'
                for name in (*children, "only-in-mirror")
            ),
        )
        deps = parse_uv_lock(path, {"lib"}, set(), include_dev=False)
        assert sorted((d.version_constraint, d.origin) for d in deps if d.depth == 0) == [
            ("==1.0.0", ""),
            ("==1.0.0", "git+https://example.org/team/lib@abc123"),
        ]
        assert {d.name for d in deps if d.depth} == {*children, "only-in-mirror"}


class TestOwnPackageRequirements:
    """What uv.lock and poetry.lock record for the project's own packages are roots.

    Discovery passes no root here, as for a project whose manifest does not
    list its dependencies in a form it reads.
    """

    def _rows(self, tmp_path, content, *, prod=(), dev=(), name="uv.lock"):
        path = tmp_path / name
        path.write_text(textwrap.dedent(content), encoding="utf-8")
        with_dev, without = (
            parse_python_lockfile(path, set(prod), set(dev), include_dev)
            for include_dev in (True, False)
        )
        rows = {d.name: (d.group.value, d.depth, d.direct_ancestors) for d in with_dev}
        assert {d.name for d in without} == {n for n, row in rows.items() if row[0] == "prod"}
        return rows

    _PROJECT = """\
        version = 1
        [[package]]
        name = "app"
        source = { editable = "." }
        dependencies = [{ name = "Core.Lib" }]

        [package.optional-dependencies]
        fast = [{ name = "speedups" }]
        test = [{ name = "pytest" }]

        [package.dev-dependencies]
        dev = [{ name = "pytest" }, { name = "mypy" }]
        typing = [{ name = "mypy" }]
        gpu = [{ name = "gpu-runtime" }, { name = "mypy" }]

        [[package]]
        name = "core-lib"
        version = "1.0"
        dependencies = [{ name = "leaf" }]
        [[package]]
        name = "speedups"
        version = "1.0"
        [[package]]
        name = "pytest"
        version = "1.0"
        dependencies = [{ name = "leaf" }, { name = "iniconfig" }]
        [[package]]
        name = "mypy"
        version = "1.0"
        [[package]]
        name = "gpu-runtime"
        version = "1.0"
        [[package]]
        name = "leaf"
        version = "1.0"
        [[package]]
        name = "iniconfig"
        version = "1.0"
        [[package]]
        name = "stale"
        version = "1.0"
        """

    @pytest.mark.parametrize("dev", [(), ("mypy",)])
    def test_uv_project(self, tmp_path, dev):
        # ``mypy`` is production: the group ``gpu`` requires it, and no
        # development group holds all that ``gpu`` does. ``typing`` alone,
        # whose one requirement ``dev`` has too, would leave it development.
        assert self._rows(tmp_path, self._PROJECT, dev=dev) == {
            "core-lib": ("prod", 0, ()),
            "speedups": ("prod", 0, ()),
            "pytest": ("dev", 0, ()),
            "mypy": ("prod", 0, ()),
            "gpu-runtime": ("prod", 0, ()),
            "leaf": ("prod", 1, ("core-lib", "pytest")),
            "iniconfig": ("dev", 1, ("pytest",)),
        }

    def test_uv_group_that_a_development_group_includes_is_development(self, tmp_path):
        rows = self._rows(
            tmp_path,
            self._PROJECT.replace('gpu = [{ name = "gpu-runtime" }, { name = "mypy" }]', ""),
        )
        assert rows["mypy"] == ("dev", 0, ())
        assert "gpu-runtime" not in rows

    def test_uv_workspace(self, tmp_path):
        # The requirements of every member count, and so do the groups of a
        # workspace root that is no package.
        (tmp_path / "packages" / "a").mkdir(parents=True)
        rows = self._rows(
            tmp_path,
            """\
            version = 1

            [manifest]
            members = ["a"]

            [manifest.dependency-groups]
            dev = [{ name = "server", extras = ["standard"], specifier = ">=1" }]

            [[package]]
            name = "a"
            version = "1.0"
            source = { editable = "packages/a" }
            dependencies = [{ name = "alpha" }]
            [[package]]
            name = "alpha"
            version = "1.0"
            [[package]]
            name = "server"
            version = "1.0"
            [package.optional-dependencies]
            standard = [{ name = "reloader" }]
            [[package]]
            name = "reloader"
            version = "1.0"
            """,
        )
        assert rows == {
            "alpha": ("prod", 0, ()),
            "server": ("dev", 0, ()),
            "reloader": ("dev", 1, ("server",)),
        }

    _MEMBERS = """\
        version = 1
        [[package]]
        name = "app"
        source = { editable = "app" }
        dependencies = [{ name = "shared-lib", extra = ["all"] }]
        [package.optional-dependencies]
        docs = [{ name = "shared-lib", extra = ["lint"] }]
        [[package]]
        name = "Shared_Lib"
        source = { editable = "lib" }
        [package.optional-dependencies]
        all = [{ name = "shared-lib", extra = ["test", "all"] }, { name = "runner", extra = ["x"] }]
        test = [{ name = "pytest" }]
        lint = [{ name = "linter" }]
        [[package]]
        name = "runner"
        version = "1.0"
        [package.optional-dependencies]
        x = [{ name = "leaf" }]
        [[package]]
        name = "pytest"
        version = "1.0"
        dependencies = [{ name = "leaf" }]
        [[package]]
        name = "linter"
        version = "1.0"
        [[package]]
        name = "leaf"
        version = "1.0"
        """

    def test_uv_extra_that_another_own_package_requires(self, tmp_path):
        """It is production when that package's own dependencies name it, whatever it is called."""
        for name in ("app", "lib"):
            (tmp_path / name).mkdir()
        assert self._rows(tmp_path, self._MEMBERS, dev=["pytest"]) == {
            "runner": ("prod", 0, ()),
            "pytest": ("prod", 0, ()),
            "leaf": ("prod", 1, ("pytest", "runner")),
            "linter": ("dev", 0, ()),
        }

    def test_poetry_path_package_in_the_project(self, tmp_path):
        (tmp_path / "libs" / "own").mkdir(parents=True)
        rows = self._rows(
            tmp_path,
            """\
            [[package]]
            name = "own"
            version = "0.1"
            [package.dependencies]
            Core_Lib = ">=1"
            speedups = {version = "*", optional = true}
            split = [
                {version = ">=2", markers = "os_name == 'nt'"},
                {version = ">=1", optional = true},
            ]
            [package.source]
            type = "directory"
            url = "libs/own"
            [[package]]
            name = "core-lib"
            version = "1.0"
            [[package]]
            name = "split"
            version = "2.0"
            [[package]]
            name = "speedups"
            version = "1.0"
            [[package]]
            name = "pytest"
            version = "1.0"
            """,
            dev=["pytest"],
            name="poetry.lock",
        )
        assert rows == {
            "core-lib": ("prod", 0, ()),
            "split": ("prod", 0, ()),
            "pytest": ("dev", 0, ()),
        }


def _required(names):
    """A uv.lock list of requirements, from names separated by spaces."""
    return "[" + ", ".join(f'{{ name = "{name}" }}' for name in names.split()) + "]"


def _own_package(name="app", place="{ editable = '.' }", *, requires="", extras=(), groups=()):
    """A uv.lock entry of an own package, each of its lists given as ``"name: a b"``."""
    lines = ["[[package]]", f'name = "{name}"', f"source = {place}"]
    lines.append(f"dependencies = {_required(requires)}")
    for title, lists in (("optional-dependencies", extras), ("dev-dependencies", groups)):
        lines.append(f"[package.{title}]")
        for key, _, names in (text.partition(": ") for text in lists):
            lines.append(f"{key} = {_required(names)}")
    return "\n".join([*lines, ""])


def _released(requires):
    """The uv.lock entries of registry packages: what each one requires, by its name."""
    return "".join(
        f'[[package]]\nname = "{name}"\nversion = "1.0"\ndependencies = {_required(names)}\n'
        for name, names in requires.items()
    )


class TestListsThatIncludeOthers:
    """A list that includes another one does not make what that one requires its own.

    uv.lock holds every dependency group and extra in full. The package's
    pyproject.toml says what each includes. Where it does not, a list is taken
    to include a development one whose every requirement it holds.
    """

    _CATCH_ALL = """\
        [project]
        name = "app"
        dependencies = ["core"]

        [dependency-groups]
        dev = ["runner", "faker", "schemas"]
        docs = ["sitegen", "formatter"]
        linting = ["linter", "checker"]
        typechecking = ["checker", "stubs"]
        build = ["builder", "uploader"]
        all = [
            { include-group = "dev" },
            { include-group = "docs" },
            { include-group = "linting" },
            { include-group = "typechecking" },
            { include-group = "build" },
        ]
        """

    @pytest.mark.parametrize(
        ("pyproject", "gaps"),
        [
            (_CATCH_ALL, []),
            (None, []),
            ("[project]\nname = 'app'\ndynamic = ['dependencies']\n", []),
            ("[project\n", ["is not valid TOML; skipped"]),
        ],
        ids=["declared", "no-manifest", "not-declared", "unreadable"],
    )
    def test_catch_all_group(self, tmp_path, pyproject, gaps):
        if pyproject is not None:
            _write(tmp_path / "pyproject.toml", pyproject)
        lists = {
            "dev": "runner faker schemas",
            "docs": "sitegen formatter",
            "linting": "linter checker",
            "typechecking": "checker stubs",
            "build": "builder uploader",
        }
        names = dict.fromkeys(" ".join(lists.values()).split(), "")
        groups = [f"{group}: {held}" for group, held in lists.items()]
        groups.append(f"all: {' '.join(names)}")
        lock = _own_package(requires="core", groups=groups) + _released(
            names | {"core": "leaf", "leaf": "", "seeds": "", "faker": "leaf seeds"}
        )
        (tmp_path / "uv.lock").write_text(f"version = 1\n{lock}", encoding="utf-8")

        prod = {"core", "leaf", "linter", "checker", "stubs", "builder", "uploader"}
        dev = {"runner", "faker", "schemas", "sitegen", "formatter", "seeds"}
        rows, diags = _resolve(tmp_path)
        assert rows == {(name, "==1.0", DependencyGroup.PROD) for name in prod} | {
            (name, "==1.0", DependencyGroup.DEV) for name in dev
        }
        assert sorted({diag.reason for diag in diags}) == gaps
        rows, _ = _resolve(tmp_path, include_dev=False)
        assert rows == {(name, "==1.0", DependencyGroup.PROD) for name in prod}

    def _rows(self, tmp_path, own, pyproject=""):
        """The production and the development rows, with no root from discovery."""
        if pyproject:
            _write(tmp_path / "pyproject.toml", pyproject)
        path = tmp_path / "uv.lock"
        named = dict.fromkeys(re.findall(r'\{ name = "([^"]+)"', own), "")
        path.write_text(f"version = 1\n{own}{_released(named)}", encoding="utf-8")
        deps = parse_python_lockfile(path, set(), set(), include_dev=True)
        assert {d.depth for d in deps} == {0}
        return tuple(
            " ".join(sorted(d.name for d in deps if d.group == group))
            for group in (DependencyGroup.PROD, DependencyGroup.DEV)
        )

    @pytest.mark.parametrize(
        ("groups", "declared", "prod", "dev"),
        [
            # A production group that lists what a development one lists too.
            (
                ["dev: a shared", "release: b shared"],
                "dev = ['a', 'shared']\nrelease = ['b', 'shared']",
                "b shared",
                "a",
            ),
            (
                ["dev: a shared", "all: a b shared"],
                "dev = ['a', 'shared']\nall = [{ include-group = 'dev' }, 'Shared>=1', 'b']",
                "b shared",
                "a",
            ),
            # Through any number of groups, production ones among them.
            (
                ["dev: a b c", "qa: b c", "style: c", "all: a b c", "every: a b c"],
                "dev = ['a', { include-group = 'QA' }]\n"
                "qa = ['b', { include-group = 'style' }]\n"
                "style = ['c']\n"
                "all = [{ include-group = 'dev' }]\n"
                "every = [{ include-group = 'all' }]",
                "",
                "a b c",
            ),
            # A requirement that no included group accounts for.
            (
                ["dev: a", "all: a b"],
                "dev = ['a']\nall = [{ include-group = 'dev' }]",
                "b",
                "a",
            ),
            # Groups that uv rejects: what they hold is not lost.
            (
                ["one: a", "two: a"],
                "one = [{ include-group = 'two' }]\ntwo = [{ include-group = 'one' }]",
                "a",
                "",
            ),
        ],
    )
    def test_groups_the_manifest_declares(self, tmp_path, groups, declared, prod, dev):
        pyproject = f"[project]\nname = 'app'\n[dependency-groups]\n{declared}\n"
        assert self._rows(tmp_path, _own_package(groups=groups), pyproject) == (prod, dev)

    @pytest.mark.parametrize(
        ("pyproject", "expected"),
        [
            ("[dependency-groups]\ndev = ['a', 'b']\ngpu = ['b']\n", ("b", "a")),
            (
                "[dependency-groups]\ngpu = ['b']\n[tool.uv]\ndev-dependencies = ['a', 'b']\n",
                ("b", "a"),
            ),
            (
                "[dependency-groups]\ndev = ['a', { include-group = 'gpu' }]\ngpu = ['b']\n",
                ("", "a b"),
            ),
            ("", ("", "a b")),
        ],
        ids=["listed-twice", "uv-dev-dependencies", "included", "lock-only"],
    )
    def test_group_a_development_group_holds_all_of(self, tmp_path, pyproject, expected):
        # The lock is the same for a group that ``dev`` includes and for one
        # that lists some of the same requirements.
        own = _own_package(groups=["dev: a b", "gpu: b"])
        assert self._rows(tmp_path, own, pyproject) == expected

    @pytest.mark.parametrize("declared", [True, False])
    @pytest.mark.parametrize(
        ("lists", "pyproject", "prod", "dev"),
        [
            (
                {"extras": ["test: a", "fast: b", "all: a b c"]},
                "[project.optional-dependencies]\n"
                "test = ['a']\nfast = ['b']\nall = ['App[Test,fast]', 'c']",
                "b c",
                "a",
            ),
            (
                {"extras": ["test: a"], "groups": ["bench: a b"]},
                "[project.optional-dependencies]\ntest = ['a']\n"
                "[dependency-groups]\nbench = ['app[test]', 'b']",
                "b",
                "a",
            ),
            (
                {"extras": ["test: a", "all: a"]},
                "[project.optional-dependencies]\ntest = ['a']\nall = ['app[test]']",
                "",
                "a",
            ),
            # Only the name of an extra makes it a development one, and an
            # extra includes no dependency group.
            (
                {"extras": ["dev: a b", "fast: b"]},
                "[project.optional-dependencies]\ndev = ['a', 'app[fast]']\nfast = ['b']",
                "b",
                "a",
            ),
            (
                {"extras": ["fast: a b"], "groups": ["dev: a"]},
                "[project.optional-dependencies]\nfast = ['a', 'b']\n"
                "[dependency-groups]\ndev = ['a']",
                "a b",
                "",
            ),
            (
                {"extras": ["fast: a"], "groups": ["dev: a b"]},
                "[project.optional-dependencies]\nfast = ['a']\n"
                "[dependency-groups]\ndev = ['app[fast]', 'b']",
                "a",
                "b",
            ),
            # What the project itself requires is production.
            (
                {"requires": "a", "extras": ["test: a b"], "groups": ["dev: a b"]},
                "dependencies = ['a']\n[project.optional-dependencies]\ntest = ['a', 'b']\n"
                "[dependency-groups]\ndev = ['app[test]']",
                "a",
                "b",
            ),
        ],
    )
    def test_extras(self, tmp_path, lists, pyproject, prod, dev, declared):
        pyproject = f"[project]\nname = 'app'\n{pyproject}\n" if declared else ""
        assert self._rows(tmp_path, _own_package(**lists), pyproject) == (prod, dev)

    def test_each_package_of_a_workspace_by_its_own_manifest(self, tmp_path):
        # In the root and in the member, ``gpu`` holds part of ``dev``. Only
        # the member includes it there.
        _write(
            tmp_path / "pyproject.toml",
            "[dependency-groups]\ndev = ['a', 'b']\ngpu = ['b']\n",
        )
        (tmp_path / "libs" / "one").mkdir(parents=True)
        _write(
            tmp_path / "libs" / "one" / "pyproject.toml",
            "[dependency-groups]\ndev = ['c', { include-group = 'gpu' }]\ngpu = ['d']\n",
        )
        manifest = (
            '[manifest.dependency-groups]\ndev = [{ name = "a" }, { name = "b" }]\n'
            'gpu = [{ name = "b" }]\n'
        )
        member = _own_package("one", "{ virtual = 'libs/one' }", groups=["dev: c d", "gpu: d"])
        assert self._rows(tmp_path, manifest + member) == ("b", "a c d")

    @pytest.mark.parametrize(
        "place", ["//elsewhere/share", "../elsewhere", "C:/elsewhere", "missing/elsewhere"]
    )
    def test_place_the_scan_does_not_read_is_not_looked_at(self, tmp_path, monkeypatch, place):
        project = tmp_path / "project"
        project.mkdir()
        own = _own_package("app", f"{{ virtual = '{place}' }}", groups=["dev: a b", "gpu: b"])
        looked_at = _record_path_io(monkeypatch, "elsewhere")
        assert self._rows(project, own) == ("", "a b")
        if not place.startswith("missing"):
            assert [call for call in looked_at if "elsewhere" in call[1]] == []

    def test_manifest_in_a_directory_the_scan_skips(self, tmp_path):
        (tmp_path / "vendor" / "one").mkdir(parents=True)
        _write(
            tmp_path / "vendor" / "one" / "pyproject.toml",
            "[dependency-groups]\ndev = ['a']\ngpu = ['b']\n",
        )
        own = _own_package("one", "{ virtual = 'vendor/one' }", groups=["dev: a b", "gpu: b"])
        assert self._rows(tmp_path, own) == ("", "a b")

    def test_manifest_that_is_no_file_of_the_project(self, tmp_path, monkeypatch):
        own = _own_package(groups=["dev: a b", "gpu: b"])
        project = tmp_path / "project"
        manifest = project / "pyproject.toml"
        manifest.mkdir(parents=True)
        with collect_read_diagnostics() as diags:
            assert self._rows(project, own) == ("", "a b")
            _write(tmp_path / "pyproject.toml", "[dependency-groups]\ndev = ['a']\ngpu = ['b']\n")
            manifest.rmdir()
            _write(manifest, "")
            _link(monkeypatch, {manifest: "../pyproject.toml"})
            assert self._rows(project, own) == ("", "a b")
        assert diags == []


class TestParsePoetryLock:
    def _write(self, tmp_path, content):
        path = tmp_path / "poetry.lock"
        path.write_text(textwrap.dedent(content))
        return path

    def test_parses_main_and_dev(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            [[package]]
            name = "click"
            version = "8.3.3"
            category = "main"

            [[package]]
            name = "pytest"
            version = "8.0.0"
            category = "dev"
            """,
        )
        prod = parse_poetry_lock(
            path, prod_root_names={"click"}, dev_root_names={"pytest"}, include_dev=False
        )
        assert {d.name for d in prod} == {"click"}

        all_deps = parse_poetry_lock(
            path, prod_root_names={"click"}, dev_root_names={"pytest"}, include_dev=True
        )
        groups = {d.name: d.group for d in all_deps}
        assert groups["click"] == DependencyGroup.PROD
        assert groups["pytest"] == DependencyGroup.DEV

    def test_dedupes_same_name_version(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            [[package]]
            name = "click"
            version = "8.3.3"
            category = "main"

            [[package]]
            name = "click"
            version = "8.3.3"
            category = "main"
            """,
        )
        deps = parse_poetry_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert len(deps) == 1

    def test_handles_missing_packages_field(self, tmp_path):
        path = self._write(tmp_path, "metadata = {python-versions = '>=3.10'}\n")
        assert (
            parse_poetry_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_non_list_packages_field(self, tmp_path):
        path = tmp_path / "poetry.lock"
        path.write_text("package = 'bad'\n")
        assert (
            parse_poetry_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_skips_non_table_entries_in_array(self, tmp_path):
        path = tmp_path / "poetry.lock"
        path.write_text("package = [42, 'oops']\n")
        assert (
            parse_poetry_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_skips_entries_missing_name_or_version(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            [[package]]
            version = "1.0.0"
            category = "main"

            [[package]]
            name = "click"
            category = "main"

            [[package]]
            name = "valid"
            version = "2.0.0"
            category = "main"
            """,
        )
        deps = parse_poetry_lock(
            path, prod_root_names={"valid"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_handles_malformed_dependencies_field(self, tmp_path):
        # `dependencies = "oops"` (string instead of table) — must not crash.
        path = self._write(
            tmp_path,
            """\
            [[package]]
            name = "click"
            version = "8.3.3"
            category = "main"
            dependencies = "oops"
            """,
        )
        deps = parse_poetry_lock(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["click"]

    def test_drops_orphans_and_dev_when_not_included(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            [[package]]
            name = "click"
            version = "8.3.3"
            category = "main"

            [[package]]
            name = "pytest"
            version = "8.0.0"
            category = "dev"

            [[package]]
            name = "lonely"
            version = "9.0.0"
            category = "main"
            """,
        )
        deps = parse_poetry_lock(
            path,
            prod_root_names={"click"},
            dev_root_names={"pytest"},
            include_dev=False,
        )
        assert {d.name for d in deps} == {"click"}

    def test_keeps_every_package_when_no_root_is_in_the_lockfile(self, tmp_path):
        # Same lockfile shape, but none of the roots is in it: every package
        # is kept as PROD with no ancestors, whatever ``category`` says.
        path = self._write(
            tmp_path,
            """\
            [[package]]
            name = "click"
            version = "8.3.3"
            category = "main"

            [package.dependencies]
            colorama = "*"

            [[package]]
            name = "colorama"
            version = "0.4.6"
            category = "main"

            [[package]]
            name = "pytest"
            version = "8.0.0"
            category = "dev"
            """,
        )
        deps = parse_poetry_lock(
            path, prod_root_names={"requests"}, dev_root_names=set(), include_dev=False
        )
        assert {(d.name, d.group, d.depth, d.direct_ancestors) for d in deps} == {
            ("click", DependencyGroup.PROD, 1, ()),
            ("colorama", DependencyGroup.PROD, 1, ()),
            ("pytest", DependencyGroup.PROD, 1, ()),
        }

    def test_populates_direct_ancestors_from_dependencies_table(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            [[package]]
            name = "httpx"
            version = "0.28.1"
            category = "main"
            [package.dependencies]
            httpcore = ">=1.0"

            [[package]]
            name = "httpcore"
            version = "1.0.9"
            category = "main"
            [package.dependencies]
            certifi = "*"

            [[package]]
            name = "certifi"
            version = "2026.4.22"
            category = "main"
            """,
        )
        deps = parse_poetry_lock(
            path, prod_root_names={"httpx"}, dev_root_names=set(), include_dev=False
        )
        by_name = {d.name: d for d in deps}
        assert by_name["httpx"].direct_ancestors == ()
        assert by_name["httpcore"].direct_ancestors == ("httpx",)
        assert by_name["certifi"].direct_ancestors == ("httpx",)

    def test_one_version_from_two_sources_is_two_rows(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            [[package]]
            name = "lib"
            version = "1.0.0"
            [package.dependencies]
            only-in-release = "*"

            [[package]]
            name = "Lib"
            version = "1.0.0"
            [package.dependencies]
            only-in-fork = "*"
            [package.source]
            type = "git"
            url = "https://example.org/team/lib.git"
            resolved_reference = "abc123"

            [[package]]
            name = "only-in-release"
            version = "1.0"

            [[package]]
            name = "only-in-fork"
            version = "1.0"
            """,
        )
        deps = parse_poetry_lock(path, {"lib"}, set(), include_dev=False)
        assert [(d.name, d.origin, d.direct_ancestors) for d in deps] == [
            ("lib", "", ()),
            ("Lib", "git+https://example.org/team/lib.git@abc123", ()),
            ("only-in-release", "", ("Lib",)),
            ("only-in-fork", "", ("Lib",)),
        ]


class TestParsePythonLockfileDispatch:
    def test_dispatches_to_uv(self, tmp_path):
        path = tmp_path / "uv.lock"
        path.write_text(
            textwrap.dedent(
                """\
                version = 1
                [[package]]
                name = "click"
                version = "8.3.3"
                """
            )
        )
        deps = parse_python_lockfile(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].ecosystem == Ecosystem.PYTHON

    def test_dispatches_to_poetry(self, tmp_path):
        path = tmp_path / "poetry.lock"
        path.write_text(
            textwrap.dedent(
                """\
                [[package]]
                name = "click"
                version = "8.3.3"
                category = "main"
                """
            )
        )
        deps = parse_python_lockfile(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "click"

    def test_dispatches_to_pipfile(self, tmp_path):
        path = tmp_path / "Pipfile.lock"
        path.write_text('{"default": {"click": {"version": "==8.3.3"}}, "develop": {}}')
        deps = parse_python_lockfile(
            path, prod_root_names={"click"}, dev_root_names=set(), include_dev=False
        )
        assert deps[0].name == "click"
        assert deps[0].version_constraint == "==8.3.3"

    def test_unsupported_filename_raises(self, tmp_path):
        path = tmp_path / "requirements.lock"
        path.write_text("{}")
        with pytest.raises(ValueError, match="Unsupported"):
            parse_python_lockfile(
                path, prod_root_names=set(), dev_root_names=set(), include_dev=False
            )


class TestParsePipfileLock:
    def _write(self, tmp_path, content):
        path = tmp_path / "Pipfile.lock"
        path.write_text(textwrap.dedent(content))
        return path

    def test_parses_default_and_develop(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            {
                "_meta": {"hash": {"sha256": "abc"}},
                "default": {
                    "click": {"version": "==8.3.3", "hashes": ["sha256:..."]},
                    "requests": {"version": "==2.31.0"}
                },
                "develop": {
                    "pytest": {"version": "==8.0.0"}
                }
            }
            """,
        )
        deps = parse_pipfile_lock(
            path,
            prod_root_names={"click"},
            dev_root_names={"pytest"},
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert by_name["click"].group == DependencyGroup.PROD
        assert by_name["click"].depth == 0  # named in prod_root_names → direct
        assert by_name["click"].version_constraint == "==8.3.3"
        # requests is in `default` but not a declared root → transitive.
        assert by_name["requests"].group == DependencyGroup.PROD
        assert by_name["requests"].depth == 1
        assert by_name["requests"].direct_ancestors == ()
        assert by_name["pytest"].group == DependencyGroup.DEV
        assert by_name["pytest"].depth == 0

    def test_no_include_dev_drops_develop_section(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            {
                "default": {"click": {"version": "==8.3.3"}},
                "develop": {"pytest": {"version": "==8.0.0"}}
            }
            """,
        )
        deps = parse_pipfile_lock(
            path,
            prod_root_names={"click"},
            dev_root_names={"pytest"},
            include_dev=False,
        )
        assert {d.name for d in deps} == {"click"}

    def test_git_source_and_archive_carry_an_origin_and_a_local_directory_is_own_code(
        self, tmp_path
    ):
        (tmp_path / "local").mkdir()
        path = self._write(
            tmp_path,
            """\
            {
                "default": {
                    "git-dep": {"git": "https://example.com/repo.git", "ref": "abc"},
                    "path-dep": {"path": "./local"},
                    "file-dep": {"file": "./dist/pkg.tar.gz"},
                    "real": {"version": "==1.0.0"}
                }
            }
            """,
        )
        deps = parse_pipfile_lock(
            path, prod_root_names={"real"}, dev_root_names=set(), include_dev=False
        )
        assert [(d.name, d.version_constraint, d.origin) for d in deps] == [
            ("git-dep", "", "git+https://example.com/repo.git@abc"),
            ("file-dep", "", "./dist/pkg.tar.gz"),
            ("real", "==1.0.0", ""),
        ]

    def test_skips_entries_missing_version(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            {
                "default": {
                    "no-version": {"hashes": ["sha256:..."]},
                    "empty-version": {"version": ""},
                    "non-string-version": {"version": 42},
                    "valid": {"version": "==1.0.0"}
                }
            }
            """,
        )
        deps = parse_pipfile_lock(
            path, prod_root_names=set(), dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["valid"]

    def test_skips_non_dict_entry_values(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            {
                "default": {
                    "bad": "oops",
                    "good": {"version": "==1.0.0"}
                }
            }
            """,
        )
        deps = parse_pipfile_lock(
            path, prod_root_names=set(), dev_root_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == ["good"]

    def test_handles_non_dict_section_value(self, tmp_path):
        # If `default` somehow isn't a dict (malformed lockfile), skip cleanly.
        path = self._write(tmp_path, '{"default": "oops", "develop": {}}')
        assert (
            parse_pipfile_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_empty_lockfile(self, tmp_path):
        path = self._write(tmp_path, "{}")
        assert (
            parse_pipfile_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_malformed_json(self, tmp_path):
        path = self._write(tmp_path, "{not valid json")
        assert (
            parse_pipfile_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_handles_non_object_root(self, tmp_path):
        path = self._write(tmp_path, "[1, 2, 3]")
        assert (
            parse_pipfile_lock(path, prod_root_names=set(), dev_root_names=set(), include_dev=False)
            == []
        )

    def test_dev_root_marks_depth_zero(self, tmp_path):
        # A name in dev_root_names but living in `develop` is depth=0 DEV.
        path = self._write(
            tmp_path,
            """\
            {
                "default": {},
                "develop": {
                    "pytest": {"version": "==8.0.0"},
                    "iniconfig": {"version": "==2.0.0"}
                }
            }
            """,
        )
        deps = parse_pipfile_lock(
            path,
            prod_root_names=set(),
            dev_root_names={"pytest"},
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert by_name["pytest"].depth == 0
        assert by_name["iniconfig"].depth == 1
        assert by_name["iniconfig"].group == DependencyGroup.DEV

    def test_package_categories(self, tmp_path):
        path = self._write(
            tmp_path,
            """\
            {
                "_meta": {"pipfile-spec": 6},
                "default": {"click": {"version": "==8.3.3"}},
                "develop": {"pytest": {"version": "==8.0.0"}},
                "worker": {"celery": {"version": "==5.0"}, "click": {"version": "==8.3.3"}},
                "Docs": {"sphinx": {"git": "https://example.org/sphinx", "ref": "abc"}},
                "broken": 1,
                "partly": {"bad": 1, "good": {"version": "==1.0"}}
            }
            """,
        )
        with collect_read_diagnostics() as diags:
            deps = parse_pipfile_lock(path, {"celery"}, {"sphinx"}, include_dev=True)
        assert [(d.name, d.origin, d.group.value, d.depth) for d in deps] == [
            ("click", "", "prod", 1),
            ("pytest", "", "dev", 1),
            ("celery", "", "prod", 0),
            ("click", "", "prod", 1),
            ("sphinx", "git+https://example.org/sphinx@abc", "dev", 0),
            ("good", "", "prod", 1),
        ]
        assert [d.reason for d in diags if d.is_gap] == [
            "a package category has an unexpected type; ignored",
            "an entry of a package category has an unexpected type; ignored",
        ]
        without_dev = parse_pipfile_lock(path, set(), set(), include_dev=False)
        assert {d.name for d in without_dev} == {"click", "celery", "good"}
