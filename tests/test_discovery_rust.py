"""Tests for Rust manifest discovery (Cargo.toml)."""

from __future__ import annotations

import textwrap
from pathlib import Path, PurePosixPath

import pytest

from licenseal.discovery import ProjectLicense, detect_project_license
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.rust.cargo_toml import (
    cargo_sources,
    detect_project_license_cargo_toml,
    discover_cargo_toml_dependencies,
)
from licenseal.models import DependencyGroup, Ecosystem
from tests._helpers import _gaps
from tests._helpers import _write as _write_file

PROD = DependencyGroup.PROD
DEV = DependencyGroup.DEV


def _write(tmp_path, content):
    path = tmp_path / "Cargo.toml"
    path.write_text(textwrap.dedent(content))
    return path


def _scan(project: Path) -> tuple[list[tuple[str, str, str, DependencyGroup]], set, int]:
    """``(rows, gaps, filtered)``: ``(name, version, source, group)`` rows, ``(file, reason)`` gaps.

    Files are relative to ``project``.
    """
    with collect_read_diagnostics() as diags:
        deps, filtered = discover_cargo_toml_dependencies(project)
    gaps = {(path.relative_to(project).as_posix(), reason) for path, reason in _gaps(diags)}
    rows = sorted((d.name, d.version_constraint, d.source, d.group) for d in deps)
    return rows, gaps, filtered


# What a manifest is recorded with for a reference to a workspace it cannot have
# from the scan, and what stands where the version would.
_INHERITED = "workspace = true"
_NO_ROOT = (
    "references 'workspace = true', which stands for a dependency of a workspace root "
    "that was not read; not followed"
)
_NOT_DECLARED = (
    "references 'workspace = true', which stands for a dependency the workspace root "
    "does not declare; not followed"
)


class TestDiscoverCargoToml:
    def test_returns_empty_when_no_cargo_toml(self, tmp_path):
        assert discover_cargo_toml_dependencies(tmp_path) == ([], 0)

    def test_parses_top_level_dependencies(self, tmp_path):
        _write(
            tmp_path,
            """\
            [package]
            name = "myapp"
            version = "0.1.0"

            [dependencies]
            serde = "1.0"
            tokio = { version = "1.20", features = ["full"] }

            [dev-dependencies]
            criterion = "0.4"

            [build-dependencies]
            cc = "1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["serde"].group == DependencyGroup.PROD
        assert by_name["serde"].version_constraint == "1.0"
        assert by_name["serde"].ecosystem == Ecosystem.RUST
        assert by_name["serde"].source == "Cargo.toml"
        assert by_name["tokio"].version_constraint == "1.20"
        assert by_name["tokio"].group == DependencyGroup.PROD
        assert by_name["criterion"].group == DependencyGroup.DEV
        assert by_name["cc"].group == DependencyGroup.PROD

    def test_source_is_project_relative_path(self, tmp_path):
        # Workspace layout: root Cargo.toml + nested crate Cargo.toml. Each
        # dep's source carries the project-relative path of its declaring
        # file so callers can tell which crate declared it.
        _write(
            tmp_path,
            """\
            [package]
            name = "root"

            [dependencies]
            root-dep = "1.0"
            """,
        )
        (tmp_path / "crates" / "core").mkdir(parents=True)
        (tmp_path / "crates" / "core" / "Cargo.toml").write_text(
            textwrap.dedent("""\
                [package]
                name = "core"

                [dependencies]
                nested-dep = "1.0"
            """)
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["root-dep"].source == "Cargo.toml"
        assert by_name["nested-dep"].source == "crates/core/Cargo.toml"

    def test_path_and_git_deps_carry_an_origin(self, tmp_path):
        _write(
            tmp_path,
            """\
            [dependencies]
            local-crate = { path = "../local-crate" }
            git-crate = { git = "https://github.com/x/y" }
            registry-crate = { version = "1.0" }
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name: d.origin for d in deps} == {
            "local-crate": "../local-crate",
            "git-crate": "git+https://github.com/x/y",
            "registry-crate": "",
        }

    def test_target_specific_deps_flatten(self, tmp_path):
        _write(
            tmp_path,
            """\
            [target.'cfg(unix)'.dependencies]
            libc = "0.2"

            [target.'cfg(windows)'.build-dependencies]
            winapi = "0.3"

            [target.'cfg(target_os = "macos")'.dev-dependencies]
            mac-helper = "0.1"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        groups = {d.name: d.group for d in deps}
        assert groups["libc"] == DependencyGroup.PROD
        assert groups["winapi"] == DependencyGroup.PROD
        assert groups["mac-helper"] == DependencyGroup.DEV

    def test_workspace_dependencies_referenced_by_member(self, tmp_path):
        # [workspace.dependencies] is a version catalog: an entry becomes a
        # dependency when a member opts in with `dep = { workspace = true }`,
        # carrying the catalog's version.
        _write(
            tmp_path,
            """\
            [workspace]
            members = ["crate-a"]

            [workspace.dependencies]
            shared-lib = "1.0"
            """,
        )
        member = tmp_path / "crate-a" / "Cargo.toml"
        member.parent.mkdir()
        member.write_text(
            textwrap.dedent(
                """\
                [package]
                name = "crate-a"
                version = "0.1.0"

                [dependencies]
                shared-lib = { workspace = true }
                """
            )
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"shared-lib"}
        assert deps[0].group == DependencyGroup.PROD
        assert deps[0].version_constraint == "1.0"
        assert deps[0].source == "Cargo.toml"  # the catalog declares the version

    def test_unreferenced_workspace_dependencies_dropped(self, tmp_path):
        # Catalog entries no member references are inert declarations — they
        # are typically absent from Cargo.lock, and emitting them sends the
        # transitive resolver on a registry walk of a tree the project never
        # builds (observed on a large Rust workspace: hundreds of phantom
        # crates, including spurious GPL violations).
        _write(
            tmp_path,
            """\
            [workspace]
            members = ["crate-a"]

            [workspace.dependencies]
            used-lib = "1.0"
            unused-lib = "2.0"
            """,
        )
        member = tmp_path / "crate-a" / "Cargo.toml"
        member.parent.mkdir()
        member.write_text(
            textwrap.dedent(
                """\
                [package]
                name = "crate-a"
                version = "0.1.0"

                [dependencies]
                used-lib = { workspace = true }
                """
            )
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"used-lib"}

    def test_workspace_dep_referenced_only_from_dev_table_is_dev(self, tmp_path):
        _write(
            tmp_path,
            """\
            [workspace]
            members = ["crate-a", "crate-b"]

            [workspace.dependencies]
            test-helper = "0.5"
            both-lib = "1.0"
            """,
        )
        for crate, body in (
            ("crate-a", "[dev-dependencies]\ntest-helper = { workspace = true }\n"),
            (
                "crate-b",
                "[dependencies]\nboth-lib = { workspace = true }\n"
                "[dev-dependencies]\nboth-lib = { workspace = true }\n",
            ),
        ):
            member = tmp_path / crate / "Cargo.toml"
            member.parent.mkdir()
            member.write_text(f'[package]\nname = "{crate}"\nversion = "0.1.0"\n{body}')
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        groups = {d.name: d.group for d in deps}
        assert groups["test-helper"] == DependencyGroup.DEV
        # Referenced from a prod table anywhere → PROD wins.
        assert groups["both-lib"] == DependencyGroup.PROD

    def test_workspace_catalog_rename_uses_canonical_name(self, tmp_path):
        _write(
            tmp_path,
            """\
            [workspace]
            members = ["crate-a"]

            [workspace.dependencies]
            local-alias = { package = "real-crate", version = "0.4" }
            path-entry = { path = "../local" }
            """,
        )
        member = tmp_path / "crate-a" / "Cargo.toml"
        member.parent.mkdir()
        member.write_text(
            textwrap.dedent(
                """\
                [package]
                name = "crate-a"
                version = "0.1.0"

                [dependencies]
                local-alias = { workspace = true }
                path-entry = { workspace = true }
                """
            )
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        # The alias resolves to the published crate name; the path catalog
        # entry points outside the scanned directory and carries its origin.
        assert {d.name: d.origin for d in deps} == {"real-crate": "", "path-entry": "../local"}

    def test_workspace_ref_with_no_workspace_root_is_a_row_and_a_gap(self, tmp_path):
        # A member scanned on its own: its workspace root is above the
        # scanned directory, and it alone knows the version.
        _write(
            tmp_path,
            """\
            [package]
            name = "standalone"
            version = "0.1.0"

            [dependencies]
            ghost = { workspace = true }
            serde = "1.0"

            [dev-dependencies]
            test-ghost = { workspace = true, features = ["x"] }
            """,
        )
        assert _scan(tmp_path) == (
            [
                ("ghost", _INHERITED, "Cargo.toml", PROD),
                ("serde", "1.0", "Cargo.toml", PROD),
                ("test-ghost", _INHERITED, "Cargo.toml", DEV),
            ],
            {("Cargo.toml", _NO_ROOT)},
            0,
        )

    def test_workspace_ref_the_catalog_does_not_hold_is_a_row_and_a_gap(self, tmp_path):
        _write_file(
            tmp_path / "Cargo.toml",
            """\
            [workspace]
            members = ["member"]

            [workspace.dependencies]
            known = "1.0"
            """,
        )
        _write_file(
            tmp_path / "member" / "Cargo.toml",
            """\
            [package]
            name = "member"

            [dependencies]
            known = { workspace = true }
            unknown = { workspace = true }
            """,
        )
        assert _scan(tmp_path) == (
            [
                ("known", "1.0", "Cargo.toml", PROD),
                ("unknown", _INHERITED, "member/Cargo.toml", PROD),
            ],
            {("member/Cargo.toml", _NOT_DECLARED)},
            0,
        )

    def test_workspace_ref_named_like_a_crate_of_the_tree_is_that_crate(self, tmp_path):
        # Two members scanned without their root: nothing says where the
        # reference leads, and the name is a crate of the scan.
        _write_file(tmp_path / "Core" / "Cargo.toml", '[package]\nname = "core-lib"\n')
        _write_file(
            tmp_path / "app" / "Cargo.toml",
            '[package]\nname = "app"\n\n[dependencies]\nCore-Lib = { workspace = true }\n',
        )
        assert _scan(tmp_path) == ([], {("app/Cargo.toml", _NO_ROOT)}, 1)

    def test_workspace_ref_resolves_against_nearest_ancestor_catalog(self, tmp_path):
        # Two independent workspaces in one tree: each member's ref resolves
        # against its own workspace root, not a sibling's.
        for ws, version in (("ws-one", "1.0"), ("ws-two", "2.0")):
            root = tmp_path / ws / "Cargo.toml"
            root.parent.mkdir()
            root.write_text(
                f'[workspace]\nmembers = ["m"]\n[workspace.dependencies]\nshared = "{version}"\n'
            )
            member = tmp_path / ws / "m" / "Cargo.toml"
            member.parent.mkdir()
            member.write_text(
                f'[package]\nname = "m-{ws}"\nversion = "0.1.0"\n'
                "[dependencies]\nshared = { workspace = true }\n"
            )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        constraints = {d.source: d.version_constraint for d in deps if d.name == "shared"}
        assert constraints == {
            "ws-one/Cargo.toml": "1.0",
            "ws-two/Cargo.toml": "2.0",
        }

    def test_entry_without_a_version_or_a_source_is_a_gap(self, tmp_path):
        _write(
            tmp_path,
            """\
            [dependencies]
            valid = "1.0"
            also-table = { version = "2.0" }
            no-version-table = { features = ["x"] }
            """,
        )
        # Cargo refuses it: there is nothing to look up.
        assert _scan(tmp_path) == (
            [("also-table", "2.0", "Cargo.toml", PROD), ("valid", "1.0", "Cargo.toml", PROD)],
            {
                (
                    "Cargo.toml",
                    "holds an entry of dependencies without a version or a source, which is "
                    "not read; dependencies may be missing or incomplete",
                )
            },
            0,
        )

    @pytest.mark.parametrize("package", ["", 'edition = "2021"\n'])
    def test_underscore_tables_are_read(self, tmp_path, package):
        # Cargo takes this spelling before edition 2024, in every table.
        _write(
            tmp_path,
            f"""\
            [package]
            name = "app"
            {package}
            [build_dependencies]
            build-dep = "1.0"

            [dev_dependencies]
            dev-dep = "1.0"

            [target.'cfg(unix)'.build_dependencies]
            unix-build-dep = "1.0"

            [target.'cfg(unix)'.dev_dependencies]
            unix-dev-dep = "1.0"
            """,
        )
        assert _scan(tmp_path) == (
            [
                ("build-dep", "1.0", "Cargo.toml", PROD),
                ("dev-dep", "1.0", "Cargo.toml", DEV),
                ("unix-build-dep", "1.0", "Cargo.toml", PROD),
                ("unix-dev-dep", "1.0", "Cargo.toml", DEV),
            ],
            set(),
            0,
        )

    def test_underscore_table_beside_the_hyphenated_one_is_ignored(self, tmp_path):
        # As cargo does, with a warning, and even when the other one is empty.
        _write(
            tmp_path,
            """\
            [build_dependencies]
            ignored = "1.0"

            [build-dependencies]
            used = "1.0"

            [dev_dependencies]
            also-ignored = "1.0"

            [dev-dependencies]
            """,
        )
        assert _scan(tmp_path) == ([("used", "1.0", "Cargo.toml", PROD)], set(), 0)

    def test_project_table_is_the_package_table_of_an_older_manifest(self, tmp_path):
        _write_file(tmp_path / "core" / "Cargo.toml", '[project]\nname = "core"\nlicense = "MIT"\n')
        assert cargo_sources(tmp_path).crates == {"core"}
        assert detect_project_license_cargo_toml(tmp_path / "core" / "Cargo.toml") == "MIT"

    def test_handles_malformed_target_section(self, tmp_path):
        _write(
            tmp_path,
            """\
            [target]
            "cfg(unix)" = "oops"

            [dependencies]
            valid = "1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"valid"}

    def test_skips_non_string_non_table_specs(self, tmp_path):
        # Defensive: a Cargo.toml with a non-string, non-table dep value
        # (e.g. an integer) should not crash.
        _write(
            tmp_path,
            """\
            [dependencies]
            valid = "1.0"
            weird = 42
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"valid"}

    def test_handles_missing_dependencies_table(self, tmp_path):
        _write(
            tmp_path,
            """\
            [package]
            name = "empty"
            version = "0.0.1"
            """,
        )
        assert discover_cargo_toml_dependencies(tmp_path) == ([], 0)

    def test_rename_package_uses_canonical_crate_name(self, tmp_path):
        # Cargo lets a Cargo.toml declare a dep under a local alias by
        # setting `package = "<real-name>"`. The crates.io entry lives under
        # the real name; the alias has no registry record. Without this fix,
        # registry-walk-only paths (no Cargo.lock or workspace member
        # uncovered by the root lockfile) 404 on the alias and the dep
        # surfaces as an empty-version UNKNOWN.
        _write(
            tmp_path,
            """\
            [package]
            name = "wrapper"
            version = "0.0.1"

            [dependencies]
            getrandom_4 = { package = "getrandom", version = "0.4" }
            getrandom_3_3 = { package = "getrandom", version = "0.3.3" }
            normal_dep = "1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        by_name = {d.name: d.version_constraint for d in deps}
        # Both renamed entries collapse to the canonical crate name (two
        # entries, same name, different versions — that's correct: it's the
        # actual package coexisting in two majors).
        assert by_name.keys() == {"getrandom", "normal_dep"} or (
            # Order isn't guaranteed; the multi-entry case stores both.
            [d.name for d in deps].count("getrandom") == 2 and "normal_dep" in by_name
        )
        # Local-alias names never leak into the emitted deps.
        names = {d.name for d in deps}
        assert "getrandom_4" not in names
        assert "getrandom_3_3" not in names
        # Versions of both renamed entries surface.
        renamed_versions = {d.version_constraint for d in deps if d.name == "getrandom"}
        assert renamed_versions == {"0.4", "0.3.3"}


class TestCargoSources:
    """Dependencies declared with ``git`` or ``path``.

    One declared with ``git``, or with a ``path`` outside the scanned
    directory, is emitted with its origin. A ``path`` inside it is the
    project's own code: no dependency, and a root of the Cargo.lock graph
    when its own Cargo.toml is not scanned."""

    @staticmethod
    def _rows(project: Path) -> dict[str, tuple[str, str, DependencyGroup]]:
        deps, _ = discover_cargo_toml_dependencies(project)
        return {d.name: (d.version_constraint, d.origin, d.group) for d in deps}

    def test_no_cargo_toml(self, tmp_path):
        assert cargo_sources(tmp_path) == (set(), set(), set(), {}, {}, {})

    def test_git_and_path_dependencies_carry_an_origin(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        _write(
            project,
            """\
            [package]
            name = "myapp"

            [dependencies]
            Forked = { git = "https://tok3n@example.org/forked.git", rev = "abc123", tag = "v9" }
            by-tag = { git = "https://example.org/by-tag.git", tag = "v1.0" }
            by-branch = { git = "https://example.org/by-branch.git", branch = "main" }
            sibling = { path = "../sibling" }
            pinned-fork = { git = "https://example.org/pinned.git", version = "1.2" }
            registry-crate = { version = "1.0" }
            mirrored = { version = "2.0", registry = "internal" }
            no-version = { features = ["x"] }
            bad-git = { git = 7 }
            bad-path = { path = [] }

            [build-dependencies]
            build-fork = { git = "https://example.org/build.git" }

            [dev-dependencies]
            test-fork = { git = "https://example.org/test.git" }
            registry-dev = "2.0"

            [target.'cfg(unix)'.dependencies]
            unix-fork = { git = "https://example.org/unix.git" }

            [target.'cfg(windows)'.dev-dependencies]
            windows-test-fork = { path = "../windows-test" }
            """,
        )
        prod, dev = DependencyGroup.PROD, DependencyGroup.DEV
        assert self._rows(project) == {
            "Forked": ("", "git+https://example.org/forked.git@abc123", prod),
            "by-tag": ("", "git+https://example.org/by-tag.git@v1.0", prod),
            "by-branch": ("", "git+https://example.org/by-branch.git@main", prod),
            "sibling": ("", "../sibling", prod),
            # A version beside ``git`` does not make it a registry crate.
            "pinned-fork": ("", "git+https://example.org/pinned.git", prod),
            "registry-crate": ("1.0", "", prod),
            # Another registry is not an off-registry source.
            "mirrored": ("2.0", "", prod),
            "bad-git": ("", "unrecorded source", prod),
            "bad-path": ("", "unrecorded source", prod),
            "build-fork": ("", "git+https://example.org/build.git", prod),
            "test-fork": ("", "git+https://example.org/test.git", dev),
            "registry-dev": ("2.0", "", dev),
            "unix-fork": ("", "git+https://example.org/unix.git", prod),
            "windows-test-fork": ("", "../windows-test", dev),
        }
        sources = cargo_sources(project)
        # None of them is inside the scanned directory, so none is a root
        # without a row. Names are lowercased, as the lockfile pass compares
        # them.
        assert (sources.prod_roots, sources.dev_roots, sources.redirects) == (set(), set(), {})
        assert sources.origins["forked"] == "git+https://example.org/forked.git@abc123"
        assert sources.origins["sibling"] == "../sibling"
        assert "registry-crate" not in sources.origins

    @pytest.mark.parametrize("path", ["'/opt/core'", r"'C:\core'"])
    def test_rooted_path_named_like_a_crate_of_the_tree_is_that_crate(self, tmp_path, path):
        # A rooted path is never looked at, so the name decides.
        _write_file(tmp_path / "core" / "Cargo.toml", '[package]\nname = "core"\n')
        _write_file(
            tmp_path / "app" / "Cargo.toml",
            f"[dependencies]\ncore = {{ path = {path} }}\nother = {{ path = {path} }}\n",
        )
        rows, _, filtered = _scan(tmp_path)
        assert rows == [("other", "", "app/Cargo.toml", PROD)]
        assert filtered == 1

    def test_renamed_dependency_uses_the_package_name(self, tmp_path):
        # Cargo.lock records the package name, not the local alias.
        _write(
            tmp_path,
            """\
            [dependencies]
            alias = { git = "https://example.org/real.git", package = "real-crate" }
            """,
        )
        assert self._rows(tmp_path) == {
            "real-crate": ("", "git+https://example.org/real.git", DependencyGroup.PROD)
        }

    def test_path_dependency_inside_the_scanned_directory(self, tmp_path):
        # ``core`` is scanned through its own Cargo.toml. ``unscanned`` is a
        # directory the scan walks that holds no Cargo.toml: the project's
        # own code all the same, and a root of the lockfile graph with no
        # row. ``vendored`` is under a directory the scan skips and
        # ``missing`` is not there: nothing reads either, so each is a
        # dependency like ``elsewhere``.
        project = tmp_path / "project"
        for directory in ("crates/unscanned", "crates/dev-unscanned", "vendor/vendored"):
            (project / directory).mkdir(parents=True)
        _write(
            project,
            """\
            [package]
            name = "app"

            [dependencies]
            core = { path = "core" }
            unscanned = { path = "crates/unscanned" }
            vendored = { path = "vendor/vendored" }
            missing = { path = "crates/missing" }
            elsewhere = { path = "../elsewhere" }

            [dev-dependencies]
            dev-unscanned = { path = "crates/dev-unscanned" }
            """,
        )
        (project / "core").mkdir()
        (project / "core" / "Cargo.toml").write_text(
            '[package]\nname = "core"\n\n[dependencies]\ncore-dep = "1.0"\n'
        )
        assert self._rows(project) == {
            "vendored": ("", "vendor/vendored", DependencyGroup.PROD),
            "missing": ("", "crates/missing", DependencyGroup.PROD),
            "elsewhere": ("", "../elsewhere", DependencyGroup.PROD),
            "core-dep": ("1.0", "", DependencyGroup.PROD),
        }
        sources = cargo_sources(project)
        assert (sources.prod_roots, sources.dev_roots) == ({"unscanned"}, {"dev-unscanned"})
        assert sources.crates == {"app", "core"}
        assert sources.origins == {
            "vendored": "vendor/vendored",
            "missing": "crates/missing",
            "elsewhere": "../elsewhere",
            **dict.fromkeys(("app", "core", "unscanned", "dev-unscanned")),
        }

    def test_workspace_catalog_entries_referenced_by_a_member(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        _write(
            project,
            """\
            [workspace]
            members = ["crates/member"]

            [workspace.dependencies]
            forked = { git = "https://example.org/forked.git" }
            test-fork = { git = "https://example.org/test.git" }
            renamed = { git = "https://example.org/real.git", package = "real-crate" }
            unused-fork = { git = "https://example.org/unused.git" }
            shared = { path = "../shared" }
            inner = { path = "crates/inner" }
            no-source = { features = ["x"] }
            serde = "1.0"
            """,
        )
        (project / "crates" / "member").mkdir(parents=True)
        (project / "crates" / "inner").mkdir()
        (project / "crates" / "member" / "Cargo.toml").write_text(
            textwrap.dedent("""\
                [package]
                name = "member"

                [dependencies]
                forked = { workspace = true }
                renamed = { workspace = true }
                shared = { workspace = true }
                inner = { workspace = true }
                no-source = { workspace = true }
                serde = { workspace = true }

                [dev-dependencies]
                test-fork = { workspace = true }
            """)
        )
        prod, dev = DependencyGroup.PROD, DependencyGroup.DEV
        # A catalog entry no member references is inert, as for registry
        # entries; one that is neither git nor path, and has no version, is
        # not a dependency. A catalog path is relative to the catalog.
        assert self._rows(project) == {
            "forked": ("", "git+https://example.org/forked.git", prod),
            "real-crate": ("", "git+https://example.org/real.git", prod),
            "shared": ("", "../shared", prod),
            "serde": ("1.0", "", prod),
            "test-fork": ("", "git+https://example.org/test.git", dev),
        }
        assert cargo_sources(project).prod_roots == {"inner"}

    def test_patch_and_replace_redirect_a_registry_dependency(self, tmp_path):
        project = tmp_path / "project"
        (project / "patches" / "own-fix").mkdir(parents=True)
        _write(
            project,
            """\
            [package]
            name = "app"

            [dependencies]
            serde = "1.0"
            local-fix = "0.2"
            own-fix = "0.1"
            replaced = "0.3"
            also-replaced = "0.4"
            untouched = "2.0"
            already-git = { git = "https://example.org/already.git" }

            [patch.crates-io]
            serde = { git = "https://example.org/serde.git", branch = "fix" }
            local-fix = { path = "../local-fix" }
            own-fix = { path = "patches/own-fix" }
            already-git = { path = "../already" }
            alias = { git = "https://example.org/transitive.git", package = "transitive-only" }
            just-a-pin = { version = "=1.0.0" }

            [patch."https://example.org/other.git"]
            other = { path = "../other" }

            [replace]
            "replaced:0.3.0" = { git = "https://example.org/replaced.git", rev = "abc" }
            "https://example.org/index#also-replaced@0.4.0" = { path = "../also-replaced" }
            """,
        )
        prod = DependencyGroup.PROD
        assert self._rows(project) == {
            "serde": ("", "git+https://example.org/serde.git@fix", prod),
            "local-fix": ("", "../local-fix", prod),
            "replaced": ("", "git+https://example.org/replaced.git@abc", prod),
            "also-replaced": ("", "../also-replaced", prod),
            "untouched": ("2.0", "", prod),
            # A dependency's own source is not overridden by a patch.
            "already-git": ("", "git+https://example.org/already.git", prod),
        }
        sources = cargo_sources(project)
        # A crate patched to a directory the scan walks is the project's
        # own code: no row, and a root of the lockfile graph.
        assert sources.prod_roots == {"own-fix"}
        assert sources.redirects[PurePosixPath()] == {
            "serde": "git+https://example.org/serde.git@fix",
            "local-fix": "../local-fix",
            "own-fix": None,
            "already-git": "../already",
            "transitive-only": "git+https://example.org/transitive.git",
            "other": "../other",
            "replaced": "git+https://example.org/replaced.git@abc",
            "also-replaced": "../also-replaced",
        }
        # The declared git source is what the lockfile pass is told.
        assert sources.origins["already-git"] == "git+https://example.org/already.git"

    def test_exclude_paths_respected(self, tmp_path):
        (tmp_path / "skipped").mkdir()
        (tmp_path / "skipped" / "Cargo.toml").write_text(
            '[dependencies]\nforked = { git = "https://example.org/forked.git" }\n'
        )
        assert cargo_sources(tmp_path).origins == {"forked": "git+https://example.org/forked.git"}
        assert (
            cargo_sources(tmp_path, exclude_paths=frozenset({tmp_path / "skipped"})).origins == {}
        )


class TestWorkspaceRoot:
    """Which ``[workspace]`` a manifest takes its dependencies from, as cargo finds it."""

    _ROOT = '[workspace]\n{keys}\n[workspace.dependencies]\nshared = "{version}"\n'
    _MEMBER = (
        '[package]\nname = "{name}"\n{keys}\n[dependencies]\nshared = {{ workspace = true }}\n'
    )

    def _root(self, path: Path, version: str, keys: str = "") -> None:
        _write_file(path / "Cargo.toml", self._ROOT.format(version=version, keys=keys))

    def _member(self, path: Path, keys: str = "") -> None:
        _write_file(path / "Cargo.toml", self._MEMBER.format(name=path.name, keys=keys))

    def test_root_that_package_workspace_names(self, tmp_path):
        # The root is beside the member, not above it. The closer
        # ``[workspace]`` is not the one it belongs to.
        self._root(tmp_path, "9.0")
        self._root(tmp_path / "ws", "1.0")
        self._member(tmp_path / "member", 'workspace = "../ws"')
        assert _scan(tmp_path) == ([("shared", "1.0", "ws/Cargo.toml", PROD)], set(), 0)

    def test_root_that_the_manifest_of_a_directory_above_names(self, tmp_path):
        self._root(tmp_path / "ws", "1.0")
        _write_file(tmp_path / "a" / "Cargo.toml", '[package]\nname = "a"\nworkspace = "../ws"\n')
        self._member(tmp_path / "a" / "b")
        assert _scan(tmp_path) == ([("shared", "1.0", "ws/Cargo.toml", PROD)], set(), 0)

    @pytest.mark.parametrize("named", ["../../ws", "../none", "../plain"])
    def test_named_root_that_the_scan_does_not_read_is_a_gap(self, tmp_path, named):
        self._root(tmp_path / "ws", "1.0")
        project = tmp_path / "project"
        _write_file(project / "plain" / "Cargo.toml", '[package]\nname = "plain"\n')
        self._member(project / "member", f'workspace = "{named}"')
        assert _scan(project) == (
            [("shared", _INHERITED, "member/Cargo.toml", PROD)],
            {
                (
                    "member/Cargo.toml",
                    f"references '{named}', which is no workspace root of the scan; not followed",
                ),
                ("member/Cargo.toml", _NO_ROOT),
            },
            0,
        )

    @pytest.mark.parametrize("named", [r"\\example.invalid\share", "/ws", r"C:\ws"])
    def test_named_root_that_is_not_a_relative_path_is_not_followed(self, tmp_path, named):
        self._member(tmp_path / "member", f"workspace = '{named}'")
        rows, gaps, _ = _scan(tmp_path)
        assert rows == [("shared", _INHERITED, "member/Cargo.toml", PROD)]
        assert ("member/Cargo.toml", _NO_ROOT) in gaps
        assert len(gaps) == 2

    def test_directory_the_root_excludes_is_not_a_member(self, tmp_path):
        self._root(tmp_path, "1.0", 'exclude = [3, "apart"]\nmembers = ["apart/but-in"]\n')
        self._member(tmp_path / "apart" / "out")
        self._member(tmp_path / "apart" / "but-in")
        self._member(tmp_path / "apartment")
        assert _scan(tmp_path) == (
            [
                ("shared", "1.0", "Cargo.toml", PROD),
                ("shared", _INHERITED, "apart/out/Cargo.toml", PROD),
            ],
            {
                ("apart/out/Cargo.toml", _NO_ROOT),
                ("Cargo.toml", "an entry of workspace.exclude has an unexpected type; ignored"),
            },
            0,
        )

    def test_root_that_cannot_be_parsed_was_not_read(self, tmp_path):
        _write_file(tmp_path / "Cargo.toml", "[workspace\n")
        self._member(tmp_path / "member")
        rows, gaps, _ = _scan(tmp_path)
        assert rows == [("shared", _INHERITED, "member/Cargo.toml", PROD)]
        assert ("member/Cargo.toml", _NO_ROOT) in gaps


class TestRedirectScope:
    """A ``[patch]`` or ``[replace]`` table belongs to one workspace."""

    _PATCH = '\n[patch.crates-io]\nshared = { git = "https://example.org/shared.git" }\n'

    @staticmethod
    def _crate(path: Path, extra: str = "") -> None:
        _write_file(
            path / "Cargo.toml",
            f'[package]\nname = "{path.name}"\n\n[dependencies]\nshared = "1.0"\n{extra}',
        )

    def _origins(self, project: Path) -> dict[str, str]:
        deps, _ = discover_cargo_toml_dependencies(project)
        return {dep.source: dep.origin for dep in deps}

    def test_patch_of_one_workspace_leaves_the_others_alone(self, tmp_path):
        self._crate(tmp_path / "one", self._PATCH)
        self._crate(tmp_path / "two")
        assert self._origins(tmp_path) == {
            "one/Cargo.toml": "git+https://example.org/shared.git",
            "two/Cargo.toml": "",
        }

    def test_patch_of_the_root_applies_to_the_members(self, tmp_path):
        _write_file(tmp_path / "Cargo.toml", f'[workspace]\nmembers = ["one"]\n{self._PATCH}')
        self._crate(tmp_path / "one")
        assert self._origins(tmp_path) == {"one/Cargo.toml": "git+https://example.org/shared.git"}

    def test_patch_of_a_member_applies_to_nothing(self, tmp_path):
        # Cargo reads the table in the root only, and warns about this one.
        _write_file(tmp_path / "Cargo.toml", '[workspace]\nmembers = ["one"]\n')
        self._crate(tmp_path / "one", self._PATCH)
        assert self._origins(tmp_path) == {"one/Cargo.toml": ""}

    def test_scopes_split_the_dependencies_by_workspace(self, tmp_path):
        self._crate(tmp_path / "one", "other = '2'\n" + self._PATCH.replace("shared", "deep"))
        self._crate(tmp_path / "two")
        self._crate(tmp_path / "three")
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        shared, other = (next(d for d in deps if d.name == name) for name in ("shared", "other"))
        redirects = {"deep": "git+https://example.org/deep.git"}

        scopes = cargo_sources(tmp_path).scopes([shared, other])

        # What both a patched and an unpatched workspace declare is in the
        # part of each, once.
        assert sorted(((sorted(d.name for d in part)), found) for part, found in scopes) == [
            (["other", "shared"], redirects),
            (["shared"], {}),
        ]


class TestDetectProjectLicenseCargoToml:
    def test_reads_package_license(self, tmp_path):
        _write(
            tmp_path,
            """\
            [package]
            name = "myapp"
            version = "0.1.0"
            license = "MIT OR Apache-2.0"
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == "MIT OR Apache-2.0"

    def test_returns_empty_when_no_license_field(self, tmp_path):
        _write(
            tmp_path,
            """\
            [package]
            name = "myapp"
            version = "0.1.0"
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == ""

    def test_returns_empty_when_no_package_table(self, tmp_path):
        _write(
            tmp_path,
            """\
            [workspace]
            members = ["a", "b"]
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == ""

    def test_returns_empty_for_non_string_license(self, tmp_path):
        _write(
            tmp_path,
            """\
            [package]
            name = "myapp"
            version = "0.1.0"
            license = { text = "Custom" }
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == ""


class TestRustWorkspaceDiscovery:
    """Cargo workspaces declare `[workspace] members = [...]` at root with
    no `[dependencies]` of their own — actual deps live in member crates'
    Cargo.toml files."""

    def _write(self, path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content))

    def test_walks_member_cargo_tomls(self, tmp_path):
        # Workspace root: no [package], no [dependencies], just members list.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [workspace]
            members = ["crate-a", "crate-b"]
            """,
        )
        self._write(
            tmp_path / "crate-a" / "Cargo.toml",
            """\
            [package]
            name = "crate-a"
            version = "0.1.0"

            [dependencies]
            serde = "1.0"
            """,
        )
        self._write(
            tmp_path / "crate-b" / "Cargo.toml",
            """\
            [package]
            name = "crate-b"
            version = "0.1.0"

            [dependencies]
            tokio = "1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert names == {"serde", "tokio"}

    def test_version_reference_to_a_crate_of_the_tree_is_a_registry_dependency(self, tmp_path):
        # `crate-b` asks for `crate-a` by version, with no path: cargo takes
        # the published crate, whatever is in the tree.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [workspace]
            members = ["crate-a", "crate-b"]
            """,
        )
        self._write(
            tmp_path / "crate-a" / "Cargo.toml",
            """\
            [package]
            name = "crate-a"
            version = "0.1.0"
            """,
        )
        self._write(
            tmp_path / "crate-b" / "Cargo.toml",
            """\
            [package]
            name = "crate-b"
            version = "0.1.0"

            [dependencies]
            crate-a = "0.1.0"
            tokio = "1.0"
            """,
        )
        assert _scan(tmp_path) == (
            [
                ("crate-a", "0.1.0", "crate-b/Cargo.toml", PROD),
                ("tokio", "1.0", "crate-b/Cargo.toml", PROD),
            ],
            set(),
            0,
        )

    def test_walk_skips_examples_dir(self, tmp_path):
        # `examples/<sample>/Cargo.toml` are demo sub-projects, not part of
        # the audited project's dep tree. Common pattern in large Rust
        # projects — they must not pollute the main scan.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [package]
            name = "real"
            version = "0.1.0"

            [dependencies]
            serde = "1.0"
            """,
        )
        self._write(
            tmp_path / "examples" / "demo" / "Cargo.toml",
            """\
            [package]
            name = "demo"
            version = "0.0.0"

            [dependencies]
            should-not-appear = "1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"serde"}

    def test_walk_skips_target_and_vendor(self, tmp_path):
        # `target/` is Cargo's build output; `vendor/` is `cargo vendor`'s
        # checkout of all deps. Both contain real Cargo.toml files we must
        # not treat as project source.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [package]
            name = "real-crate"
            version = "0.1.0"

            [dependencies]
            serde = "1.0"
            """,
        )
        self._write(
            tmp_path / "target" / "debug" / "build" / "foo-abc" / "Cargo.toml",
            """\
            [package]
            name = "build-artifact"
            version = "0.0.0"

            [dependencies]
            should-not-appear = "1.0"
            """,
        )
        self._write(
            tmp_path / "vendor" / "vendored-dep" / "Cargo.toml",
            """\
            [package]
            name = "vendored-dep"
            version = "1.0.0"

            [dependencies]
            also-should-not-appear = "1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"serde"}

    def test_malformed_cargo_toml_does_not_abort_walk(self, tmp_path):
        # Bad TOML in one crate must not prevent discovery of the others.
        self._write(tmp_path / "broken" / "Cargo.toml", "this [is = not toml")
        self._write(
            tmp_path / "good" / "Cargo.toml",
            """\
            [package]
            name = "good"
            version = "0.1.0"

            [dependencies]
            anyhow = "1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"anyhow"}

    def test_license_detection_does_not_walk_members(self, tmp_path):
        # The workspace root declares no license. A member crate's license is
        # that crate's, not the workspace's.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [workspace]
            members = ["crate-a"]
            """,
        )
        self._write(
            tmp_path / "crate-a" / "Cargo.toml",
            """\
            [package]
            name = "crate-a"
            version = "0.1.0"
            license = "Apache-2.0"
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == ""
        assert detect_project_license(tmp_path) == ProjectLicense()
        # Scanned on its own, the member crate has its license.
        assert detect_project_license(tmp_path / "crate-a").license == "Apache-2.0"

    def test_license_detection_survives_malformed_toml(self, tmp_path):
        # The root file is broken TOML: it declares nothing, and detection
        # returns rather than crash.
        self._write(tmp_path / "Cargo.toml", "[package] this = not [ valid")
        self._write(
            tmp_path / "sub" / "Cargo.toml",
            """\
            [package]
            name = "sub"
            version = "0.1.0"
            license = "Apache-2.0"
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == ""
        assert detect_project_license(tmp_path) == ProjectLicense()

    def test_workspace_package_license_inheritance(self, tmp_path):
        # Cargo workspaces frequently declare the license once under
        # [workspace.package].license at the root, with member crates using
        # `license.workspace = true` to inherit. licenseal must read the
        # workspace declaration as the project license. Common pattern in
        # large multi-crate Rust projects.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [workspace]
            members = ["crate-a"]

            [workspace.package]
            license = "MIT"
            """,
        )
        self._write(
            tmp_path / "crate-a" / "Cargo.toml",
            """\
            [package]
            name = "crate-a"
            license.workspace = true
            version = "0.1.0"
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == "MIT"

    def test_workspace_package_without_license_declares_nothing(self, tmp_path):
        # `[workspace.package]` exists but has no `license` field. The
        # workspace declares no license, whatever a member crate declares.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [workspace]
            members = ["crate-a"]

            [workspace.package]
            version = "0.1.0"
            """,
        )
        self._write(
            tmp_path / "crate-a" / "Cargo.toml",
            """\
            [package]
            name = "crate-a"
            version = "0.1.0"
            license = "Apache-2.0"
            """,
        )
        assert detect_project_license_cargo_toml(tmp_path / "Cargo.toml") == ""
        assert detect_project_license(tmp_path) == ProjectLicense()

    def test_local_names_ignores_package_without_name(self, tmp_path):
        # A `[package]` table with no `name` field (rare but valid TOML) must
        # be tolerated by the workspace-local name collection rather than
        # erroring — discovery still resolves the real deps.
        self._write(
            tmp_path / "Cargo.toml",
            """\
            [package]
            version = "0.1.0"

            [dependencies]
            serde = "1.0"
            """,
        )
        self._write(
            tmp_path / "real" / "Cargo.toml",
            """\
            [package]
            name = "real-crate"
            version = "0.1.0"
            """,
        )
        deps, _ = discover_cargo_toml_dependencies(tmp_path)
        assert {d.name for d in deps} == {"serde"}
