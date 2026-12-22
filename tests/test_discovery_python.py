"""Tests for Python dependency discovery."""

from __future__ import annotations

import textwrap
import warnings
from pathlib import Path

import pytest

from licenseal.discovery import ProjectLicense, detect_project_license, discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.python import (
    parse_requirement,
    requirement_dependency,
    requirement_lines,
)
from licenseal.discovery.python.pipfile import discover_pipfile_dependencies
from licenseal.discovery.python.pyproject import (
    _extract_deps,
    detect_project_license_pyproject,
    discover_pyproject_dependencies,
)
from licenseal.discovery.python.requirements import (
    _is_dev_file,
    discover_requirements_dependencies,
)
from licenseal.discovery.python.setup_cfg import (
    detect_project_license_setup_cfg,
    discover_setup_cfg_dependencies,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem
from tests._helpers import _resolve


class TestPyprojectDiscovery:
    def test_pep621_dependencies(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = [
                "requests>=2.28",
                "click~=8.1",
                "flask",
            ]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert len(deps) == 3
        assert deps[0].name == "requests"
        assert deps[0].version_constraint == ">=2.28"
        assert deps[0].ecosystem == Ecosystem.PYTHON
        assert deps[0].group == DependencyGroup.PROD
        assert deps[1].name == "click"
        assert deps[2].name == "flask"
        assert deps[2].version_constraint == ""

    def test_pep621_optional_dependencies(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = []

            [project.optional-dependencies]
            dev = ["pytest>=7.0", "black"]
            docs = ["sphinx"]
            export = ["pandas"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert len(deps) == 4
        dev_deps = [d for d in deps if d.group == DependencyGroup.DEV]
        prod_deps = [d for d in deps if d.group == DependencyGroup.PROD]
        assert len(dev_deps) == 3  # pytest, black, sphinx
        assert len(prod_deps) == 1  # pandas

    def test_dependency_groups_pep735(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = []

            [dependency-groups]
            dev = ["pytest>=7.0", "mypy"]
            test = ["coverage"]
            prod = ["gunicorn"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert len(deps) == 4
        dev_deps = [d for d in deps if d.group == DependencyGroup.DEV]
        prod_deps = [d for d in deps if d.group == DependencyGroup.PROD]
        assert len(dev_deps) == 3  # pytest, mypy, coverage
        assert len(prod_deps) == 1  # gunicorn

    def test_dependency_groups_pep735_include_chain(self, tmp_path):
        # PEP 735 ``{ include-group = "<name>" }`` directives propagate the
        # parent group's intent (DEV when reachable from a DEV-named group)
        # to all transitively-included groups. Without include-chain
        # resolution, ``build-test`` here would be misclassified as PROD
        # because its name isn't in DEV_GROUP_NAMES — and the ``dev`` group
        # itself contributes zero deps because its entries are only include
        # references. Surfaced by a real-world stress-test repo using
        # uv's recommended layout.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = ["requests"]

            [dependency-groups]
            build-test = ["pytest>=7.0", "mypy"]
            type-stubs = ["types-psutil"]
            format = ["ruff"]
            ci = [
                {include-group = "build-test"},
                {include-group = "type-stubs"},
            ]
            dev = [{include-group = "ci"}, {include-group = "format"}]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        # Plain prod dep stays PROD.
        assert by_name["requests"].group == DependencyGroup.PROD
        # All deps reachable via include chain from ``dev`` are DEV, even
        # though their declaring groups (build-test, type-stubs, format)
        # aren't in DEV_GROUP_NAMES.
        for name in ("pytest", "mypy", "types-psutil", "ruff"):
            assert by_name[name].group == DependencyGroup.DEV, (
                f"{name} should be DEV via include chain"
            )

    def test_dependency_groups_pep735_malformed_entries_do_not_crash(self, tmp_path):
        # Defensive guards: parsing must survive malformed manifests where
        #   * a group's value isn't a list (TOML allows ``group = "string"``)
        #   * a list entry is neither string nor dict (e.g. an int)
        #   * an include directive's value isn't a string
        #   * a dict entry has no recognized key
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = [42, "real-dep"]

            [dependency-groups]
            bad-group = "not a list"
            dev = [
                "pytest>=7.0",
                42,
                {include-group = 42},
                {unrecognized-key = "ci"},
            ]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        names = {d.name: d for d in deps}
        # Plain PROD dep parses; the non-string entry next to it is dropped.
        assert "real-dep" in names and names["real-dep"].group == DependencyGroup.PROD
        # Valid dev dep parses; surrounding garbage is dropped silently.
        assert "pytest" in names and names["pytest"].group == DependencyGroup.DEV

    def test_dependency_groups_pep735_no_match_to_dev_stays_prod(self, tmp_path):
        # A group whose name isn't in DEV_GROUP_NAMES and isn't reached by
        # any dev-named group's include chain stays PROD.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = []

            [dependency-groups]
            build-only = ["maturin"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].group == DependencyGroup.PROD

    def test_poetry_dependencies(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [tool.poetry.dependencies]
            python = "^3.10"
            requests = "^2.28"
            flask = {version = "^3.0", extras = ["async"]}

            [tool.poetry.group.dev.dependencies]
            pytest = "^7.0"

            [tool.poetry.group.test.dependencies]
            coverage = "^7.0"
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        names = [d.name for d in deps]
        assert "python" not in names
        assert "requests" in names
        assert "flask" in names
        assert "pytest" in names
        assert "coverage" in names

        req_dep = next(d for d in deps if d.name == "requests")
        assert req_dep.version_constraint == "^2.28"
        assert req_dep.group == DependencyGroup.PROD

        flask_dep = next(d for d in deps if d.name == "flask")
        assert flask_dep.version_constraint == "^3.0"  # extracted from dict spec

        pytest_dep = next(d for d in deps if d.name == "pytest")
        assert pytest_dep.group == DependencyGroup.DEV

        cov_dep = next(d for d in deps if d.name == "coverage")
        assert cov_dep.group == DependencyGroup.DEV

    def test_no_pyproject(self, tmp_path):
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert deps == []

    def test_non_string_dep_skipped(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = [
                "requests>=2.0",
            ]

            [dependency-groups]
            dev = [
                "pytest",
                {include-group = "typing"},
            ]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        names = [d.name for d in deps]
        assert "requests" in names
        assert "pytest" in names
        assert len(deps) == 2


class TestProjectLicenseDetection:
    def test_pep639_string_license(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            license = "MIT"
            """)
        )
        assert detect_project_license_pyproject(tmp_path / "pyproject.toml") == "MIT"

    def test_pep639_dict_license(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            license = {text = "Apache-2.0"}
            """)
        )
        assert detect_project_license_pyproject(tmp_path / "pyproject.toml") == "Apache-2.0"

    def test_classifier_fallback(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            classifiers = [
                "License :: OSI Approved :: MIT License",
            ]
            """)
        )
        result = detect_project_license_pyproject(tmp_path / "pyproject.toml")
        assert result == "MIT License"

    def test_no_license(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            """)
        )
        assert detect_project_license_pyproject(tmp_path / "pyproject.toml") == ""

    def test_legacy_poetry_license(self, tmp_path):
        # Pre-PEP-621 Poetry projects keep license under [tool.poetry].
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [tool.poetry]
            name = "legacy-poetry"
            license = "GPL-3.0"
            """)
        )
        assert detect_project_license_pyproject(tmp_path / "pyproject.toml") == "GPL-3.0"

    def test_monorepo_root_license_is_the_project_license(self, tmp_path):
        # The root pyproject declares the license; a sub-package's own
        # declaration does not change it.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "monorepo-root"
            license = "Apache-2.0"
            """)
        )
        (tmp_path / "libs" / "sub").mkdir(parents=True)
        (tmp_path / "libs" / "sub" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "sub"
            license = "MIT"
            """)
        )
        assert detect_project_license(tmp_path) == ProjectLicense(
            license="Apache-2.0",
            source="pyproject.toml",
            declared=(("pyproject.toml", "Apache-2.0"),),
        )

    def test_monorepo_without_a_root_license_is_proprietary(self, tmp_path):
        # Monorepo layout: no root pyproject.toml, and every sub-package
        # declares a license. None of them is the project's.
        (tmp_path / "libs" / "core").mkdir(parents=True)
        (tmp_path / "libs" / "core" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "core-pkg"
            license = {text = "MIT"}
            """)
        )
        (tmp_path / "libs" / "extra").mkdir(parents=True)
        (tmp_path / "libs" / "extra" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "extra-pkg"
            license = "BSD-3-Clause"
            """)
        )
        assert detect_project_license(tmp_path) == ProjectLicense()

    def test_malformed_root_toml_does_not_hand_the_decision_to_a_subpackage(self, tmp_path):
        # A root pyproject that cannot be parsed declares nothing, and the
        # sub-package below it still does not supply the project license.
        (tmp_path / "pyproject.toml").write_text("this is = not [ valid toml")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "sub"
            license = "MIT"
            """)
        )
        assert detect_project_license_pyproject(tmp_path / "pyproject.toml") == ""
        assert detect_project_license(tmp_path) == ProjectLicense()


class TestPythonMonorepoDiscovery:
    """Many large Python projects ship a
    repo with no root pyproject.toml — instead, multiple sub-packages live
    under `libs/`, `packages/`, or similar. Walk for them and filter
    workspace-internal references so they don't show as unresolved deps."""

    def test_walks_nested_pyprojects(self, tmp_path):
        # No root pyproject.toml; two nested sub-packages each declare deps.
        (tmp_path / "libs" / "core").mkdir(parents=True)
        (tmp_path / "libs" / "core" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "monorepo-core"
            dependencies = ["pydantic>=2.0"]
            """)
        )
        (tmp_path / "libs" / "extras").mkdir()
        (tmp_path / "libs" / "extras" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "monorepo-extras"
            dependencies = ["httpx>=0.27"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert names == {"pydantic", "httpx"}

    def test_workspace_internal_refs_are_filtered(self, tmp_path):
        # `langchain` depends on `langchain-core` AND they're both defined
        # locally — the local sibling reference must be dropped so we don't
        # try to resolve it from the registry.
        (tmp_path / "libs" / "core").mkdir(parents=True)
        (tmp_path / "libs" / "core" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "langchain-core"
            dependencies = ["pydantic>=2.0"]
            """)
        )
        (tmp_path / "libs" / "main").mkdir()
        (tmp_path / "libs" / "main" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "langchain"
            dependencies = ["langchain-core", "httpx>=0.27"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        names = {d.name for d in deps}
        # External deps stay; local sibling is filtered.
        assert names == {"pydantic", "httpx"}
        assert "langchain-core" not in names

    def test_self_named_dep_is_preserved(self, tmp_path):
        # A pyproject that lists its own ``name`` as a dep targets the
        # published-registry version of itself — e.g. a docs build pulling
        # the installed wheel — not a workspace alias. The workspace-local
        # filter must exempt this self-reference.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "mypkg"
            dependencies = ["mypkg>=1.0", "httpx>=0.27"]
            """)
        )
        deps, filtered = discover_pyproject_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert names == {"mypkg", "httpx"}
        assert filtered == 0

    def test_source_is_project_relative_path(self, tmp_path):
        # Workspace layout: each pyproject's deps carry the project-relative
        # path of its declaring file in ``source``, so callers can tell
        # which package declared a given dep.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "root"
            dependencies = ["root-dep>=1.0"]
            """)
        )
        (tmp_path / "libs" / "core").mkdir(parents=True)
        (tmp_path / "libs" / "core" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "core"
            dependencies = ["nested-dep>=1.0"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["root-dep"].source == "pyproject.toml"
        assert by_name["nested-dep"].source == "libs/core/pyproject.toml"

    def test_workspace_filter_is_pep503_normalized(self, tmp_path):
        # `Some_Pkg.Name` (underscore, dot) in one pyproject and `some-pkg-name`
        # (dashes) referenced in another must both match the same package.
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "Some_Pkg.Name"
            """)
        )
        (tmp_path / "b").mkdir()
        (tmp_path / "b" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "consumer"
            dependencies = ["some-pkg-name>=1.0", "external>=2.0"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        names = {d.name for d in deps}
        # Local sibling filtered (different separators / case); external kept.
        assert "external" in names
        assert "some-pkg-name" not in names

    def test_walk_skips_examples_dir(self, tmp_path):
        # Demo apps shipped under `examples/` are not part of the audited
        # project — skip them.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "real"
            dependencies = ["requests>=2.0"]
            """)
        )
        (tmp_path / "examples" / "demo").mkdir(parents=True)
        (tmp_path / "examples" / "demo" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "demo-project"
            dependencies = ["should-not-appear>=1.0"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert {d.name for d in deps} == {"requests"}

    def test_walk_skips_fixture_and_venv_dirs(self, tmp_path):
        # A real pyproject in the root, plus a fake one in tests/fixtures/
        # (test scaffolding) and one in .venv/ (installed deps). Only the
        # real one must be discovered.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "real"
            dependencies = ["requests>=2.0"]
            """)
        )
        (tmp_path / "tests" / "fixtures" / "fake").mkdir(parents=True)
        (tmp_path / "tests" / "fixtures" / "fake" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "fixture-fake"
            dependencies = ["should-not-appear>=1.0"]
            """)
        )
        (tmp_path / ".venv" / "lib" / "site-packages" / "installed").mkdir(parents=True)
        (tmp_path / ".venv" / "lib" / "site-packages" / "installed" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "installed-dep"
            dependencies = ["also-should-not-appear>=1.0"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert names == {"requests"}

    def test_malformed_toml_in_one_file_does_not_abort_walk(self, tmp_path):
        # Bad TOML in one file must not prevent discovery of the others.
        (tmp_path / "broken").mkdir()
        (tmp_path / "broken" / "pyproject.toml").write_text("[project] this is = not [ valid")
        (tmp_path / "good").mkdir()
        (tmp_path / "good" / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "good"
            dependencies = ["fastapi>=0.110"]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert {d.name for d in deps} == {"fastapi"}


class TestUvWorkspaceMembers:
    """Which projects below a uv workspace root take the root's ``[tool.uv.sources]``."""

    @staticmethod
    def _origins(tmp_path: Path, workspace: str, *directories: str) -> dict[str, str]:
        """Origin of the ``forked`` requirement of a project in each of ``directories``.

        The root's workspace table is ``workspace``, and its sources take
        ``forked`` from a git repository.
        """
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "root"\n\n'
            f"[tool.uv.workspace]\n{workspace}\n\n"
            '[tool.uv.sources]\nforked = { git = "https://example.org/forked.git" }\n',
            encoding="utf-8",
        )
        for index, directory in enumerate(directories):
            (tmp_path / directory).mkdir(parents=True, exist_ok=True)
            (tmp_path / directory / "pyproject.toml").write_text(
                f'[project]\nname = "project-{index}"\ndependencies = ["forked"]\n',
                encoding="utf-8",
            )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        return {dep.source.removesuffix("/pyproject.toml"): dep.origin for dep in deps}

    def test_star_matches_one_directory_level(self, tmp_path):
        origins = self._origins(tmp_path, 'members = ["packages/*"]', "packages/a", "packages/a/b")
        assert origins == {"packages/a": "git+https://example.org/forked.git", "packages/a/b": ""}

    def test_double_star_matches_any_depth(self, tmp_path):
        origins = self._origins(
            tmp_path,
            'members = ["libs/**", "**/core"]',
            "libs",
            "libs/a/b",
            "apps/x/core",
            "apps/x",
        )
        fork = "git+https://example.org/forked.git"
        assert origins == {"libs": fork, "libs/a/b": fork, "apps/x/core": fork, "apps/x": ""}

    def test_literal_path_question_mark_and_character_class(self, tmp_path):
        origins = self._origins(
            tmp_path,
            'members = ["tools/cli", "pkg-?", "svc-[ab]"]',
            "tools/cli",
            "tools/other",
            "pkg-1",
            "pkg-10",
            "svc-a",
            "svc-c",
        )
        fork = "git+https://example.org/forked.git"
        assert {name for name, origin in origins.items() if origin == fork} == {
            "tools/cli",
            "pkg-1",
            "svc-a",
        }

    def test_glob_written_with_a_dot_a_trailing_slash_or_backslashes(self, tmp_path):
        origins = self._origins(
            tmp_path,
            "members = [\"./packages/*/\", 'win\\*']",
            "packages/a",
            "win/b",
        )
        assert set(origins.values()) == {"git+https://example.org/forked.git"}

    def test_exclude_takes_a_member_out(self, tmp_path):
        origins = self._origins(
            tmp_path,
            'members = ["packages/*"]\nexclude = ["packages/seed-*"]',
            "packages/app",
            "packages/seed-data",
        )
        assert origins == {
            "packages/app": "git+https://example.org/forked.git",
            "packages/seed-data": "",
        }

    def test_workspace_that_lists_no_members_has_only_its_root(self, tmp_path):
        assert self._origins(tmp_path, "", "packages/a") == {"packages/a": ""}

    def test_nearest_workspace_root_decides(self, tmp_path):
        # A project below two workspace roots belongs to the nearer one, or
        # to none: the outer root's globs are not consulted for it.
        (tmp_path / "pyproject.toml").write_text(
            '[tool.uv.workspace]\nmembers = ["**"]\n\n'
            '[tool.uv.sources]\nforked = { git = "https://example.org/outer.git" }\n',
            encoding="utf-8",
        )
        inner = tmp_path / "inner"
        (inner / "in").mkdir(parents=True)
        (inner / "out").mkdir()
        (inner / "pyproject.toml").write_text(
            '[tool.uv.workspace]\nmembers = ["in"]\n\n'
            '[tool.uv.sources]\nforked = { git = "https://example.org/inner.git" }\n',
            encoding="utf-8",
        )
        for name in ("in", "out"):
            (inner / name / "pyproject.toml").write_text(
                f'[project]\nname = "{name}"\ndependencies = ["forked"]\n', encoding="utf-8"
            )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert {dep.source: dep.origin for dep in deps} == {
            "inner/in/pyproject.toml": "git+https://example.org/inner.git",
            "inner/out/pyproject.toml": "",
        }


class TestSetupCfgLicenseDetection:
    def test_bare_license_field(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [metadata]
            name = legacy-pkg
            license = BSD-3-Clause
            """)
        )
        assert detect_project_license_setup_cfg(tmp_path / "setup.cfg") == "BSD-3-Clause"
        # And the project-license detection consults setup.cfg after pyproject.toml.
        assert detect_project_license(tmp_path) == ProjectLicense(
            license="BSD-3-Clause", source="setup.cfg", declared=(("setup.cfg", "BSD-3-Clause"),)
        )

    def test_classifier_fallback(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [metadata]
            name = legacy-pkg
            classifiers =
                License :: OSI Approved :: MIT License
                Programming Language :: Python :: 3
            """)
        )
        assert detect_project_license_setup_cfg(tmp_path / "setup.cfg") == "MIT License"

    @pytest.mark.parametrize(
        ("field", "declared"),
        [
            ("GPL", "GNU General Public License v2 (GPLv2)"),
            ("GPL-3.0-only", "GPL-3.0-only"),
            ("LGPL", "LGPL"),
        ],
    )
    def test_family_takes_its_version_from_a_classifier(self, tmp_path, field, declared):
        (tmp_path / "setup.cfg").write_text(
            f"[metadata]\nlicense = {field}\nclassifiers =\n"
            "    License :: OSI Approved :: MIT License\n"
            "    License :: OSI Approved :: GNU General Public License v2 (GPLv2)\n"
        )
        assert detect_project_license_setup_cfg(tmp_path / "setup.cfg") == declared

    def test_pyproject_wins_over_setup_cfg(self, tmp_path):
        """When both files exist, pyproject's PEP 621 license takes
        precedence — that's the modern source of truth."""
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "modern"
            license = "MIT"
            """)
        )
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [metadata]
            license = Apache-2.0
            """)
        )
        detected = detect_project_license(tmp_path)
        assert (detected.license, detected.source) == ("MIT", "pyproject.toml")
        # The two files disagree, and both declarations are reported.
        assert detected.declared == (("pyproject.toml", "MIT"), ("setup.cfg", "Apache-2.0"))

    def test_malformed_setup_cfg_returns_empty(self, tmp_path):
        # Duplicate option triggers configparser.DuplicateOptionError; the
        # detector must swallow it and return "" rather than crash the scan.
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [metadata]
            license = MIT
            license = Apache-2.0
            """)
        )
        assert detect_project_license_setup_cfg(tmp_path / "setup.cfg") == ""

    def test_neither_license_nor_recognized_classifier(self, tmp_path):
        # [metadata] exists but has no license field and no
        # `License :: OSI Approved ::` classifier — must fall through to "".
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [metadata]
            name = legacy-pkg
            classifiers =
                Programming Language :: Python :: 3
            """)
        )
        assert detect_project_license_setup_cfg(tmp_path / "setup.cfg") == ""


class TestRequirementsDiscovery:
    def test_basic_requirements(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            textwrap.dedent("""\
            requests>=2.28
            flask==3.0.0
            click
            """)
        )
        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 3
        assert deps[0].name == "requests"
        assert deps[0].version_constraint == ">=2.28"
        assert deps[0].group == DependencyGroup.PROD

    def test_dev_requirements(self, tmp_path):
        (tmp_path / "requirements-dev.txt").write_text("pytest>=7.0\nblack\n")
        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 2
        assert all(d.group == DependencyGroup.DEV for d in deps)

    def test_requirements_subdir(self, tmp_path):
        req_dir = tmp_path / "requirements"
        req_dir.mkdir()
        (req_dir / "requirements.txt").write_text("django>=4.0\n")
        (req_dir / "requirements-test.txt").write_text("pytest\n")
        deps = discover_requirements_dependencies(tmp_path)
        names = [d.name for d in deps]
        assert "django" in names
        assert "pytest" in names

    def test_source_is_project_relative_path(self, tmp_path):
        # Root and nested requirements.txt files share the basename — without
        # the relative path in `source`, callers can't tell which file
        # declared a given dep.
        (tmp_path / "requirements.txt").write_text("root-dep\n")
        nested = tmp_path / "MCP"
        nested.mkdir()
        (nested / "requirements.txt").write_text("mcp-only-dep\n")
        deps = discover_requirements_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["root-dep"].source == "requirements.txt"
        assert by_name["mcp-only-dep"].source == "MCP/requirements.txt"

    def test_comments_and_blanks_skipped(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            textwrap.dedent("""\
            # This is a comment
            requests>=2.0

            # Another comment
            flask
            """)
        )
        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 2

    def test_options_skipped_and_urls_carry_an_origin(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            textwrap.dedent("""\
            --index-url https://pypi.org/simple
            -c constraints.txt
            -e .
            requests>=2.0
            git+https://github.com/user/repo.git
            https://example.com/package.tar.gz
            """)
        )
        deps = discover_requirements_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.origin) for d in deps] == [
            ("requests", ">=2.0", ""),
            ("repo", "", "git+https://github.com/user/repo.git"),
            ("package", "", "https://example.com/package.tar.gz"),
        ]

    def test_trailing_url_comment_keeps_requirement(self, tmp_path):
        # A URL inside a trailing comment must not trip the URL-requirement
        # skip: the comment is stripped first, so the pin (and its extras,
        # which the regex fallback used to lose) survives.
        (tmp_path / "requirements.txt").write_text(
            textwrap.dedent("""\
            pinned-pkg==1.2.3  # https://example.org/
            extras-pkg[socks]>=2\t# see https://example.org/extras
              # https://example.org/ on an indented comment-only line
            plain-pkg
            """)
        )
        deps, _ = discover_all_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"pinned-pkg", "extras-pkg", "plain-pkg"}
        assert by_name["pinned-pkg"].version_constraint == "==1.2.3"
        assert by_name["extras-pkg"].version_constraint == ">=2"
        assert by_name["extras-pkg"].extras == frozenset({"socks"})

    def test_url_requirements_with_fragment_or_comment(self, tmp_path):
        # ``#`` only starts a comment at the start of a line or after
        # whitespace. A ``#fragment`` glued to a URL stays part of it, and a
        # URL requirement carrying a real trailing comment is still a URL.
        (tmp_path / "requirements.txt").write_text(
            textwrap.dedent("""\
            git+https://example.org/user/repo.git#egg=frag-pkg
            https://example.org/archive-1.0.tar.gz  # pinned archive
            direct-ref @ https://example.org/direct_ref-1.0-py3-none-any.whl#sha256=abc
            real-dep==1.0
            """)
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.origin) for d in deps] == [
            ("frag-pkg", "git+https://example.org/user/repo.git"),
            ("archive", "https://example.org/archive-1.0.tar.gz"),
            (
                "direct-ref",
                "https://example.org/direct_ref-1.0-py3-none-any.whl#sha256=abc",
            ),
            ("real-dep", ""),
        ]

    def test_local_path_lines_inside_the_project(self, tmp_path):
        # A directory the scan walks is the project's own code. A wheel or an
        # archive is not something the scan reads, wherever it lies: each is
        # one dependency, named after the file and never after its first
        # path segment. So is each drive-qualified path.
        for directory in ("libs/local_pkg", "relative/local_pkg", "wheelhouse/wheels", "downloads"):
            (tmp_path / directory).mkdir(parents=True)
        (tmp_path / "wheelhouse" / "wheels" / "local_pkg-1.0-py3-none-any.whl").write_bytes(b"")
        (tmp_path / "downloads" / "local_pkg-1.0.tar.gz").write_bytes(b"")
        (tmp_path / "requirements.txt").write_text(
            textwrap.dedent("""\
            wheelhouse/wheels/local_pkg-1.0-py3-none-any.whl
            downloads/local_pkg-1.0.tar.gz
            libs/local_pkg
            libs/
            wheelhouse\\wheels\\local_pkg-1.0-py3-none-any.whl
            C:\\wheelhouse\\local_pkg-1.0-py3-none-any.whl
            C:/wheelhouse/local_pkg-1.0-py3-none-any.whl
            ./relative/local_pkg
            real-dep==1.0
            """)
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.origin) for d in deps] == [
            ("local_pkg", "", "wheelhouse/wheels/local_pkg-1.0-py3-none-any.whl"),
            ("local_pkg", "", "downloads/local_pkg-1.0.tar.gz"),
            ("local_pkg", "", "wheelhouse\\wheels\\local_pkg-1.0-py3-none-any.whl"),
            ("local_pkg", "", "C:\\wheelhouse\\local_pkg-1.0-py3-none-any.whl"),
            ("local_pkg", "", "C:/wheelhouse/local_pkg-1.0-py3-none-any.whl"),
            ("real-dep", "==1.0", ""),
        ]

    def test_line_continuation_backslash_is_not_a_path(self, tmp_path):
        # Hash-pinned files end each requirement line with a continuation
        # backslash; that trailing backslash must not read as a path separator.
        (tmp_path / "requirements.txt").write_text(
            textwrap.dedent("""\
            spaced-pkg==1.0 \\
                --hash=sha256:abc
            glued-pkg==2.0\\
                --hash=sha256:def
            """)
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [
            ("spaced-pkg", "==1.0"),
            ("glued-pkg", "==2.0"),
        ]

    def test_env_markers(self, tmp_path):
        (tmp_path / "requirements.txt").write_text('requests>=2.0; python_version>="3.8"\n')
        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].version_constraint == ">=2.0"

    def test_no_requirements_files(self, tmp_path):
        deps = discover_requirements_dependencies(tmp_path)
        assert deps == []

    def test_utf16_requirements_file_decoded(self, tmp_path):
        # Real-world case: Windows PowerShell 5.1 writes UTF-16 LE with a BOM
        # for ``pip freeze > requirements.txt``. pip reads it back via BOM
        # detection; licenseal must too (it used to drop the whole file).
        (tmp_path / "requirements_utf16.txt").write_bytes(
            b"\xff\xfe" + "requests==2.28\n".encode("utf-16-le")
        )
        # Mix in a valid UTF-8 requirements file too — both must be found.
        (tmp_path / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
        names = {d.name for d in discover_requirements_dependencies(tmp_path)}
        assert names == {"flask", "requests"}

    def test_utf8_bom_requirements_first_dep_not_corrupted(self, tmp_path):
        # PowerShell 5.1 ``Out-File -Encoding utf8`` / ``Set-Content`` write a
        # UTF-8 BOM. A plain utf-8 read leaves it as ``﻿`` on line 1, which
        # corrupts the *first* dependency's name. utf-8-sig strips it.
        (tmp_path / "requirements.txt").write_bytes(
            "flask==3.0.0\nrequests==2.28\n".encode("utf-8-sig")
        )
        names = {d.name for d in discover_requirements_dependencies(tmp_path)}
        assert names == {"flask", "requests"}

    def test_latin1_comment_does_not_drop_ascii_deps(self, tmp_path):
        # A single non-UTF-8 byte in a *comment* (a legacy-encoded author name)
        # must not take the file's ASCII dependency lines down with it.
        (tmp_path / "requirements.txt").write_bytes(
            b"# author: Jos\xe9 Garcia\nflask==3.0.0\nrequests==2.28\n"
        )
        names = {d.name for d in discover_requirements_dependencies(tmp_path)}
        assert names == {"flask", "requests"}

    def test_unreadable_requirements_file_skipped(self, tmp_path, monkeypatch):
        # A genuine I/O error (permission denied, etc.) skips the file without
        # crashing the scan.
        (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")

        def boom(self, *args, **kwargs):
            raise OSError("denied")

        monkeypatch.setattr(Path, "open", boom)
        assert discover_requirements_dependencies(tmp_path) == []

    def test_dev_requirements_underscore(self, tmp_path):
        (tmp_path / "requirements_test.txt").write_text("pytest\n")
        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].group == DependencyGroup.DEV

    def test_reversed_pattern_dev_requirements(self, tmp_path):
        (tmp_path / "dev-requirements.txt").write_text("black\n")
        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].group == DependencyGroup.DEV

    def test_nested_requirements_files_are_discovered(self, tmp_path):
        # Monorepo pattern: requirements files live under subdirs (e.g.
        # ``packages/foo/requirements-dev.txt``). The walker must find them
        # — discovery used to only check ``<root>`` and ``<root>/requirements``,
        # silently missing every nested file. Mirrors pyproject / cargo / npm
        # tree-walk behavior.
        (tmp_path / "packages" / "foo").mkdir(parents=True)
        (tmp_path / "packages" / "foo" / "requirements.txt").write_text("requests\n")
        (tmp_path / "packages" / "foo" / "requirements-dev.txt").write_text("pytest\n")
        (tmp_path / "packages" / "foo" / "requirements-ci.txt").write_text("coverage\n")
        deps = discover_requirements_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["requests"].group == DependencyGroup.PROD
        assert by_name["pytest"].group == DependencyGroup.DEV
        assert by_name["coverage"].group == DependencyGroup.DEV  # `ci` is in DEV_GROUP_NAMES

    def test_exclude_paths_honored(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("real-dep\n")
        (tmp_path / "vendored").mkdir()
        (tmp_path / "vendored" / "requirements.txt").write_text("vendored-dep\n")
        excluded = frozenset({(tmp_path / "vendored").resolve()})
        deps = discover_requirements_dependencies(tmp_path, exclude_paths=excluded)
        names = {d.name for d in deps}
        assert names == {"real-dep"}


class TestSetupCfgDiscovery:
    def test_install_requires(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [options]
            install_requires =
                requests>=2.28
                flask
            """)
        )
        deps = discover_setup_cfg_dependencies(tmp_path)
        assert len(deps) == 2
        assert deps[0].name == "requests"
        assert deps[0].version_constraint == ">=2.28"
        assert deps[1].name == "flask"

    def test_extras_require(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [options]
            install_requires =
                requests

            [options.extras_require]
            dev =
                pytest
                black
            export =
                pandas
            """)
        )
        deps = discover_setup_cfg_dependencies(tmp_path)
        assert len(deps) == 4
        dev_deps = [d for d in deps if d.group == DependencyGroup.DEV]
        assert len(dev_deps) == 2  # pytest, black

    def test_no_setup_cfg(self, tmp_path):
        deps = discover_setup_cfg_dependencies(tmp_path)
        assert deps == []

    def test_malformed_setup_cfg_returns_empty(self, tmp_path):
        # A duplicate option raises configparser.DuplicateOptionError mid-read;
        # the deps parser must swallow it and return [] (matching the sibling
        # license detector and every other Python parser) rather than abort the
        # whole scan on one unparseable manifest.
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [options]
            install_requires = requests
            install_requires = flask
            """)
        )
        assert discover_setup_cfg_dependencies(tmp_path) == []

    def test_comments_skipped(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [options]
            install_requires =
                # comment
                requests
            """)
        )
        deps = discover_setup_cfg_dependencies(tmp_path)
        assert len(deps) == 1

    def test_empty_lines_skipped(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [options]
            install_requires =

                requests

            """)
        )
        deps = discover_setup_cfg_dependencies(tmp_path)
        assert len(deps) == 1


def _write_setup_cfg(directory: Path, *requirements: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    lines = "".join(f"    {req}\n" for req in requirements)
    (directory / "setup.cfg").write_text(
        f"[options]\ninstall_requires =\n{lines}", encoding="utf-8"
    )


class TestSetupCfgNestedDiscovery:
    """``setup.cfg`` is walked like every other Python manifest, so a legacy
    package below the scan root is not silently left out."""

    def test_dependency_declared_only_in_nested_setup_cfg(self, tmp_path):
        _write_setup_cfg(tmp_path / "pkg", "nested-only>=1.0")
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.source) for d in deps] == [
            ("nested-only", ">=1.0", "pkg/setup.cfg")
        ]

    def test_root_and_sibling_files_carry_relative_sources(self, tmp_path):
        _write_setup_cfg(tmp_path, "root-dep")
        _write_setup_cfg(tmp_path / "packages" / "alpha", "alpha-dep")
        _write_setup_cfg(tmp_path / "packages" / "beta", "beta-dep")
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.source for d in deps} == {
            "root-dep": "setup.cfg",
            "alpha-dep": "packages/alpha/setup.cfg",
            "beta-dep": "packages/beta/setup.cfg",
        }

    def test_nested_extras_keep_their_group(self, tmp_path):
        (tmp_path / "pkg").mkdir()
        (tmp_path / "pkg" / "setup.cfg").write_text(
            textwrap.dedent("""\
            [options.extras_require]
            test =
                nested-test-tool
            export =
                nested-export-lib
            """)
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.group for d in deps} == {
            "nested-test-tool": DependencyGroup.DEV,
            "nested-export-lib": DependencyGroup.PROD,
        }

    def test_all_five_manifest_types_in_one_nested_package(self, tmp_path):
        pkg = tmp_path / "pkg"
        _write_setup_cfg(pkg, "from-setup-cfg")
        (pkg / "pyproject.toml").write_text(
            '[project]\nname = "pkg"\ndependencies = ["from-pyproject"]\n'
        )
        (pkg / "requirements.txt").write_text("from-requirements\n")
        (pkg / "setup.py").write_text(
            'from setuptools import setup\nsetup(install_requires=["from-setup-py"])\n'
        )
        (pkg / "Pipfile").write_text('[packages]\nfrom-pipfile = "*"\n')
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name for d in deps} == {
            "from-setup-cfg",
            "from-pyproject",
            "from-requirements",
            "from-setup-py",
            "from-pipfile",
        }

    def test_exclude_paths_honored(self, tmp_path):
        _write_setup_cfg(tmp_path / "kept", "kept-dep")
        _write_setup_cfg(tmp_path / "dropped", "dropped-dep")
        excluded = frozenset({(tmp_path / "dropped").resolve()})
        deps, _ = discover_all_dependencies(tmp_path, exclude_paths=excluded)
        assert [d.name for d in deps] == ["kept-dep"]

    def test_shared_skip_dirs_apply(self, tmp_path):
        _write_setup_cfg(tmp_path / "pkg", "real-dep")
        _write_setup_cfg(tmp_path / "examples" / "demo", "example-dep")
        _write_setup_cfg(tmp_path / "node_modules" / "bundled", "bundled-dep")
        deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["real-dep"]

    def test_malformed_nested_file_is_a_gap_and_others_still_parse(self, tmp_path):
        _write_setup_cfg(tmp_path / "good", "good-dep")
        (tmp_path / "bad").mkdir()
        (tmp_path / "bad" / "setup.cfg").write_text(
            "[options]\ninstall_requires = one\ninstall_requires = two\n"
        )
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["good-dep"]
        assert [(d.path, d.is_gap) for d in diags] == [(tmp_path / "bad" / "setup.cfg", True)]
        assert "not valid INI" in diags[0].reason

    def test_bad_interpolation_is_a_gap_not_a_crash(self, tmp_path):
        # Values are interpolated when read, not when the file is loaded: a
        # stray ``%`` in a requirement (or in ``[DEFAULT]``, which every
        # section inherits) must be recorded like any other malformed file.
        _write_setup_cfg(tmp_path / "percent", "broken%name")
        (tmp_path / "defaults").mkdir()
        (tmp_path / "defaults" / "setup.cfg").write_text(
            "[DEFAULT]\nfmt = %(missing)s\n\n[options.extras_require]\ndev =\n    some-tool\n"
        )
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert deps == []
        assert sorted(d.path.parent.name for d in diags if d.is_gap) == ["defaults", "percent"]

    def test_project_license_detection_stays_root_only(self, tmp_path):
        (tmp_path / "pkg").mkdir()
        (tmp_path / "pkg" / "setup.cfg").write_text("[metadata]\nlicense = GPL-3.0-only\n")
        assert detect_project_license(tmp_path) == ProjectLicense()


class TestExtrasCapture:
    """Discovery must preserve PEP 508 extras on direct deps so the
    transitive walker can evaluate the target's `extra ==` markers against
    the right context. Without this, every Python project with extras-heavy
    transitives over-reports massively (see the walker's marker eval)."""

    def test_pyproject_pep621_captures_extras(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            dependencies = [
                "requests[socks]>=2",
                "uvicorn[standard]==0.30.0",
                "plain-dep>=1.0",
            ]
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["requests"].extras == frozenset({"socks"})
        assert by_name["uvicorn"].extras == frozenset({"standard"})
        assert by_name["plain-dep"].extras == frozenset()

    def test_pyproject_poetry_structured_extras(self, tmp_path):
        # Poetry's dict form lets the user request extras via a list field.
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [tool.poetry]
            name = "myproject"

            [tool.poetry.dependencies]
            python = "^3.10"
            requests = { version = "^2", extras = ["socks", "use_chardet_on_py3"] }
            uvicorn = "^0.30"
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["requests"].extras == frozenset({"socks", "use_chardet_on_py3"})
        assert by_name["uvicorn"].extras == frozenset()

    def test_requirements_txt_captures_extras(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("requests[socks]>=2\nplain-pkg==1.0\n")
        deps = discover_requirements_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["requests"].extras == frozenset({"socks"})
        assert by_name["plain-pkg"].extras == frozenset()

    def test_setup_cfg_captures_extras(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
            [options]
            install_requires =
                requests[socks]>=2
                plain-pkg==1.0
            """)
        )
        deps = discover_setup_cfg_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["requests"].extras == frozenset({"socks"})
        assert by_name["plain-pkg"].extras == frozenset()


class TestRequirementParsing:
    """One requirement string, as every Python manifest hands it over."""

    @staticmethod
    def _read(text: str, tmp_path: Path) -> tuple[Dependency | None, list[str]]:
        manifest = tmp_path / "requirements.txt"
        with collect_read_diagnostics() as diags:
            dep = requirement_dependency(
                text, DependencyGroup.PROD, manifest.name, manifest, tmp_path
            )
        assert all(d.path == manifest and d.is_gap for d in diags)
        return dep, [d.reason for d in diags]

    @pytest.mark.parametrize(
        ("text", "constraint"),
        [
            ("foo==2.0rc1", "==2.0rc1"),
            ("foo==1.2.post3", "==1.2.post3"),
            ("foo==1.0+cu121", "==1.0+cu121"),
            ("foo==1.0.dev4", "==1.0.dev4"),
            ("foo===2004d", "===2004d"),
            ("foo==1!2.0", "==1!2.0"),
            ("foo (>=1.0)", ">=1.0"),
            # A marker is not evaluated, so one that cannot be read costs nothing.
            ("foo>=2; not a marker", ">=2"),
            ("foo>=2;", ">=2"),
        ],
    )
    def test_version_is_kept_whole(self, tmp_path, text, constraint):
        dep, reasons = self._read(text, tmp_path)
        assert dep is not None
        assert (dep.name, dep.version_constraint, dep.origin) == ("foo", constraint, "")
        assert reasons == []

    @pytest.mark.parametrize(
        ("text", "start"),
        [
            ("###", "###"),
            ("!!invalid!!", "!!invalid!!"),
            ("foo invalid<1.0", "foo invalid<1.0"),
            # The version would otherwise lose what follows the digits.
            ("foo==1.0-custom_build", "foo==1.0-custom_build"),
            ("foo>=1.0<2.0", "foo>=1.0<2.0"),
            ("foo=1.2=py39_0", "foo=1.2=py39_0"),
            ("; python_version < '3.9'", "; python_version < '3.9'"),
            ("x" * 30 + " " + "y" * 30, "x" * 30 + " " + "y" * 9),
            # A URL can hold a password, so none of it is shown.
            ("foo bar https://user:s3cret@example.org/x", "foo bar https"),
        ],
    )
    def test_text_that_is_no_requirement_is_a_gap_and_no_row(self, tmp_path, text, start):
        assert self._read(text, tmp_path) == (
            None,
            [
                f"holds the requirement that starts {start!r}, which is not read; "
                "dependencies may be missing or incomplete"
            ],
        )

    def test_empty_text_is_neither(self, tmp_path):
        assert self._read("  ", tmp_path) == (None, [])

    @pytest.mark.parametrize(
        ("text", "name", "origin", "extras"),
        [
            # Forms PEP 508 has no place for: a space in a path, a local
            # version in a bare file name, extras of a path.
            ("foo[a,b] @ ../my libs/foo", "foo", "../my libs/foo", {"a", "b"}),
            ("../my libs/foo", "foo", "../my libs/foo", set()),
            ("../foo[test]; os_name == 'nt'", "foo", "../foo", set()),
            (
                "foo-1.0+cu121-py3-none-any.whl",
                "foo",
                "foo-1.0+cu121-py3-none-any.whl",
                set(),
            ),
            ("libs\\foo-1.0.tar.gz", "foo", "libs\\foo-1.0.tar.gz", set()),
            ("https://example.org/foo-1.0.zip; x", "foo", "https://example.org/foo-1.0.zip", set()),
        ],
    )
    def test_reference_that_is_not_pep_508(self, tmp_path, text, name, origin, extras):
        dep, reasons = self._read(text, tmp_path)
        assert dep is not None
        assert (dep.name, dep.origin, dep.extras) == (name, origin, extras)
        assert reasons == []

    @pytest.mark.parametrize(
        ("url", "name", "revision"),
        [
            ("git+https://example.org/team/toolkit.git@feature/fast", "toolkit", "feature/fast"),
            ("git+https://example.org/team/toolkit@release/1.x/", "toolkit", "release/1.x/"),
            ("git+ssh://git@example.org/team/toolkit.git@v1", "toolkit", "v1"),
            ("git+ssh://git@example.org:team/toolkit.git", "toolkit", ""),
            ("git+git@example.org:toolkit.git", "toolkit", ""),
            ("hg+https://example.org/toolkit/", "toolkit", ""),
            ("git+https://example.org/team/toolkit.git@a/b#egg=named", "named", "a/b"),
        ],
    )
    def test_vcs_requirement_is_named_after_its_repository(self, tmp_path, url, name, revision):
        dep, _ = self._read(url, tmp_path)
        assert dep is not None
        assert dep.name == name
        assert dep.origin.endswith(f"@{revision}") if revision else "@" not in dep.origin

    def test_warning_about_a_marker_literal_is_not_printed(self, tmp_path):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            dep, reasons = self._read("foo; os_name == '\\d'", tmp_path)
        assert dep is not None
        assert (caught, reasons) == ([], [])

    @pytest.mark.parametrize(
        "text",
        [
            "a @ " + " " * 100_000 + "x;\ny",
            "a" + " " * 200_000 + "b",
            "a" + "[" * 200_000,
            "./" + "[" * 200_000 + "]",
            "a==" + "1." * 100_000 + "x",
            "a @ b" * 50_000,
        ],
        ids=["location", "whitespace", "brackets", "path", "version", "references"],
    )
    def test_long_line_costs_no_more_than_its_length(self, tmp_path, text):
        # Each of these made a backtracking pattern try every way to split it.
        self._read(text, tmp_path)
        assert len(list(requirement_lines(text))) <= 2


class TestRequirementLines:
    """How pip joins the lines of a requirements file and drops their comments."""

    @pytest.mark.parametrize(
        ("text", "lines"),
        [
            ("a\n\n  b  \n", ["a", "b"]),
            ("a \\\n    --hash=x \\\n    --hash=y\nb\n", ["a     --hash=x     --hash=y", "b"]),
            ("a # why\n# whole line\nb#not-a-comment\n", ["a", "b#not-a-comment"]),
            # A comment line ends a continuation, and its own backslash does
            # not start one.
            ("a \\\n# note \\\nb\n", ["a", "b"]),
            # A backslash after a trailing comment continues the comment.
            ("a # note \\\nb\nc", ["a", "c"]),
            ("a \\", ["a"]),
            ("", []),
        ],
    )
    def test_lines(self, text, lines):
        assert list(requirement_lines(text)) == lines

    def test_long_run_of_whitespace_before_a_comment(self):
        assert list(requirement_lines("a" + " " * 200_000 + "b" + " " * 200_000 + "# c")) == [
            "a" + " " * 200_000 + "b"
        ]


class TestPipfileDiscovery:
    def test_packages_and_dev_packages_split(self, tmp_path):
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            requests = ">=2.28"
            click = "*"

            [dev-packages]
            pytest = "*"
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["requests"].group == DependencyGroup.PROD
        assert by_name["requests"].version_constraint == ">=2.28"
        # `*` collapses to empty constraint (mirrors the rest of discovery).
        assert by_name["click"].version_constraint == ""
        assert by_name["pytest"].group == DependencyGroup.DEV
        assert by_name["requests"].source == "Pipfile"

    def test_dict_spec_with_extras(self, tmp_path):
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            django = {version = ">=4.0", extras = ["bcrypt", "argon2"]}
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        assert deps[0].name == "django"
        assert deps[0].version_constraint == ">=4.0"
        assert deps[0].extras == frozenset({"bcrypt", "argon2"})

    def test_dict_spec_star_version(self, tmp_path):
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            django = {version = "*"}
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        assert deps[0].version_constraint == ""

    def test_git_source_and_archive_carry_an_origin_and_a_local_directory_is_own_code(
        self, tmp_path
    ):
        (tmp_path / "local").mkdir()
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            from-git = {git = "https://example.com/repo.git"}
            from-path = {path = "./local"}
            from-file = {file = "./dist/pkg.tar.gz"}
            real = ">=1"
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.origin) for d in deps] == [
            ("from-git", "", "git+https://example.com/repo.git"),
            ("from-file", "", "./dist/pkg.tar.gz"),
            ("real", ">=1", ""),
        ]

    def test_skips_malformed_extras(self, tmp_path):
        # `extras` containing non-string entries: only the string ones survive.
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            django = {version = ">=4", extras = ["bcrypt", 42]}
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        assert deps[0].extras == frozenset({"bcrypt"})

    def test_handles_missing_sections(self, tmp_path):
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [[source]]
            url = "https://pypi.org/simple"
            name = "pypi"

            [requires]
            python_version = "3.11"
            """)
        )
        assert discover_pipfile_dependencies(tmp_path) == []

    def test_handles_non_dict_section(self, tmp_path):
        # `packages` declared as a string (malformed Pipfile) — skipped, no crash.
        (tmp_path / "Pipfile").write_text("packages = 'oops'\n")
        assert discover_pipfile_dependencies(tmp_path) == []

    def test_handles_malformed_toml(self, tmp_path):
        (tmp_path / "Pipfile").write_text("not [ valid toml")
        assert discover_pipfile_dependencies(tmp_path) == []

    def test_handles_missing_version_in_dict(self, tmp_path):
        # Dict spec with no `version` key resolves to an empty constraint.
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            mystery = {extras = ["x"]}
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        assert deps[0].version_constraint == ""
        assert deps[0].extras == frozenset({"x"})

    def test_dict_spec_with_non_string_version(self, tmp_path):
        # Robustness against weird specs — non-string `version` → empty.
        # tomllib accepts booleans / numbers; we tolerate them.
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            mystery = {version = 42}
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        assert deps[0].version_constraint == ""

    def test_handles_non_str_non_dict_spec(self, tmp_path):
        # Malformed Pipfile: a bare number where a spec should be.
        # Tolerated as an empty constraint rather than crashing.
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            weird = 42
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        assert deps[0].name == "weird"
        assert deps[0].version_constraint == ""

    def test_nested_pipfile_in_monorepo(self, tmp_path):
        (tmp_path / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            root-only = ">=1"
            """)
        )
        sub = tmp_path / "services" / "api"
        sub.mkdir(parents=True)
        (sub / "Pipfile").write_text(
            textwrap.dedent("""\
            [packages]
            api-only = ">=2"
            """)
        )
        deps = discover_pipfile_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"root-only", "api-only"}
        assert by_name["api-only"].source == "services/api/Pipfile"


class TestPyprojectEdgeCases:
    def test_dict_license_empty_text(self, tmp_path):
        """Dict license with empty text should fall through to classifiers."""
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            license = {text = ""}
            classifiers = [
                "License :: OSI Approved :: MIT License",
            ]
            """)
        )
        result = detect_project_license_pyproject(tmp_path / "pyproject.toml")
        assert result == "MIT License"

    def test_no_matching_classifier(self, tmp_path):
        """No license classifier at all."""
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [project]
            name = "myproject"
            classifiers = [
                "Programming Language :: Python :: 3",
            ]
            """)
        )
        result = detect_project_license_pyproject(tmp_path / "pyproject.toml")
        assert result == ""


class TestSetupCfgEdgeCases:
    def test_no_options_section(self, tmp_path):
        (tmp_path / "setup.cfg").write_text("[metadata]\nname = pkg\n")
        deps = discover_setup_cfg_dependencies(tmp_path)
        assert deps == []


class TestRequirementsEdgeCases:
    def test_is_dev_file_variants(self):
        assert _is_dev_file("requirements-dev.txt") is True
        assert _is_dev_file("requirements-test.txt") is True
        assert _is_dev_file("requirements.txt") is False
        assert _is_dev_file("requirements-prod.txt") is False
        assert _is_dev_file("dev-requirements.txt") is True
        assert _is_dev_file("requirements_lint.txt") is True
        assert _is_dev_file("requirements_docs.txt") is True
        assert _is_dev_file("requirements_ci.txt") is True


class TestRequirementsPartialBranches:
    def test_no_dev_requirements_glob(self, tmp_path):
        """Only main requirements.txt, no *-requirements.txt patterns."""
        (tmp_path / "requirements.txt").write_text("requests\n")

        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 1

    def test_requirements_subdir_with_dev_pattern(self, tmp_path):
        """requirements/ subdir with dev-requirements.txt pattern."""
        req_dir = tmp_path / "requirements"
        req_dir.mkdir()
        (req_dir / "dev-requirements.txt").write_text("pytest\n")

        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].group == DependencyGroup.DEV


class TestSetupCfgPartialBranches:
    def test_extras_require_non_dev(self, tmp_path):
        """extras_require with only non-dev group names."""
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
        [options]
        install_requires =
            requests

        [options.extras_require]
        export =
            pandas
        """)
        )

        deps = discover_setup_cfg_dependencies(tmp_path)
        prod_deps = [d for d in deps if d.group == DependencyGroup.PROD]
        assert len(prod_deps) == 2  # requests + pandas


class TestPyprojectEmptyDeps:
    def test_empty_dependency_list(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
        [project]
        name = "myproject"
        dependencies = []
        """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert deps == []

    def test_dep_with_empty_name(self, tmp_path):
        """A dep string that parses to empty name should be skipped."""

        # An empty string parses to empty name
        result = _extract_deps(
            [""], DependencyGroup.PROD, "pyproject.toml", tmp_path / "pyproject.toml", tmp_path
        )
        assert result == []


class TestRequirementsEmptyFile:
    def test_empty_requirements_file(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("")

        deps = discover_requirements_dependencies(tmp_path)
        assert deps == []

    def test_non_matching_line(self, tmp_path):
        """A line that doesn't match the dep regex should be skipped."""
        (tmp_path / "requirements.txt").write_text("!!not-a-dep!!\nrequests\n")

        deps = discover_requirements_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].name == "requests"

    def test_directory_named_like_requirements(self, tmp_path):
        """A directory named requirements*.txt should be skipped."""
        (tmp_path / "requirements.txt").mkdir()  # directory, not file
        (tmp_path / "dev-requirements.txt").mkdir()  # directory, not file

        deps = discover_requirements_dependencies(tmp_path)
        assert deps == []


class TestSetupCfgEmptyInstallRequires:
    def test_empty_install_requires(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
        [options]
        install_requires =
        """)
        )

        deps = discover_setup_cfg_dependencies(tmp_path)
        assert deps == []

    def test_install_requires_with_unparseable_line(self, tmp_path):
        """A line that is no requirement leaves the others within install_requires."""
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
        [options]
        install_requires =
            !!!invalid
            requests
        """)
        )

        deps = discover_setup_cfg_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].name == "requests"

    def test_extras_require_with_unparseable_line(self, tmp_path):
        """A line that is no requirement leaves the others within extras_require."""
        (tmp_path / "setup.cfg").write_text(
            textwrap.dedent("""\
        [options.extras_require]
        dev =
            !!!invalid
            pytest
        """)
        )

        deps = discover_setup_cfg_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].name == "pytest"


class TestPoetryDictVersion:
    def test_poetry_dict_extracts_version(self, tmp_path):
        """Poetry dict spec should extract version constraint."""
        (tmp_path / "pyproject.toml").write_text(
            textwrap.dedent("""\
            [tool.poetry.dependencies]
            python = "^3.10"
            click = {version = "^8.0", optional = true}
            """)
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        click_dep = next(d for d in deps if d.name == "click")
        assert click_dep.version_constraint == "^8.0"

    def test_poetry_spec_of_an_unexpected_type_is_unconstrained_and_a_gap(self, tmp_path):
        """A spec that is neither a version string, a table, nor a list of
        tables reads as no constraint. The dependency is kept, the entries
        beside it are still read, and the unreadable spec is on record."""
        manifest = tmp_path / "pyproject.toml"
        manifest.write_text(
            textwrap.dedent("""\
            [tool.poetry.dependencies]
            python = "^3.10"
            click = 42
            rich = "^13"
            """)
        )
        with collect_read_diagnostics() as diags:
            deps, _ = discover_pyproject_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [("click", ""), ("rich", "^13")]
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [
            (
                manifest,
                "an entry of tool.poetry.dependencies has an unexpected type; ignored",
                True,
            )
        ]


def _write_tree(root: Path, files: dict[str, str]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content), encoding="utf-8", newline="\n")


def _scan(root: Path, files: dict[str, str]) -> tuple[list[tuple[str, str, str]], list[str]]:
    """``(name, constraint or origin, group)`` of each dependency of a tree, and the gaps."""
    _write_tree(root, files)
    with collect_read_diagnostics() as diags:
        deps, _ = discover_all_dependencies(root)
    return (
        sorted((d.name, d.origin or d.version_constraint, d.group.value) for d in deps),
        [d.reason for d in diags if d.is_gap],
    )


def _unread(what: str) -> str:
    return f"holds {what}, which is not read; dependencies may be missing or incomplete"


class TestPyprojectOlderSections:
    """The lists of development dependencies that dependency groups replaced."""

    def test_uv_dev_dependencies(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    dependencies = ["alpha"]
                    [dependency-groups]
                    dev = ["pytest"]
                    [tool.uv]
                    dev-dependencies = ["mypy>=1", "forked"]
                    [tool.uv.sources]
                    forked = { git = "https://example.org/team/forked" }
                    """
            },
        )
        assert rows == [
            ("alpha", "", "prod"),
            ("forked", "git+https://example.org/team/forked", "dev"),
            ("mypy", ">=1", "dev"),
            ("pytest", "", "dev"),
        ]
        assert gaps == []

    def test_poetry_dev_dependencies(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [tool.poetry]
                    name = "app"
                    [tool.poetry.dependencies]
                    python = "^3.11"
                    alpha = "^1"
                    [tool.poetry.dev-dependencies]
                    pytest = "^8"
                    forked = { git = "https://example.org/team/forked", rev = "v1" }
                    [tool.poetry.group.dev.dependencies]
                    Python = "^3.11"
                    mypy = "*"
                    """
            },
        )
        assert rows == [
            ("alpha", "^1", "prod"),
            ("forked", "git+https://example.org/team/forked@v1", "dev"),
            ("mypy", "*", "dev"),
            ("pytest", "^8", "dev"),
        ]
        assert gaps == []

    def test_pdm_dev_dependencies(self, tmp_path):
        """Every group of the table is for development, whatever its name."""
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    dependencies = ["alpha"]
                    [project.optional-dependencies]
                    fast = ["orjson"]
                    [tool.pdm.dev-dependencies]
                    workflow = ["alpha", "pdm-bump>=0.7", "app[fast]"]
                    local = [
                        "-e file:./packages/member#egg=member",
                        "--editable git+https://example.org/team/forked@v1#egg=forked",
                    ]
                    """,
                "packages/member/pyproject.toml": "[project]\nname = 'member'\n",
            },
        )
        assert rows == [
            ("alpha", "", "prod"),
            ("forked", "git+https://example.org/team/forked@v1", "dev"),
            ("orjson", "", "prod"),
            ("pdm-bump", ">=0.7", "dev"),
        ]
        assert gaps == []

    @pytest.mark.parametrize(
        ("table", "expected", "what"),
        [
            ("dev-dependencies = ['pytest']", [], "tool.pdm.dev-dependencies"),
            ("dev-dependencies.dev = 'pytest'", [], "an entry of tool.pdm.dev-dependencies"),
            (
                "dev-dependencies.dev = ['pytest', 1]",
                [("pytest", "", "dev")],
                "an entry of tool.pdm.dev-dependencies",
            ),
        ],
    )
    def test_pdm_table_of_another_type_is_a_gap(self, tmp_path, table, expected, what):
        rows, gaps = _scan(tmp_path, {"pyproject.toml": f"[tool.pdm]\n{table}\n"})
        assert rows == expected
        assert set(gaps) == {f"{what} has an unexpected type; ignored"}


class TestPyprojectGroupNames:
    def test_group_names_compare_under_pep_503(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    [dependency-groups]
                    Dev = [{ include-group = "type_stubs" }]
                    type-stubs = ["mypy", { include-group = "EXTRA" }]
                    Extra = ["alpha"]
                    extra = ["beta"]
                    """
            },
        )
        assert rows == [("alpha", "", "dev"), ("beta", "", "dev"), ("mypy", "", "dev")]
        assert gaps == []

    @pytest.mark.parametrize("group", ["dev", "serve"])
    def test_include_of_a_group_that_is_declared_nowhere_is_a_gap(self, tmp_path, group):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": f"""\
                    [project]
                    name = "app"
                    [dependency-groups]
                    {group} = ["alpha", {{ include-group = "gone" }}, {{ include-group = "gone" }}]
                    """
            },
        )
        assert rows == [("alpha", "", "dev" if group == "dev" else "prod")]
        assert gaps == [_unread("an include of a dependency group that it does not declare")]

    @pytest.mark.parametrize(
        "elsewhere",
        [
            "[tool.poetry.group.Type_Stubs.dependencies]\nalpha = '*'",
            "[tool.pdm.dev-dependencies]\nType_Stubs = ['alpha']",
        ],
    )
    def test_include_of_a_group_of_a_tool_table(self, tmp_path, elsewhere):
        """Poetry and PDM add the groups of their own tables to the standard ones."""
        declared = "[dependency-groups]\ndev = [{ include-group = 'type-stubs' }]\n"
        rows, gaps = _scan(tmp_path, {"pyproject.toml": f"{declared}{elsewhere}\n"})
        assert [name for name, _, _ in rows] == ["alpha"]
        assert gaps == []


class TestOwnExtras:
    """A requirement of a project on its own extras adds what those extras require."""

    def test_reference_is_no_dependency(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "private_app"
                    dependencies = ["alpha"]
                    [project.optional-dependencies]
                    test = ["pytest"]
                    Fast_IO = ["speedups"]
                    all = ["Private-App[fast-io]"]
                    [dependency-groups]
                    dev = ["private-app[all,test]"]
                    lint = ["private.app[test]"]
                    [tool.uv.sources]
                    private-app = { workspace = true }
                    """
            },
        )
        assert rows == [("alpha", "", "prod"), ("pytest", "", "dev"), ("speedups", "", "prod")]
        assert gaps == []

    @pytest.mark.parametrize(
        ("dependencies", "group"),
        [("[]", "dev"), ('["app[test]"]', "prod"), ('["app[all]"]', "prod")],
    )
    def test_only_the_dependencies_make_what_an_extra_requires_production(
        self, tmp_path, dependencies, group
    ):
        # ``all`` and ``bench`` repeat ``test``, whose requirements are
        # development ones. What the project itself requires is production.
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": f"""\
                    [project]
                    name = "app"
                    dependencies = {dependencies}
                    [project.optional-dependencies]
                    test = ["pytest"]
                    all = ["app[test]"]
                    [dependency-groups]
                    bench = ["app[test]"]
                    """
            },
        )
        assert rows == [("pytest", "", group)]
        assert gaps == []

    def test_extras_that_refer_to_each_other_end(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    [project.optional-dependencies]
                    a = ["app[b]", "alpha"]
                    b = ["app[a]", "beta"]
                    """
            },
        )
        assert rows == [("alpha", "", "prod"), ("beta", "", "prod")]
        assert gaps == []

    def test_extra_setuptools_reads_from_a_file(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    dynamic = ["optional-dependencies"]
                    [tool.setuptools.dynamic]
                    optional-dependencies.fast = { file = "fast.in" }
                    [dependency-groups]
                    dev = ["app[fast]"]
                    """,
                "fast.in": "speedups\n",
            },
        )
        assert rows == [("speedups", "", "prod")]
        assert gaps == []

    def test_extra_that_is_declared_nowhere_is_a_gap(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    dynamic = ["optional-dependencies"]
                    [dependency-groups]
                    dev = ["app[test]", "alpha"]
                    """
            },
        )
        assert rows == [("alpha", "", "dev")]
        assert gaps == [
            _unread("an extra the project requires of itself"),
            _unread("a dynamic list of optional-dependencies"),
        ]

    def test_own_name_from_another_source_is_a_dependency(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    [project.optional-dependencies]
                    test = ["pytest"]
                    [dependency-groups]
                    bench = ["app[test] @ git+https://example.org/team/app@v1"]
                    """
            },
        )
        assert rows == [
            ("app", "git+https://example.org/team/app@v1", "prod"),
            ("pytest", "", "dev"),
        ]
        assert gaps == []

    @pytest.mark.parametrize(("requires", "group"), [("beta", "dev"), ("beta; app[test]", "prod")])
    def test_setup_cfg(self, tmp_path, requires, group):
        rows, gaps = _scan(
            tmp_path,
            {
                "setup.cfg": f"""\
                    [metadata]
                    name = App
                    [options]
                    install_requires = {requires}
                    [options.extras_require]
                    test = pytest
                    all =
                        app[test]
                        alpha
                    """
            },
        )
        assert rows == [("alpha", "", "prod"), ("beta", "", "prod"), ("pytest", "", group)]
        assert gaps == []


class TestDynamicLists:
    """A list that ``[project] dynamic`` names is a gap unless a file that is read holds it."""

    _BOTH = (
        '[project]\nname = "app"\ndynamic = ["version", "dependencies", "optional-dependencies"]\n'
    )
    _DEPENDENCIES = _unread("a dynamic list of dependencies")
    _EXTRAS = _unread("a dynamic list of optional-dependencies")

    @pytest.mark.parametrize(
        "files",
        [
            {},
            {"pyproject.toml": "[tool.hatch.metadata.hooks.plugin]\nfiles = ['deps.in']"},
            {
                "pyproject.toml": "[tool.setuptools.dynamic]\ndependencies.attr = 'app.needs'\n"
                "[tool.setuptools.dynamic.optional-dependencies]\n"
                "fast = { file = 'fast.in' }\ntest = { attr = 'app.test' }",
                "fast.in": "",
            },
            {"pyproject.toml": "[tool.poetry.group.dev.dependencies]\n"},
            {"setup.py": "from setuptools import setup\nsetup()\n", "setup.cfg": "[flake8]\n"},
            {"setup.cfg": "[options]\ntests_require =\n"},
            {"docs/setup.py": "setup(install_requires=[], extras_require={})\n"},
            {"Pipfile.lock": '{"default": {}}'},
            {"uv.lock": "version = 1\n"},
            {"uv.lock": "[[package]]\nname = 'app'\nsource = { editable = 'docs' }\n"},
            {"uv.lock": "[[package]]\nname = 'app'\nsource = { directory = '/' }\n"},
        ],
    )
    def test_nothing_that_is_read_holds_them(self, tmp_path, files):
        rows, gaps = _scan(
            tmp_path, {**files, "pyproject.toml": self._BOTH + files.get("pyproject.toml", "")}
        )
        assert rows == []
        assert gaps == [self._DEPENDENCIES, self._EXTRAS]

    @pytest.mark.parametrize(
        ("files", "gaps"),
        [
            (
                {
                    "pyproject.toml": "[tool.setuptools.dynamic]\ndependencies.file = 'main.in'\n"
                    "optional-dependencies.test.file = ['test.in']",
                    "main.in": "",
                    "test.in": "",
                },
                [],
            ),
            ({"pyproject.toml": "[tool.poetry]\ndependencies.python = '^3.12'"}, [_EXTRAS]),
            (
                {
                    "pyproject.toml": "[tool.poetry]\ndependencies.python = '^3.12'\n"
                    "extras.fast = []"
                },
                [],
            ),
            ({"setup.cfg": "[options]\ninstall_requires =\n"}, [_EXTRAS]),
            ({"setup.cfg": "[options]\ninstall-requires =\n[options.extras_require]\n"}, []),
            ({"setup.cfg": "[options.extras_require]\n"}, [_DEPENDENCIES]),
            ({"setup.py": "setup(install_requires=[])\n"}, [_EXTRAS]),
            (
                {
                    "setup.py": "setup(extras_require={})\n",
                    "setup.cfg": "[options]\ninstall_requires =\n",
                },
                [],
            ),
            # Files that cannot be read are gaps of their own.
            ({"setup.py": "print 1"}, ["is not valid Python 3; skipped"]),
            ({"setup.cfg": "[options"}, ["is not valid INI; skipped"]),
            (
                {"setup.py": "from setuptools import setup\nrun(setup)"},
                [_unread("a call of setup()")],
            ),
            ({"setup.py": "setup(**metadata())"}, [_unread("an argument of setup()")]),
            ({"uv.lock": "[[package]]\nname = 'app'\nsource = { virtual = '.' }\n"}, []),
            (
                {
                    "poetry.lock": "[[package]]\nname = 'app'\nversion = '0'\n"
                    "source = { type = 'directory', url = '.' }\n"
                },
                [_EXTRAS],
            ),
        ],
    )
    def test_file_that_holds_one(self, tmp_path, files, gaps):
        rows, found = _scan(
            tmp_path, {**files, "pyproject.toml": self._BOTH + files.get("pyproject.toml", "")}
        )
        assert rows == []
        assert set(found) == set(gaps)

    @pytest.mark.parametrize("place", ["../libs/own", "..\\\\libs/./own/"])
    def test_lockfile_of_another_directory(self, tmp_path, place):
        lock = f'version = 1\n[[package]]\nname = "app"\nsource = {{ editable = "{place}" }}\n'
        files = {"libs/own/pyproject.toml": self._BOTH, "app/uv.lock": lock}
        assert _scan(tmp_path, files) == ([], [])

    def test_lockfile_that_is_not_read(self, tmp_path):
        lock = 'version = 1\n[[package]]\nname = "app"\nsource = { editable = "." }\n'
        _write_tree(tmp_path, {"pyproject.toml": self._BOTH, "uv.lock": lock})
        with collect_read_diagnostics() as diags:
            discover_all_dependencies(tmp_path, lockfiles_read=False)
        assert [d.reason for d in diags] == [self._DEPENDENCIES, self._EXTRAS]

    def test_static_project_is_no_gap(self, tmp_path):
        project = '[project]\nname = "app"\ndynamic = ["version"]\n'
        assert _scan(tmp_path, {"pyproject.toml": project}) == ([], [])

    def test_locked_package_that_only_such_a_project_requires(self, tmp_path):
        """A lockfile without the project's own requirements cannot tell it from a stale one."""
        _write_tree(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    dynamic = ["dependencies"]
                    [tool.poetry.group.dev.dependencies]
                    pytest = "*"
                    """,
                "poetry.lock": """\
                    [[package]]
                    name = "alpha"
                    version = "1.0"
                    groups = ["main"]
                    [[package]]
                    name = "pytest"
                    version = "1.0"
                    groups = ["dev"]
                    [metadata]
                    lock-version = "2.1"
                    """,
            },
        )
        rows, diags = _resolve(tmp_path)
        assert rows == {("pytest", "==1.0", DependencyGroup.DEV)}
        assert [d.reason for d in diags] == [self._DEPENDENCIES]


class TestExtrasOfAnotherProject:
    """What a project of the tree requires of an extra of another one is production."""

    _LIB = """\
        [project]
        name = "Shared_Lib"
        [project.optional-dependencies]
        test = ["pytest"]
        docs = ["sitegen"]
        """

    def _scan_with(self, tmp_path, app, **others):
        return _scan(
            tmp_path,
            {
                "lib/pyproject.toml": self._LIB,
                "app/pyproject.toml": f'[project]\nname = "app"\n{app}\n',
                **{f"{name}/pyproject.toml": content for name, content in others.items()},
            },
        )

    @pytest.mark.parametrize(
        "app",
        [
            'dependencies = ["shared-lib[test]"]',
            "dependencies = [\"shared-lib[TEST]>=1; python_version > '3'\"]",
            'dependencies = ["shared-lib[test]"]\n[tool.uv.sources]\n'
            "shared-lib = { workspace = true }",
            'dependencies = ["shared-lib[test]"]\n[tool.uv.sources]\n'
            'shared-lib = { path = "../lib", editable = true }',
            'dependencies = ["app[all]"]\n[project.optional-dependencies]\n'
            'all = ["shared-lib[test]"]',
            '[tool.poetry.dependencies]\nshared-lib = { path = "../lib", extras = ["test"] }',
            '[tool.poetry.dependencies]\nshared-lib = { version = "^1", extras = ["test"] }',
            "[tool.poetry.dependencies]\nshared-lib = [\n"
            '    { path = "../lib", extras = ["test"], markers = "os_name == \'nt\'" },\n'
            '    { path = "../lib", markers = "os_name != \'nt\'" },\n]',
        ],
    )
    def test_required_in_production(self, tmp_path, app):
        rows, gaps = self._scan_with(tmp_path, app)
        assert rows == [("pytest", "", "prod"), ("sitegen", "", "dev")]
        assert gaps == []

    @pytest.mark.parametrize(
        "app",
        [
            'dependencies = ["shared-lib"]',
            '[project.optional-dependencies]\nall = ["shared-lib[test]"]',
            '[dependency-groups]\ndev = ["shared-lib[test]"]\nbench = ["shared-lib[test]"]',
            "[tool.poetry.group.dev.dependencies]\n"
            'shared-lib = { path = "../lib", extras = ["test"] }',
        ],
    )
    def test_not_required_in_production(self, tmp_path, app):
        rows, gaps = self._scan_with(tmp_path, app)
        assert rows == [("pytest", "", "dev"), ("sitegen", "", "dev")]
        assert gaps == []

    @pytest.mark.parametrize(
        ("app", "origin"),
        [
            (
                'dependencies = ["shared-lib[test] @ git+https://example.org/lib"]',
                "example.org/lib",
            ),
            (
                'dependencies = ["shared-lib[test]"]\n[tool.uv.sources]\n'
                'shared-lib = { git = "https://example.org/lib" }',
                "example.org/lib",
            ),
            (
                'dependencies = ["shared-lib[test]"]\n[tool.uv.sources]\n'
                'shared-lib = { index = "mirror" }',
                "",
            ),
        ],
    )
    def test_package_from_elsewhere_is_not_the_one_in_the_tree(self, tmp_path, app, origin):
        rows, gaps = self._scan_with(tmp_path, app)
        assert rows == [
            ("pytest", "", "dev"),
            ("shared-lib", origin and f"git+https://{origin}", "prod"),
            ("sitegen", "", "dev"),
        ]
        assert gaps == []

    def test_extra_that_requires_one_of_a_third_project(self, tmp_path):
        rows, gaps = self._scan_with(
            tmp_path,
            'dependencies = ["middle[full]"]',
            middle="""\
                [project]
                name = "middle"
                [project.optional-dependencies]
                full = ["middle[dev]", "alpha"]
                dev = ["shared-lib[test]", "middle[full]", "beta"]
                """,
            # Another project of the name, which has no such extra.
            other='[project]\nname = "shared-lib"\n',
        )
        assert rows == [
            ("alpha", "", "prod"),
            ("beta", "", "prod"),
            ("pytest", "", "prod"),
            ("sitegen", "", "dev"),
        ]
        assert gaps == []

    @pytest.mark.parametrize(
        ("extra", "gaps"),
        [
            ("dev", [_unread("a development extra of another project")]),
            # What it holds is production, wherever it is declared.
            ("fast", []),
        ],
    )
    def test_extra_that_no_pyproject_declares(self, tmp_path, extra, gaps):
        _write_tree(
            tmp_path,
            {
                "lib/setup.py": "from setuptools import setup\n"
                "setup(extras_require={'dev': ['alpha'], 'fast': ['beta']})\n"
            },
        )
        rows, found = self._scan_with(tmp_path, f'dependencies = ["shared-lib[{extra}]"]')
        assert rows == [
            ("alpha", "", "dev"),
            ("beta", "", "prod"),
            ("pytest", "", "dev"),
            ("sitegen", "", "dev"),
        ]
        assert found == gaps

    def test_extra_of_a_poetry_project(self, tmp_path):
        """Its requirements are in the table of the dependencies, which is production."""
        rows, gaps = self._scan_with(
            tmp_path,
            'dependencies = ["tool[test]"]',
            tool="""\
                [tool.poetry]
                name = "tool"
                [tool.poetry.dependencies]
                alpha = { version = "^1", optional = true }
                [tool.poetry.extras]
                test = ["alpha"]
                """,
        )
        assert rows == [("alpha", "^1", "prod"), ("pytest", "", "dev"), ("sitegen", "", "dev")]
        assert gaps == []


class TestPoetryEntryForADeclaredDependency:
    """Poetry 2 reads its own tables as more about what the standard ones declare."""

    @pytest.mark.parametrize(
        ("requirement", "entry", "expected"),
        [
            (
                "Internal_Lib[a] (>=1.0)",
                '{ git = "https://example.org/team/lib.git", tag = "v1.0", extras = ["b"] }',
                [("Internal_Lib", "git+https://example.org/team/lib.git@v1.0", {"a", "b"})],
            ),
            (
                "internal-lib>=1.0",
                '{ version = "^1.5", source = "mirror", extras = ["b"] }',
                [("internal-lib", ">=1.0", {"b"})],
            ),
            ("internal-lib", '">=1.5"', [("internal-lib", ">=1.5", set())]),
            ("internal-lib>=1.0", '{ path = "libs/internal" }', []),
            (
                "internal-lib>=1.0",
                '{ path = "../internal" }',
                [("internal-lib", "../internal", set())],
            ),
            (
                "internal-lib @ git+https://example.org/a",
                '{ git = "https://example.org/b" }',
                [("internal-lib", "git+https://example.org/a", set())],
            ),
        ],
    )
    @pytest.mark.parametrize("table", ["main", "optional", "group"])
    def test_entry_is_no_second_dependency(self, tmp_path, table, requirement, entry, expected):
        (tmp_path / "libs" / "internal").mkdir(parents=True)
        standard, poetry = {
            "main": (f'dependencies = ["{requirement}", "alpha"]', "dependencies"),
            "optional": (
                f'[project.optional-dependencies]\nx = ["{requirement}", "alpha"]',
                "dependencies",
            ),
            "group": (
                f'[dependency-groups]\nmy_tools = ["{requirement}", "alpha"]',
                "group.my-tools.dependencies",
            ),
        }[table]
        _write_tree(
            tmp_path,
            {
                "pyproject.toml": f'[project]\nname = "app"\n{standard}\n'
                f"[tool.poetry.{poetry}]\ninternal-lib = {entry}\n"
            },
        )
        deps, _ = discover_pyproject_dependencies(tmp_path)
        assert [(d.name, d.origin or d.version_constraint, d.extras) for d in deps] == [
            *expected,
            ("alpha", "", frozenset()),
        ]

    def test_entry_for_another_list_is_a_dependency_of_its_own(self, tmp_path):
        rows, _ = _scan(
            tmp_path,
            {
                "pyproject.toml": """\
                    [project]
                    name = "app"
                    dependencies = ["shared>=1"]
                    [tool.poetry.dependencies]
                    other = "^2"
                    [tool.poetry.group.dev.dependencies]
                    shared = { git = "https://example.org/team/shared" }
                    """
            },
        )
        assert rows == [
            ("other", "^2", "prod"),
            ("shared", ">=1", "prod"),
            ("shared", "git+https://example.org/team/shared", "dev"),
        ]


class TestUvSourceTables:
    def _workspace(self, sources: str, dependency: str) -> dict[str, str]:
        return {
            "repo/pyproject.toml": '[project]\nname = "root"\n'
            f'[tool.uv.workspace]\nmembers = ["packages/*"]\n[tool.uv.sources]\n{sources}\n',
            "repo/packages/app/pyproject.toml": f'[project]\nname = "app"\n'
            f'dependencies = ["{dependency}"]\n',
        }

    def test_inherited_path_is_taken_from_the_workspace_root(self, tmp_path):
        files = self._workspace('helper = { path = "libs/helper" }', "helper")
        _write_tree(tmp_path, {**files, "repo/libs/helper/README.md": ""})
        assert discover_pyproject_dependencies(tmp_path / "repo") == ([], 0)

    def test_inherited_path_out_of_the_scan_is_not_one_beside_the_member(self, tmp_path):
        files = self._workspace('shared = { path = "../shared" }', "shared")
        _write_tree(tmp_path, {**files, "repo/packages/shared/README.md": ""})
        deps, _ = discover_pyproject_dependencies(tmp_path / "repo")
        assert [(d.name, d.origin, d.source) for d in deps] == [
            ("shared", "../shared", "packages/app/pyproject.toml")
        ]

    def test_gap_in_an_inherited_entry_is_on_the_file_that_holds_it(self, tmp_path):
        _write_tree(tmp_path, self._workspace("helper = { path = 1 }", "helper"))
        with collect_read_diagnostics() as diags:
            deps, _ = discover_pyproject_dependencies(tmp_path / "repo")
        assert [(d.name, d.origin) for d in deps] == [("helper", "unrecorded source")]
        assert {d.path for d in diags} == {tmp_path / "repo" / "pyproject.toml"}

    @pytest.mark.parametrize("source", ["1", '[1, { index = "pypi" }]'])
    def test_source_that_is_no_table_is_a_gap(self, tmp_path, source):
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": f"""\
                    [project]
                    dependencies = ["alpha>=1"]
                    [tool.uv.sources]
                    alpha = {source}
                    """
            },
        )
        assert rows == [("alpha", ">=1", "prod")]
        assert gaps == ["an entry of tool.uv.sources has an unexpected type; ignored"]

    _OWN = '{ path = "libs/helper", marker = "sys_platform == \'win32\'" }'
    _INDEX = '{ index = "pypi", marker = "sys_platform != \'win32\'" }'
    _GIT = '{ git = "https://example.org/team/helper" }'

    @pytest.mark.parametrize(
        ("tables", "rows"),
        [
            ([_OWN], []),
            ([_OWN, "{ workspace = true }"], []),
            ([_OWN, _INDEX], [("helper", ">=1", "prod")]),
            ([_INDEX, _OWN], [("helper", ">=1", "prod")]),
            ([_OWN, _GIT], [("helper", "git+https://example.org/team/helper", "prod")]),
            ([_INDEX, _GIT], [("helper", "git+https://example.org/team/helper", "prod")]),
            ([_INDEX], [("helper", ">=1", "prod")]),
        ],
    )
    @pytest.mark.parametrize("manifest", ["setup.py", "pyproject.toml"])
    def test_dependency_is_own_code_only_when_every_source_is(
        self, tmp_path, tables, rows, manifest
    ):
        # With a pyproject.toml of its own the package in the tree has a name
        # the scan knows, which is not to take the released package out.
        _write_tree(
            tmp_path / "libs" / "helper",
            {manifest: "" if manifest == "setup.py" else '[project]\nname = "helper"\n'},
        )
        found, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "app"\ndependencies = ["helper>=1"]\n'
                f"[tool.uv.sources]\nhelper = [{', '.join(tables)}]\n"
            },
        )
        assert found == rows
        assert gaps == []


class TestUvWorkspaceGlobCost:
    def _members(self, tmp_path: Path, glob: str, member: str) -> tuple[list[str], list[str]]:
        rows, gaps = _scan(
            tmp_path,
            {
                "pyproject.toml": f'[tool.uv.workspace]\nmembers = ["{glob}"]\n'
                '[tool.uv.sources]\nshared = { git = "https://example.org/shared" }\n',
                f"{member}/pyproject.toml": '[project]\nname = "m"\ndependencies = ["shared"]\n',
            },
        )
        return [where for _, where, _ in rows], gaps

    def test_many_double_stars(self, tmp_path):
        # Trying every way to share the directories out among the stars takes
        # longer than anyone waits, and one call for each star more frames
        # than Python has.
        member = "/".join("d" * 24)
        assert self._members(tmp_path, "**/" * 2000 + "nomatch", member) == ([""], [])
        assert self._members(tmp_path, "**/" * 2000 + "d", member) == (
            ["git+https://example.org/shared"],
            [],
        )

    def test_component_longer_than_a_file_name_is_a_gap(self, tmp_path):
        assert self._members(tmp_path, "[" * 100_000, "d") == (
            [""],
            [_unread("an entry of tool.uv.workspace.members")],
        )


class TestLicenseClassifiers:
    """The classifiers of a project that has no license field."""

    _MIT = "License :: OSI Approved :: MIT License"
    _GPL = "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"
    _OTHER = "License :: Other/Proprietary License"

    @pytest.mark.parametrize(
        ("classifiers", "expected"),
        [
            ([_MIT], "MIT"),
            (["License :: OSI Approved", _MIT, "Topic :: Software", _MIT], "MIT"),
            ([_OTHER], "Proprietary"),
            (["License :: OSI Approved"], None),
            # Several are a choice, judged by its strictest arm, in either order.
            ([_MIT, _GPL], "GPL-3.0-only OR MIT"),
            ([_GPL, _MIT], "GPL-3.0-only OR MIT"),
            ([_MIT, _OTHER], "MIT OR Proprietary"),
        ],
    )
    @pytest.mark.parametrize("manifest", ["pyproject.toml", "setup.cfg", "setup.py"])
    def test_every_one_counts(self, tmp_path, manifest, classifiers, expected):
        content = {
            "pyproject.toml": f'[project]\nname = "app"\nclassifiers = {classifiers}\n',
            "setup.cfg": "[metadata]\nclassifiers =\n"
            + "".join(f"    {classifier}\n" for classifier in classifiers),
            "setup.py": f"from setuptools import setup\nsetup(classifiers={classifiers})\n",
        }[manifest]
        (tmp_path / manifest).write_text(content, encoding="utf-8")
        detected = detect_project_license(tmp_path)
        assert (detected.license, detected.source) == (
            (expected, manifest) if expected else ("Proprietary", "")
        )

    def test_classifiers_on_one_line_of_a_setup_cfg(self, tmp_path):
        (tmp_path / "setup.cfg").write_text(
            f"[metadata]\nclassifiers = Topic :: Software, {self._MIT}, Typing :: Typed\n",
            encoding="utf-8",
        )
        assert detect_project_license_setup_cfg(tmp_path / "setup.cfg") == "MIT License"


class TestSetupCfgValues:
    """The forms of a requirement list setuptools reads."""

    @pytest.mark.parametrize("option", ["install_requires", "extra"])
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("alpha>=1; beta", [("alpha", ">=1"), ("beta", "")]),
            ("alpha;beta;", [("alpha", ""), ("beta", "")]),
            # One requirement with a marker, which setuptools warns about.
            ('alpha>=1; python_version < "3.9"', [("alpha", ">=1")]),
            (
                "\n    alpha==1.0rc1  # why\n    # beta\n    gamma",
                [("alpha", "==1.0rc1"), ("gamma", "")],
            ),
            ('\n    alpha; os_name == "nt"\n    beta', [("alpha", ""), ("beta", "")]),
            ("\n    alpha \\\n    >=1\n    beta", [("alpha", ">=1"), ("beta", "")]),
        ],
    )
    def test_value(self, tmp_path, option, value, expected):
        section = (
            "[options]\ninstall_requires"
            if option == "install_requires"
            else ("[options.extras_require]\nextra")
        )
        rows, gaps = _scan(tmp_path, {"setup.cfg": f"{section} = {value}\n"})
        assert rows == [(name, constraint, "prod") for name, constraint in expected]
        assert gaps == []

    def test_references_that_multiply_are_a_gap(self, tmp_path):
        # Ten options of ten references each stand for ten billion characters.
        options = ["v0 = x"] + [f"v{n} = " + f"%(v{n - 1})s" * 10 for n in range(1, 11)]
        rows, gaps = _scan(
            tmp_path,
            {
                "setup.cfg": "[options]\ninstall_requires = %(v9)s\n" + "\n".join(options) + "\n",
                "requirements.txt": "alpha\n",
            },
        )
        assert rows == [("alpha", "", "prod")]
        assert gaps == ["is not valid INI; skipped"]

    def test_reference_is_expanded(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "setup.cfg": """\
                    [options.extras_require]
                    test =
                        pytest
                    all =
                        %(test)s
                        alpha
                    """
            },
        )
        assert rows == [("alpha", "", "prod"), ("pytest", "", "prod")]
        assert gaps == []

    @pytest.mark.parametrize(
        ("options", "expected"),
        [
            ("install-requires = alpha", ["alpha"]),
            ("Install-Requires =\n    alpha\n    beta", ["alpha", "beta"]),
            ("install-requires = file: base.in", ["gamma"]),
            ("shared-list = alpha\ninstall-requires = %(shared-list)s", ["alpha"]),
            # Two spellings of one option: the last one is the option's value.
            ("install_requires = alpha\ninstall-requires = beta", ["beta"]),
            ("install-requires = alpha\ninstall_requires = beta", ["beta"]),
        ],
    )
    def test_dash_in_the_name_of_an_option(self, tmp_path, options, expected):
        files = {"setup.cfg": f"[options]\n{options}\n", "base.in": "gamma\n"}
        rows, gaps = _scan(tmp_path, files)
        assert rows == [(name, "", "prod") for name in expected]
        assert gaps == []

    @pytest.mark.parametrize(
        "written", ["[options.extras-require]\ntest =", "[options]\nextras-require =\n    test ="]
    )
    def test_extras_where_setuptools_reads_none_are_a_gap(self, tmp_path, written):
        rows, gaps = _scan(tmp_path, {"setup.cfg": f"{written} alpha\n"})
        assert rows == []
        assert gaps == [_unread("extras outside of [options.extras_require]")]

    @pytest.mark.parametrize("option", ["tests_require", "tests-require"])
    def test_requirements_of_the_tests_are_dev(self, tmp_path, option):
        """What the tests need of the project's own extras leaves those as they are."""
        cfg = f"""\
            [metadata]
            name = app
            [options]
            install_requires = alpha
            {option} = file: tests.in
            [options.extras_require]
            export = beta
            """
        files = {"setup.cfg": cfg, "tests.in": "gamma\nalpha\napp[export]\n"}
        rows, gaps = _scan(tmp_path, files)
        assert sorted(rows) == [("alpha", "", "prod"), ("beta", "", "prod"), ("gamma", "", "dev")]
        assert gaps == []


class TestPipfileCategories:
    def test_every_other_table_is_a_category(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "Pipfile": """\
                    [[source]]
                    name = "pypi"
                    url = "https://pypi.org/simple"
                    [requires]
                    python_version = "3.12"
                    [scripts]
                    serve = "python -m app"
                    [pipenv]
                    allow_prereleases = true
                    [packages]
                    alpha = "*"
                    [dev-packages]
                    pytest = "*"
                    [worker]
                    beta = "==1.0"
                    [Docs]
                    sphinx = { git = "https://example.org/sphinx" }
                    """
            },
        )
        assert rows == [
            ("alpha", "", "prod"),
            ("beta", "==1.0", "prod"),
            ("pytest", "", "dev"),
            ("sphinx", "git+https://example.org/sphinx", "dev"),
        ]
        assert gaps == []


_MANY = [f"p{n}" for n in range(200)]
_MANY_LINES = "".join(f"{name}\n" for name in _MANY)
_REFERENCES = [f"e{n}" for n in range(200)]


class TestListReferredToManyTimes:
    """A few characters are enough to refer to a list, however long it is.

    Reading it again for each reference makes the work grow with the square
    of the file, so a list is read once.
    """

    @pytest.mark.parametrize(
        "files",
        [
            pytest.param(
                {
                    "pyproject.toml": f"[dependency-groups]\nbig = {_MANY}\n"
                    + "".join(f'{e} = [{{ include-group = "big" }}]\n' for e in _REFERENCES)
                },
                id="dependency group",
            ),
            pytest.param(
                {
                    "pyproject.toml": '[project]\nname = "app"\n[project.optional-dependencies]\n'
                    f"big = {_MANY}\n"
                    + "".join(f'{e} = ["app[big]"]\n' for e in _REFERENCES)
                    + "[dependency-groups]\n"
                    + "".join(f'{e} = ["app[big]", "app[e1]"]\n' for e in _REFERENCES)
                },
                id="own extra",
            ),
            pytest.param(
                {
                    "pyproject.toml": '[project]\nname = "app"\ndependencies = [\n'
                    + "".join(f'"lib[{e}]",\n' for e in _REFERENCES)
                    + "]\n",
                    "lib/pyproject.toml": '[project]\nname = "lib"\n'
                    "[tool.setuptools.dynamic.optional-dependencies]\n"
                    + "".join(f'{e} = {{ file = "big.in" }}\n' for e in _REFERENCES),
                    "lib/big.in": _MANY_LINES,
                },
                id="extras of another project",
            ),
            pytest.param(
                {
                    "pyproject.toml": "[tool.setuptools.dynamic.optional-dependencies]\n"
                    + "".join(f'{e} = {{ file = ["big.in", "./big.in"] }}\n' for e in _REFERENCES),
                    "big.in": _MANY_LINES,
                },
                id="setuptools dynamic files",
            ),
            pytest.param(
                {
                    "setup.cfg": "[options.extras_require]\n"
                    + "".join(f"{e} = file: big.in, ./big.in\n" for e in _REFERENCES),
                    "big.in": _MANY_LINES,
                },
                id="setup.cfg file directive",
            ),
            pytest.param(
                {
                    "setup.cfg": "[options.extras_require]\n"
                    + "".join(f"{e} = file: {e}.in\n" for e in _REFERENCES),
                    **{f"{e}.in": "-r big.in\n" for e in _REFERENCES},
                    "big.in": _MANY_LINES,
                },
                id="setup.cfg files that include one",
            ),
            pytest.param(
                {
                    "setup.cfg": "[options.extras_require]\nbig =\n"
                    + "".join(f"    {name}\n" for name in _MANY)
                    + "".join(f"{e} = %(big)s\n" for e in _REFERENCES)
                },
                id="setup.cfg reference",
            ),
            pytest.param(
                {
                    "setup.py": f"from setuptools import setup\nbig = {_MANY}\n"
                    + "setup(name='app', extras_require={"
                    + "".join(f"{e!r}: big, " for e in _REFERENCES)
                    + "})\n"
                    + "setup(name='app', install_requires=big)\n" * 200
                },
                id="setup.py name",
            ),
            pytest.param(
                {
                    **{f"{e}-requirements.txt": "-r big.in\n" * 2 for e in _REFERENCES},
                    "big.in": _MANY_LINES,
                },
                id="requirements include",
            ),
        ],
    )
    def test_is_read_once(self, tmp_path, monkeypatch, files):
        read = []

        def counted(text):
            read.append(text)
            return parse_requirement(text)

        monkeypatch.setattr("licenseal.discovery.python.parse_requirement", counted)
        rows, gaps = _scan(tmp_path, files)
        assert rows == sorted((name, "", "prod") for name in _MANY)
        assert gaps == []
        assert len(read) <= len(_MANY) + 4 * len(_REFERENCES)
