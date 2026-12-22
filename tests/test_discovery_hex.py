"""Tests for Hex / Elixir (mix.exs) discovery."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from licenseal.discovery import detect_project_license, discover_all_dependencies
from licenseal.discovery._origin import UNRECORDED
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery._tokens import UNENDED, UNPAIRED
from licenseal.discovery.hex.erlang_mk import (
    _logical_lines,
    _parse_dep_def,
    discover_erlang_mk_dependencies,
    workspace_erlang_mk_project_names,
    workspace_hex_names,
)
from licenseal.discovery.hex.mix_exs import (
    collect_dev_direct_names,
    detect_project_license_mix_exs,
    discover_mix_exs_dependencies,
    workspace_mix_names,
)
from licenseal.discovery.hex.rebar_config import (
    _RebarConfigReader,
    discover_rebar_config_dependencies,
)
from licenseal.discovery.hex.rebar_lock import parse_rebar_lock
from licenseal.models import DependencyGroup, Ecosystem

_FIXTURES = Path(__file__).parent / "fixtures" / "mix"
_REBAR_FIXTURES = Path(__file__).parent / "fixtures" / "rebar"
_ERLANG_MK_FIXTURES = Path(__file__).parent / "fixtures" / "erlang_mk"

_NOT_A_LIST = "a dependency list that is not a literal"
_NOT_A_NAME = "a dependency whose name is not a literal"
_NOT_AN_ARGUMENT = "a dependency with an argument that is not a literal"
_NOT_A_PROJECT = "a project configuration that is not a literal list"
_NOT_IN_MAKEFILE = "a dependency list with names that are not in the file"
_NOT_A_PROFILE = "a `profiles` entry that is not a name and a list of options"


def _gap(what: str) -> str:
    return f"holds {what}, which is not read; dependencies may be missing or incomplete"


def _mix(deps: str, functions: str = "") -> str:
    """A ``mix.exs`` with ``deps`` as the value of the project's ``deps:``."""
    return (
        "defmodule App.MixProject do\n"
        "  use Mix.Project\n"
        "  def project do\n"
        f'    [app: :app, version: "0.1.0", deps: {deps}, package: package()]\n'
        "  end\n"
        f"{textwrap.indent(textwrap.dedent(functions), '  ')}\n"
        "end\n"
    )


def _read_mix(root: Path, text: str) -> tuple[list[tuple[str, str, str, str]], set[str]]:
    """The dependencies of a ``mix.exs`` (name, constraint, group, origin) and its gaps."""
    (root / "mix.exs").write_text(text, encoding="utf-8")
    with collect_read_diagnostics() as diagnostics:
        deps, _ = discover_mix_exs_dependencies(root)
    assert all(d.is_gap and d.path == root / "mix.exs" for d in diagnostics)
    rows = [(d.name, d.version_constraint, d.group.value, d.origin) for d in deps]
    return rows, {d.reason for d in diagnostics}


def _names(rows: list[tuple[str, str, str, str]]) -> list[str]:
    return [name for name, *_ in rows]


class TestDiscoverMixExsDependencies:
    def test_simple_extracts_prod_and_dev(self):
        deps, filtered = discover_mix_exs_dependencies(_FIXTURES / "simple")
        assert filtered == 0
        prod = {d.name for d in deps if d.group == DependencyGroup.PROD}
        dev = {d.name for d in deps if d.group == DependencyGroup.DEV}
        assert {"phoenix", "ecto_sql", "jason"} <= prod
        assert "credo" in dev
        assert "ex_doc" in dev

    def test_version_constraints_preserved(self):
        deps, _ = discover_mix_exs_dependencies(_FIXTURES / "simple")
        by_name = {d.name: d.version_constraint for d in deps}
        assert by_name["phoenix"] == "~> 1.7.10"
        assert by_name["jason"] == ">= 1.0.0"

    def test_off_registry_deps_carry_their_origin(self):
        deps, _ = discover_mix_exs_dependencies(_FIXTURES / "simple")
        by_name = {d.name: d for d in deps}
        assert by_name["my_fork"].origin == "git+https://github.com/me/my_fork.git@main"
        # ``../vendored`` is outside the scanned directory.
        assert by_name["vendored"].origin == "../vendored"
        for nm in ("my_fork", "vendored"):
            assert by_name[nm].version_constraint == ""  # url/path, not a version
        assert {d.name for d in deps if d.origin} == {"my_fork", "vendored"}

    def test_ecosystem_and_source_stamped(self):
        deps, _ = discover_mix_exs_dependencies(_FIXTURES / "simple")
        for dep in deps:
            assert dep.ecosystem == Ecosystem.HEX
            assert dep.source == "mix.exs"

    def test_source_options_in_every_form(self, tmp_path):
        (tmp_path / "apps" / "inside").mkdir(parents=True)
        (tmp_path / "mix.exs").write_text(
            "defmodule M.MixProject do\n"
            "  defp deps do\n"
            "    [\n"
            '      {:by_ref, git: "https://u:p@example.org/by_ref.git", ref: "abc123", tag: "v9"'
            "},\n"
            '      {:by_tag, git: "https://example.org/by_tag.git", tag: "v1.0"},\n'
            '      {:bare, git: "https://example.org/bare.git"},\n'
            "      {:computed_git, git: repo_url()},\n"
            '      {:hub, github: "me/hub"},\n'
            "      {:computed_hub, github: hub_name()},\n"
            '      {:inside, path: "apps/inside"},\n'
            "      {:computed_path, path: local_dir()},\n"
            "      {:sibling, in_umbrella: true},\n"
            '      {:not_sibling, "~> 1.0", in_umbrella: false},\n'
            '      {:same_name, "~> 1.0"},\n'
            '      {:same_name_repository, git: "https://example.org/same_name.git"},\n'
            "      {:sibling_somewhere, path: local_dir()},\n"
            '      {:plain, "~> 2.0"}\n'
            "    ]\n"
            "  end\n"
            "end\n"
        )
        apps = {"sibling", "same_name", "same_name_repository", "sibling_somewhere"}
        deps, filtered = discover_mix_exs_dependencies(tmp_path, workspace_names=frozenset(apps))
        assert {d.name: d.origin for d in deps} == {
            "by_ref": "git+https://example.org/by_ref.git@abc123",
            "by_tag": "git+https://example.org/by_tag.git@v1.0",
            "bare": "git+https://example.org/bare.git",
            "computed_git": "unrecorded source",
            "hub": "git+https://github.com/me/hub.git",
            "computed_hub": "unrecorded source",
            "computed_path": "unrecorded source",
            "not_sibling": "",
            # The hex.pm package and the repository, whatever apps the tree holds.
            "same_name": "",
            "same_name_repository": "git+https://example.org/same_name.git",
            "plain": "",
        }
        # ``inside`` and ``sibling`` are the project's own apps: neither is a
        # dependency, and only the one that is a workspace app is counted,
        # beside the workspace app at a path that is not in the file.
        assert filtered == 2

    def test_source_options_with_a_quoted_or_paired_key(self, tmp_path):
        # A keyword-list key can be quoted, or written as the first element
        # of a pair, as a bare atom or a quoted one. Either way the dep is
        # not a hex.pm package.
        (tmp_path / "apps" / "inside").mkdir(parents=True)
        (tmp_path / "mix.exs").write_text(
            "defmodule M.MixProject do\n"
            "  defp deps do\n"
            "    [\n"
            '      {:paired_git, [{:git, "https://example.org/paired_git.git"}, {:tag, "v2"}]},\n'
            '      {:paired_hub, [{ :github , "me/paired_hub"}]},\n'
            '      {:paired_path, "~> 1.0", [{:path, "../paired_path"}]},\n'
            '      {:paired_inside, [{:path, "apps/inside"}]},\n'
            "      {:paired_sibling, [{:in_umbrella, true}]},\n"
            '      {:quoted_git, "git": "https://example.org/quoted_git.git", "ref": "abc123"},\n'
            '      {:quoted_path, "path": "../quoted_path"},\n'
            '      {:quoted_sibling, "in_umbrella": true},\n'
            "      {:single_git, 'git': \"https://example.org/single_git.git\"},\n"
            '      {:atom_git, [{:"git", "https://example.org/atom_git.git"}, {:"ref", "f00"}]},\n'
            '      {:atom_hub, "~> 1.0", [{ :"github" , "me/atom_hub"}]},\n'
            '      {:atom_path, [{:"path", "../atom_path"}]},\n'
            '      {:atom_inside, [{:"path", "apps/inside"}]},\n'
            '      {:atom_sibling, [{:"in_umbrella", true}]},\n'
            "      {:single_atom_git, [{:'git', \"https://example.org/single_atom_git.git\"}]},\n"
            "      {:computed_pair, [{:git, repo_url()}]},\n"
            # A package whose own name is one of the option keys.
            '      {:path, "~> 1.0"},\n'
            '      {:tag, "~> 2.0", only: :test}\n'
            "    ]\n"
            "  end\n"
            "end\n"
        )
        siblings = frozenset({"paired_sibling", "quoted_sibling", "atom_sibling"})
        deps, filtered = discover_mix_exs_dependencies(tmp_path, workspace_names=siblings)
        assert {d.name: (d.version_constraint, d.origin) for d in deps} == {
            "paired_git": ("", "git+https://example.org/paired_git.git@v2"),
            "paired_hub": ("", "git+https://github.com/me/paired_hub.git"),
            "paired_path": ("", "../paired_path"),
            "quoted_git": ("", "git+https://example.org/quoted_git.git@abc123"),
            "quoted_path": ("", "../quoted_path"),
            "single_git": ("", "git+https://example.org/single_git.git"),
            "atom_git": ("", "git+https://example.org/atom_git.git@f00"),
            "atom_hub": ("", "git+https://github.com/me/atom_hub.git"),
            "atom_path": ("", "../atom_path"),
            "single_atom_git": ("", "git+https://example.org/single_atom_git.git"),
            "computed_pair": ("", "unrecorded source"),
            "path": ("~> 1.0", ""),
            "tag": ("~> 2.0", ""),
        }
        assert filtered == 3

    def test_only_and_hex_options_in_every_spelling_of_the_key(self, tmp_path):
        (tmp_path / "mix.exs").write_text(
            "defmodule M.MixProject do\n"
            "  defp deps do\n"
            "    [\n"
            '      {:keyword_dev, "~> 1.0", only: :dev},\n'
            '      {:quoted_dev, "~> 1.0", "only": :dev},\n'
            '      {:paired_dev, "~> 1.0", [{:only, [:dev, :test]}]},\n'
            '      {:atom_dev, "~> 1.0", [{:"only", :test}]},\n'
            '      {:atom_prod, "~> 1.0", [{:"only", [:prod, :test]}]},\n'
            # The quoted key is not the version.
            '      {:unversioned_dev, "only": :test},\n'
            '      {:keyword_alias, "~> 1.0", hex: :keyword_real},\n'
            '      {:quoted_alias, "~> 1.0", "hex": :quoted_real},\n'
            '      {:paired_alias, "~> 1.0", [{:hex, :paired_real}]},\n'
            '      {:atom_alias, "~> 1.0", [{:"hex", :atom_real}, {:"only", :dev}]}\n'
            "    ]\n"
            "  end\n"
            "end\n"
        )
        deps, _ = discover_mix_exs_dependencies(tmp_path)
        dev, prod = DependencyGroup.DEV, DependencyGroup.PROD
        assert {d.name: (d.version_constraint, d.group, d.registry_name) for d in deps} == {
            "keyword_dev": ("~> 1.0", dev, ""),
            "quoted_dev": ("~> 1.0", dev, ""),
            "paired_dev": ("~> 1.0", dev, ""),
            "atom_dev": ("~> 1.0", dev, ""),
            "atom_prod": ("~> 1.0", prod, ""),
            "unversioned_dev": ("", dev, ""),
            "keyword_alias": ("~> 1.0", prod, "keyword_real"),
            "quoted_alias": ("~> 1.0", prod, "quoted_real"),
            "paired_alias": ("~> 1.0", prod, "paired_real"),
            "atom_alias": ("~> 1.0", dev, "atom_real"),
        }

    def test_umbrella_workspace_filter(self):
        workspace = workspace_mix_names(_FIXTURES / "umbrella")
        deps, filtered = discover_mix_exs_dependencies(
            _FIXTURES / "umbrella", workspace_names=workspace
        )
        names = {d.name for d in deps}
        # `core` is an in-umbrella sibling → filtered; external deps kept.
        assert "core" not in names
        assert {"phoenix", "jason", "credo"} <= names
        assert filtered == 1

    def test_no_deps_function_returns_empty(self, tmp_path):
        (tmp_path / "mix.exs").write_text(
            "defmodule X.MixProject do\n  use Mix.Project\n  def project, do: [app: :x]\nend\n"
        )
        deps, _ = discover_mix_exs_dependencies(tmp_path)
        assert deps == []

    def test_non_tuple_and_atomless_entries_are_gaps(self, tmp_path):
        rows, gaps = _read_mix(tmp_path, _mix('[:not_a_tuple, {}, {:real, "~> 1.0"}]'))
        assert _names(rows) == ["real"]
        assert gaps == {_gap(_NOT_A_LIST), _gap(_NOT_A_NAME)}

    def test_dep_declared_at_two_constraints_has_both(self, tmp_path):
        (tmp_path / "mix.exs").write_text(
            "defmodule X.MixProject do\n"
            "  defp deps do\n"
            '    [{:dep, "~> 1.0"}, {:dep, "~> 2.0"}]\n'
            "  end\n"
            "end\n"
        )
        deps, _ = discover_mix_exs_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [
            ("dep", "~> 1.0"),
            ("dep", "~> 2.0"),
        ]

    def test_hex_rename_sets_registry_name(self, tmp_path):
        # `hex: :real_pkg` publishes under a different hex.pm package: the dep
        # keeps the local app name "my_dep" (graph/display) and carries the hex
        # name as registry_name so the manifest-only walk resolves the right
        # package instead of 404ing on the alias.
        (tmp_path / "mix.exs").write_text(
            "defmodule X.MixProject do\n"
            "  defp deps do\n"
            '    [{:my_dep, "~> 1.0", hex: :real_pkg}, {:plain, "~> 2.0"}]\n'
            "  end\n"
            "end\n"
        )
        deps, _ = discover_mix_exs_dependencies(tmp_path)
        by_name = {d.name: d for d in deps}
        assert by_name["my_dep"].registry_name == "real_pkg"
        assert by_name["my_dep"].effective_registry_name == "real_pkg"
        assert by_name["my_dep"].version_constraint == "~> 1.0"
        # A non-renamed dep has no registry_name override.
        assert by_name["plain"].registry_name == ""

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "mix.exs").write_text(
            'defmodule X do\n  defp deps, do: [{:dep, "~> 1.0"}]\nend\n'
        )

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        deps, filtered = discover_mix_exs_dependencies(tmp_path)
        assert deps == []
        assert filtered == 0


class TestMixDependencyList:
    """What the project's ``deps:`` is built from."""

    @pytest.mark.parametrize(
        ("deps", "functions"),
        [
            pytest.param('[{:a, "~> 1.0"}, {:b, "~> 2.0"}]', "", id="inline"),
            pytest.param('[a: "~> 1.0", b: "~> 2.0"]', "", id="keyword"),
            pytest.param(
                "dependencies()",
                """
                defp dependencies do
                  [{:a, "~> 1.0"}, {:b, "~> 2.0"}]
                end
                """,
                id="another-name",
            ),
            pytest.param(
                "deps()",
                """
                defp deps do
                  [
                    {:a, "~> 1.0"}
                  ] ++ more()
                end
                defp more, do: [{:b, "~> 2.0"}]
                """,
                id="concatenated",
            ),
            pytest.param(
                "deps(Mix.env())",
                """
                defp deps(:test), do: [{:a, "~> 1.0"}]
                defp deps(env) when env != :test, do: [{:b, "~> 2.0"}]
                """,
                id="clauses",
            ),
            pytest.param(
                "deps(Mix.env())",
                r"""
                def deps(env \\ :prod)

                def deps(env)
                    when env in [:dev, :test] do
                  [{:a, "~> 1.0"}]
                end

                def deps(_), do: [{:b, "~> 2.0"}]
                """,
                id="clauses-and-a-head",
            ),
            pytest.param(
                "@deps ++ @more",
                """
                @deps [{:a, "~> 1.0"}]
                @more [
                  {:b, "~> 2.0"}
                ]
                """,
                id="attributes",
            ),
            pytest.param(
                "deps()",
                """
                defp deps do
                  deps = [{:a, "~> 1.0"}]
                  if ci?(), do: deps ++ [{:b, "~> 2.0"}], else: deps
                end
                """,
                id="variable",
            ),
            pytest.param(
                "deps()",
                """
                defp deps do
                  if System.get_env("ALL") do
                    [{:a, "~> 1.0"}]
                  else
                    [{:b, "~> 2.0"}]
                  end
                end
                """,
                id="if",
            ),
            pytest.param(
                "deps()",
                """
                defp deps do
                  case Mix.env() do
                    :test ->
                      base = [{:a, "~> 1.0"}]
                      base
                    env when env in [:dev, :prod] -> [{:b, "~> 2.0"}]; _ -> []
                  end
                end
                """,
                id="case",
            ),
            pytest.param(
                """
                [{:a, "~> 1.0"}] ++
                  cond do
                    Mix.env() == :dev -> [{:b, "~> 2.0"}]
                    true -> []
                  end
                """,
                "",
                id="cond",
            ),
            pytest.param(
                """if(ci?(), do: [{:a, "~> 1.0"}], else: []) ++
                   unless(ci?(), do: ([{:b, "~> 2.0"}]))""",
                "",
                id="if-in-parentheses",
            ),
            pytest.param('[{:a, "~> 1.0"} | more()]', 'def more, do: [b: "~> 2.0"]', id="cons"),
            pytest.param(
                "[a_dep(), b_dep()]",
                """
                defp a_dep, do: {:a, "~> 1.0"}
                defp b_dep do
                  {:b, "~> 2.0"}
                end
                """,
                id="entry-function",
            ),
            pytest.param(
                "[]\n    ++ deps()",
                """
                defp deps do
                  [{:a, "~> 1.0"}]
                  ++ [{:b, "~> 2.0"}]
                end
                """,
                id="operator-on-the-next-line",
            ),
        ],
    )
    def test_written_out_in_the_file(self, tmp_path, deps, functions):
        rows, gaps = _read_mix(tmp_path, _mix(deps, functions))
        assert sorted(rows) == [("a", "~> 1.0", "prod", ""), ("b", "~> 2.0", "prod", "")]
        assert gaps == set()

    @pytest.mark.parametrize(
        ("deps", "functions"),
        [
            pytest.param('[{:a, "1"}] |> Enum.filter(&ok?/1)', "", id="pipe"),
            pytest.param("Enum.concat([base()])", 'def base, do: [{:a, "1"}]', id="call"),
            pytest.param('case ci?() do\n  true -> [{:a, "1"} | more()]\nend', "", id="case"),
            pytest.param('if ci?() do\n  [{:a, "1"}]\nend || []', "", id="more-than-an-if"),
            pytest.param('[{:a, "1"}] ++ case ci?() do\nend', "", id="case-without-a-clause"),
            pytest.param('[{:a, "1"}, if(ci?(), then: 1)]', "", id="if-without-a-branch"),
            pytest.param('[{:a, "1"}] ++ external', "", id="unknown-name"),
            pytest.param(
                'with_options([{:a, "1"}])',
                "defp with_options(list), do: for({name, version} <- list, do: {name, version})",
                id="given-to-a-function",
            ),
            pytest.param(
                "deps(others())",
                'defp deps(more), do: [{:a, "1"}] ++ more',
                id="parameter",
            ),
        ],
    )
    def test_computed_list_is_a_gap_and_its_literals_are_read(self, tmp_path, deps, functions):
        rows, gaps = _read_mix(tmp_path, _mix(deps, functions))
        assert (rows, gaps) == ([("a", "1", "prod", "")], {_gap(_NOT_A_LIST)})

    def test_list_of_another_module_is_a_gap(self, tmp_path):
        assert _read_mix(tmp_path, _mix("Shared.deps()")) == ([], {_gap(_NOT_A_LIST)})

    def test_project_that_is_computed(self, tmp_path):
        text = "defmodule A do\n  def project, do: Keyword.merge(base(), app: :a)\n{}end\n"
        assert _read_mix(tmp_path, text.format("")) == ([], {_gap(_NOT_A_PROJECT)})
        # The ``deps`` function is where the dependencies are.
        rows, gaps = _read_mix(tmp_path, text.format('  defp deps, do: [{:a, "1"}]\n'))
        assert (_names(rows), gaps) == (["a"], set())

    @pytest.mark.parametrize(
        "project",
        [
            "Keyword.merge(base(), app: :a, deps: deps() ++ more())",
            'Keyword.merge(base(), deps: deps() ++ more(), docs: [deps: [{:no, "1"}]])',
            "[app: :a, deps: deps() ++ more()] |> Keyword.merge(base())",
            "Shared.project([deps: deps() ++ more()], :a)",
            'Shared.project(app: :a, deps: [{:a, "1"}, {:b, "2"}])',
        ],
    )
    def test_dependency_list_of_a_computed_project(self, tmp_path, project):
        text = (
            f"defmodule A do\n  def project, do: {project}\n"
            '  defp deps, do: [{:a, "1"}]\n  defp more, do: [{:b, "2"}]\nend\n'
        )
        rows, gaps = _read_mix(tmp_path, text)
        assert (sorted(set(_names(rows))), gaps) == (["a", "b"], set())

    def test_project_given_in_parts(self, tmp_path):
        text = _mix("[]").replace("deps: [], package: package()]", '] ++ [deps: [{:a, "1"}]]')
        rows, gaps = _read_mix(tmp_path, text)
        assert (_names(rows), gaps) == (["a"], set())

    def test_entry_by_condition(self, tmp_path):
        (tmp_path / "libs").mkdir()
        entry = 'if(Mix.env() == :dev, do: {:b, path: "libs"}, else: {:b, "~> 2.0"})'
        rows, gaps = _read_mix(tmp_path, _mix(f'[{{:a, "~> 1.0"}}, {entry}]'))
        assert rows == [("a", "~> 1.0", "prod", ""), ("b", "~> 2.0", "prod", "")]
        assert gaps == set()

    def test_name_in_a_pattern_is_not_a_variable_of_another_function(self, tmp_path):
        deps = "case fetch() do\n  {:ok, version} -> [{:a, version}]\n  _ -> []\nend"
        other = 'def other do\n  version = "1.0"\n  version\nend'
        rows, gaps = _read_mix(tmp_path, _mix(deps, other))
        assert (rows, gaps) == ([("a", "", "prod", UNRECORDED)], {_gap(_NOT_AN_ARGUMENT)})

    def test_other_lists_with_that_key_are_not_dependencies(self, tmp_path):
        docs = 'docs: [deps: [a_lib: "https://example.org/docs"]]'
        text = _mix('[{:a, "1"}]').replace("package: package()", docs)
        assert _names(_read_mix(tmp_path, text)[0]) == ["a"]

    def test_production_package_of_a_second_list_stays_production(self, tmp_path):
        # Read as a transitive of the test tool only, the package was dropped
        # from a scan without dev dependencies.
        functions = """
            defp deps do
              [{:test_tool, "~> 1.0", only: :test}] ++ storage()
            end
            defp storage, do: [{:stored, "~> 1.0"}]
            """
        rows, _ = _read_mix(tmp_path, _mix("deps()", functions))
        assert rows == [
            ("test_tool", "~> 1.0", "dev", ""),
            ("stored", "~> 1.0", "prod", ""),
        ]


class TestMixProjectOfAnotherModule:
    _GAP = {_gap("a project that another module defines")}

    @pytest.mark.parametrize(
        "body",
        [
            'use Shared.MixProject, app: :app, deps: [{:a, "~> 1.0"}]',
            'use Shared.MixProject, [app: :app, deps: [{:a, "~> 1.0"}]]',
            'use(Shared.MixProject, app: :app, deps: [{:a, "~> 1.0"}])',
            '@options [app: :app, deps: [{:a, "~> 1.0"}]]\nuse Shared.MixProject, @options',
            'use Shared.MixProject,\n  app: :app,\n  deps: deps()\ndefp deps, do: [{:a, "~> 1.0"}]',
            'use Shared.MixProject\ndefp deps, do: [{:a, "~> 1.0"}]',
            # What defines the project is not in the file at all.
            'use Mix.Project\ndefdelegate project, to: Shared\ndef deps, do: [a: "~> 1.0"]',
        ],
    )
    def test_is_a_gap_and_the_options_are_read(self, tmp_path, body):
        rows, gaps = _read_mix(tmp_path, f"defmodule App.MixProject do\n{body}\nend\n")
        assert (rows, gaps) == ([("a", "~> 1.0", "prod", "")], self._GAP)

    def test_options_without_a_list_and_with_one_that_is_not_read(self, tmp_path):
        text = "defmodule App.MixProject do\n  use Shared.MixProject{}\nend\n"
        assert _read_mix(tmp_path, text.format("")) == ([], self._GAP)
        rows, gaps = _read_mix(tmp_path, text.format(', deps: [{:a, "1"}] ++ Shared.deps()'))
        assert (_names(rows), gaps) == (["a"], {*self._GAP, _gap(_NOT_A_LIST)})

    def test_project_of_the_file_itself_is_no_gap(self, tmp_path):
        text = (
            "defmodule App.MixProject do\n  use Mix.Project\n  use Shared.Aliases\n"
            "  def project, do: [app: :app]\nend\n"
            "defmodule Mix.Tasks.Native do\n  use Mix.Task\nend\n"
        )
        assert _read_mix(tmp_path, text) == ([], set())


class TestMixDependencyArguments:
    @pytest.mark.parametrize(
        ("only", "group"),
        [
            (":dev", "dev"),
            ("[:dev, :test]", "dev"),
            ("~w(dev test)a", "dev"),
            ("~w[test prod]a", "prod"),
            (":prod", "prod"),
            ("[:dev, :prod]", "prod"),
            # Not known: production is the reading that hides nothing.
            ("environments()", "prod"),
            ("[:dev, environment]", "prod"),
        ],
    )
    def test_only(self, tmp_path, only, group):
        rows, gaps = _read_mix(tmp_path, _mix(f'[{{:a, "~> 1.0", only: {only}}}]'))
        assert (rows, gaps) == ([("a", "~> 1.0", group, "")], set())

    def test_values_given_by_name(self, tmp_path):
        functions = """
            @version "~> 1.2"
            @url "https://example.org/b.git"
            defp tag, do: "v2"
            """
        deps = "[{:a, @version}, {:b, git: @url, tag: tag()}]"
        assert _read_mix(tmp_path, _mix(deps, functions)) == (
            [
                ("a", "~> 1.2", "prod", ""),
                ("b", "", "prod", "git+https://example.org/b.git@v2"),
            ],
            set(),
        )

    @pytest.mark.parametrize(
        ("entry", "origin"),
        [
            ('{:a, "~> #{@version}"}', ""),
            ("{:a, ~r/^1/}", ""),
            ('{:a, System.get_env("A_VERSION") || "~> 1.0"}', ""),
            ('{:a, System.get_env("A_VERSION", "~> 1.0"), only: Mix.env()}', ""),
            ('{:a, "A_VERSION" |> File.read!() |> String.trim()}', ""),
            # A name with two values.
            ("{:a, @twice}", UNRECORDED),
            # Options, or a function that returns them.
            ('{:a, "~> 1.0", options}', UNRECORDED),
            ("{:a, options()}", UNRECORDED),
            # Published under a name that is not known.
            ('{:a, "~> 1.0", hex: other}', UNRECORDED),
        ],
    )
    def test_argument_that_is_not_a_literal(self, tmp_path, entry, origin):
        functions = '@twice "1.0"\n@twice "2.0"\n@version "1.0"'
        rows, gaps = _read_mix(tmp_path, _mix(f"[{entry}]", functions))
        assert (rows, gaps) == ([("a", "", "prod", origin)], {_gap(_NOT_AN_ARGUMENT)})

    @pytest.mark.parametrize(
        "path",
        [
            '"../%s"',
            'Path.expand("../%s", __DIR__)',
            'Path.expand("%s", Path.dirname(__DIR__))',
            'Path.join(__DIR__, "../%s")',
            'Path.join([__DIR__, "..", "%s"])',
            'Path.expand(Path.join(__DIR__, "../%s"))',
            '"#{__DIR__}/../%s"',
            '__DIR__ <> "/../%s"',
            '"../%s" |> Path.expand(__DIR__)',
            '__DIR__ |> Path.dirname() |> Path.join("%s")',
            "@%s",
        ],
    )
    def test_path_from_the_place_of_the_file(self, tmp_path, path):
        (tmp_path / "libs").mkdir()
        (tmp_path / "web").mkdir()
        deps = f"[{{:own, path: {path % 'libs'}}}, {{:other, path: {path % 'gone'}}}]"
        attributes = "".join(
            f'@{name} Path.expand("../{name}", __DIR__)\n' for name in ("libs", "gone")
        )
        (tmp_path / "web" / "mix.exs").write_text(_mix(deps, attributes))
        with collect_read_diagnostics() as diagnostics:
            read, _ = discover_mix_exs_dependencies(tmp_path)
        assert [(d.name, d.origin) for d in read] == [("other", "../gone")]
        assert diagnostics == []

    @pytest.mark.parametrize(
        "source",
        [
            'path: System.get_env("X")',
            'path: Path.join(System.get_env("HOME"), "x")',
            'path: Path.join(@root, "x")',
            'path: Path.join(File.cwd!(), "x")',
            'path: Path.expand("x")',
            'path: "#{root()}/x"',
            'path: __DIR__ <> "x"',
            'git: System.get_env("X")',
            'github: "team/#{name}"',
        ],
    )
    def test_source_that_is_not_read(self, tmp_path, source):
        functions = '@root Path.expand("..", __DIR__)'
        rows, gaps = _read_mix(tmp_path, _mix(f"[{{:a, {source}}}]", functions))
        assert (rows, gaps) == ([("a", "", "prod", UNRECORDED)], {_gap(_NOT_AN_ARGUMENT)})

    def test_long_value_is_not_repeated_for_every_entry_that_names_it(self, tmp_path):
        url = f"https://example.org/{'a' * 2_000}.git"
        deps = f'[{{:a, git: @url}}, {{:b, git: "{url}"}}]'
        rows, _ = _read_mix(tmp_path, _mix(deps, f'@url "{url}"'))
        assert [origin for *_, origin in rows] == [UNRECORDED, f"git+{url}"]

    def test_computed_argument_beside_a_source_is_no_gap(self, tmp_path):
        entry = '{:a, options, git: "https://example.org/a.git"}'
        rows, gaps = _read_mix(tmp_path, _mix(f"[{entry}]"))
        assert (rows, gaps) == ([("a", "", "prod", "git+https://example.org/a.git")], set())

    @pytest.mark.parametrize("entry", ['{name, "~> 1.0"}', '{:"a_#{x}", "~> 1.0"}', '"#{x}": "1"'])
    def test_name_that_is_not_a_literal(self, tmp_path, entry):
        assert _read_mix(tmp_path, _mix(f"[{entry}]")) == ([], {_gap(_NOT_A_NAME)})

    def test_source_options_without_a_value(self, tmp_path):
        deps = "[{:a, git: }, {:b, [{:path}]}, {:c, in_umbrella: umbrella?()}]"
        rows, gaps = _read_mix(tmp_path, _mix(deps))
        assert rows == [(name, "", "prod", UNRECORDED) for name in "abc"]
        assert gaps == {_gap(_NOT_AN_ARGUMENT)}

    def test_hex_name_as_a_string(self, tmp_path):
        (tmp_path / "mix.exs").write_text(_mix('[{:lib, "~> 1.0", hex: "lib_fork"}]'))
        deps, _ = discover_mix_exs_dependencies(tmp_path)
        assert [(d.name, d.registry_name) for d in deps] == [("lib", "lib_fork")]


class TestElixirCommentsAndLiterals:
    @pytest.mark.parametrize(
        "code",
        [
            pytest.param('# deps: [{:no, "1"}] do', id="comment"),
            pytest.param(r'@name "for 19\" racks"', id="escaped-quote"),
            pytest.param('@doc "#{if x do "]" end} [ do"', id="interpolation"),
            pytest.param("@doc '\"'", id="charlist"),
            pytest.param('@doc """\ndeps: [{:no, "1"}] do "\n"""', id="heredoc"),
            pytest.param('@doc ~S"""\n"[ do\n"""', id="sigil-heredoc"),
            pytest.param("@doc '''\n\"[ do\n'''", id="charlist-heredoc"),
            pytest.param(r'@doc ~s(["{) <> ~S(\d)', id="sigils"),
            pytest.param('@doc ~r/["{]/iu', id="regex"),
            pytest.param(r'@doc [?", ?[, ?\s]', id="characters"),
            pytest.param("@doc [do: 1, end: 2, x: :do, y: :end]", id="keywords-as-names"),
            pytest.param("@doc <<1::8>> <> %{a: fn x -> x end}", id="brackets"),
            pytest.param("@doc 1 <<< 2 >>> 3", id="operators-like-brackets"),
            pytest.param("def a?, do: 1.5; def b!, do: a? != 2", id="one-line"),
            pytest.param("@doc x and\n  y\n  or z", id="operator-names"),
            pytest.param("@doc \\\n  1", id="line-continuation"),
        ],
    )
    def test_code_around_the_dependencies(self, tmp_path, code):
        text = _mix("deps()", f'{code}\ndefp deps, do: [{{:a, "1"}}, {{:b, "2"}}]\n')
        rows, gaps = _read_mix(tmp_path, text)
        assert (_names(rows), gaps) == (["a", "b"], set())

    def test_comment_in_the_list(self, tmp_path):
        deps = """[
          {:a, "1"},   # see the "notes"
          # {:no, "1"},
          {:b, "2", # only: :prod,
           only: :dev}
        ]"""
        rows, gaps = _read_mix(tmp_path, _mix(deps))
        assert (rows, gaps) == ([("a", "1", "prod", ""), ("b", "2", "dev", "")], set())

    @pytest.mark.parametrize("literal", ['"never closed', '"""\nnever closed', "~s(never closed"])
    def test_literal_that_does_not_end_is_a_gap(self, tmp_path, literal):
        rows, gaps = _read_mix(tmp_path, _mix("deps()", f"@doc {literal}\ndefp deps, do: [a: '1']"))
        assert (_names(rows), gaps) == (["a"], {_gap(UNENDED)})

    def test_block_that_does_not_end_is_a_gap(self, tmp_path):
        functions = 'defp other do\n  if x do\nend\ndefp deps, do: [{:a, "1"}]'
        rows, gaps = _read_mix(tmp_path, _mix("deps()", functions))
        assert (_names(rows), gaps) == (["a"], {_gap(UNPAIRED)})


class TestMixInputThatTookForever:
    """Text that was gone over again for each place where a ``deps`` could start.

    Each input is long enough that code that starts over for every character
    of it, or for every token, does not come to an end.
    """

    _LONG = 300_000
    _MANY = 20_000

    @pytest.mark.parametrize(
        "text",
        [
            "defp deps" * _LONG,
            "defp deps" + " " * _LONG + "x",
            "def d(" * _MANY,
            "def d do\n" * _MANY,
            '"' * (_LONG + 1),
            '"""\n' * _LONG,
            '"#{' * _LONG,
            "~s(" * _LONG,
            "def deps, do: " + "[" * _MANY + "]" * _MANY,
            "def deps, do: " + "[{:a, " * _MANY,
            "def deps, do: " + "[] ++ " * _MANY,
            "def deps, do: " + "if x do " * _MANY + "end " * _MANY,
            "def deps, do: " + "f([" * _MANY + "])" * _MANY,
            "def a, do: []\ndef deps, do: " + "a([" * _MANY + "])" * _MANY,
            "app: licenses: " * _MANY,
            "def project, do: f(" + "deps: " * _MANY + "1)",
            "def project, do: " + "f(deps: " * _MANY + ")" * _MANY,
            "def deps, do: " + "case x do y -> " * _MANY + "end " * _MANY,
            "def deps do case x do " + "y -> " * _MANY + "end end",
            "def deps, do: " + "a = b -> " * _MANY,
            "def deps, do: " * _MANY,
            "def deps do\n" * _MANY,
            "def deps do\n" + "deps = case x do\n y -> " * _MANY + "end\n" * _MANY,
            f'@p Path.join(__DIR__, "{"x" * _LONG}")\ndef deps, do: ['
            + "{:a, path: @p}, " * _MANY
            + "]",
            "def deps, do: [{:a, path: " + "Path.join(" * _MANY,
        ],
        ids=lambda text: text[:24].replace(" ", "_"),
    )
    def test_reading_ends(self, tmp_path, text):
        (tmp_path / "mix.exs").write_text(text, encoding="utf-8")
        discover_all_dependencies(tmp_path)
        detect_project_license(tmp_path)


class TestCollectDevDirectNames:
    def test_prod_outranks_dev(self):
        from licenseal.models import Dependency

        deps = [
            Dependency(
                name="x", version_constraint="", ecosystem=Ecosystem.HEX, group=DependencyGroup.PROD
            ),
            Dependency(
                name="x", version_constraint="", ecosystem=Ecosystem.HEX, group=DependencyGroup.DEV
            ),
            Dependency(
                name="credo",
                version_constraint="",
                ecosystem=Ecosystem.HEX,
                group=DependencyGroup.DEV,
            ),
        ]
        assert collect_dev_direct_names(deps) == {"credo"}

    def test_non_hex_deps_ignored(self):
        from licenseal.models import Dependency

        deps = [
            Dependency(
                name="rubocop",
                version_constraint="",
                ecosystem=Ecosystem.RUBY,
                group=DependencyGroup.DEV,
            ),
        ]
        assert collect_dev_direct_names(deps) == set()


class TestDetectProjectLicenseMixExs:
    def test_simple_array_or_joined(self):
        assert (
            detect_project_license_mix_exs(_FIXTURES / "simple" / "mix.exs") == "MIT OR Apache-2.0"
        )

    def test_single_license(self, tmp_path):
        (tmp_path / "mix.exs").write_text(
            'defmodule X do\n  defp package, do: [licenses: ["MIT"]]\nend\n'
        )
        assert detect_project_license_mix_exs(tmp_path / "mix.exs") == "MIT"

    def test_no_license_returns_empty(self, tmp_path):
        (tmp_path / "mix.exs").write_text("defmodule X do\n  def project, do: []\nend\n")
        assert detect_project_license_mix_exs(tmp_path / "mix.exs") == ""

    @pytest.mark.parametrize(
        ("code", "license_id"),
        [
            ('# licenses: ["GPL-3.0-only"]\npackage: [licenses: ["MIT"]]', "MIT"),
            ('description: "licenses: [\\"no\\"]", licenses: ["MIT"]', "MIT"),
            ('licenses: ["MIT", # ["\n "Apache-2.0"]', "MIT OR Apache-2.0"),
            ("licenses: ~w(MIT Apache-2.0)", "MIT OR Apache-2.0"),
            ('@licenses ["MIT"]\ndef package, do: [licenses: @licenses, x: 1]', "MIT"),
            # A license that is not in the file is not left out in silence.
            ('licenses: ["MIT", other()]', ""),
            ('licenses: ["MIT"] ++ others', ""),
            ("licenses: licenses()", ""),
            ("licenses:", ""),
        ],
    )
    def test_spellings(self, tmp_path, code, license_id):
        (tmp_path / "mix.exs").write_text(code, encoding="utf-8")
        assert detect_project_license_mix_exs(tmp_path / "mix.exs") == license_id

    def test_empty_license_array_skipped(self, tmp_path):
        (tmp_path / "mix.exs").write_text(
            "defmodule X do\n  defp package, do: [licenses: []]\nend\n"
        )
        assert detect_project_license_mix_exs(tmp_path / "mix.exs") == ""

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "mix.exs").write_text(
            'defmodule X do\n  defp package, do: [licenses: ["MIT"]]\nend\n'
        )

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        assert detect_project_license_mix_exs(tmp_path / "mix.exs") == ""


class TestWorkspaceMixNames:
    def test_umbrella_collects_app_names(self):
        names = workspace_mix_names(_FIXTURES / "umbrella")
        assert "core" in names
        assert "web" in names

    def test_single_project_collects_own_app(self):
        assert "simple" in workspace_mix_names(_FIXTURES / "simple")

    @pytest.mark.parametrize(
        ("code", "names"),
        [
            ("app: @app\n@app :lib", {"lib"}),
            ('deps: [{:a, "1", app: false}], app: :lib', {"lib"}),
            ("# app: :no\napp: :lib", {"lib"}),
            ("app: name", set()),
        ],
    )
    def test_spellings(self, tmp_path, code, names):
        (tmp_path / "mix.exs").write_text(code, encoding="utf-8")
        assert workspace_mix_names(tmp_path) == names

    def test_no_mix_exs_returns_empty(self, tmp_path):
        assert workspace_mix_names(tmp_path) == frozenset()

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "mix.exs").write_text("defmodule X do\n  def project, do: [app: :x]\nend\n")

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        assert workspace_mix_names(tmp_path) == frozenset()


class TestDiscoverRebarConfigDependencies:
    def test_prod_and_dev_split(self):
        deps, filtered = discover_rebar_config_dependencies(_REBAR_FIXTURES / "simple")
        assert filtered == 0
        prod = {d.name for d in deps if d.group == DependencyGroup.PROD}
        dev = {d.name for d in deps if d.group == DependencyGroup.DEV}
        # `renamed` resolves to its {pkg, real_hex_name, ...} target.
        assert prod == {"cowlib", "ranch", "jsx", "real_hex_name"}
        assert dev == {"meck", "proper", "redbug"}

    def test_versions_and_off_registry(self):
        deps, _ = discover_rebar_config_dependencies(_REBAR_FIXTURES / "simple")
        by_name = {d.name: d for d in deps}
        assert by_name["ranch"].version_constraint == "1.8.0"
        assert by_name["cowlib"].version_constraint == ""  # bare atom, latest
        assert by_name["real_hex_name"].version_constraint == "2.0.0"
        assert by_name["jsx"].origin == "git+https://github.com/talentdeficit/jsx.git@v3.1.0"
        assert by_name["jsx"].source == "rebar.config"
        assert {d.name for d in deps if d.origin} == {"jsx"}
        for dep in deps:
            assert dep.ecosystem == Ecosystem.HEX

    def test_only_a_dep_without_a_known_source_is_taken_for_an_app_of_the_tree(self, tmp_path):
        (tmp_path / "rebar.config").write_text(
            '{deps, [{by_version, "1.0.0"}, by_name,\n'
            '  {repository, {git, "https://example.org/repository.git", {tag, "v1"}}},\n'
            '  {elsewhere, {git, os:getenv("URL")}}]}.\n'
        )
        deps, filtered = discover_rebar_config_dependencies(
            tmp_path,
            workspace_names=frozenset({"by_version", "by_name", "repository", "elsewhere"}),
        )
        assert {d.name: d.origin for d in deps} == {
            "by_version": "",
            "by_name": "",
            "repository": "git+https://example.org/repository.git@v1",
        }
        assert filtered == 1

    def test_no_deps_returns_empty(self, tmp_path):
        (tmp_path / "rebar.config").write_text("{erl_opts, [debug_info]}.\n")
        deps, _ = discover_rebar_config_dependencies(tmp_path)
        assert deps == []

    def test_no_profiles_only_prod(self, tmp_path):
        (tmp_path / "rebar.config").write_text('{deps, [{cowlib, "2.0"}]}.\n')
        deps, _ = discover_rebar_config_dependencies(tmp_path)
        assert {d.name for d in deps} == {"cowlib"}
        assert deps[0].group == DependencyGroup.PROD

    def test_profile_without_deps_skipped(self, tmp_path):
        # A test profile with no {deps,...} key, and no dev profile at all.
        (tmp_path / "rebar.config").write_text(
            '{deps, [{cowlib, "2.0"}]}.\n{profiles, [{test, [{erl_opts, [debug_info]}]}]}.\n'
        )
        deps, _ = discover_rebar_config_dependencies(tmp_path)
        assert {d.name for d in deps} == {"cowlib"}

    def test_dep_in_prod_and_test_emits_both_groups(self, tmp_path):
        # Like the Gemfile parser, a dep in both top-level deps and a dev
        # profile is emitted in both groups; the aggregator +
        # collect_dev_direct_names resolve prod-precedence downstream.
        (tmp_path / "rebar.config").write_text(
            '{deps, [{shared, "1.0"}]}.\n{profiles, [{test, [{deps, [{shared, "1.0"}]}]}]}.\n'
        )
        deps, _ = discover_rebar_config_dependencies(tmp_path)
        groups = {d.group for d in deps if d.name == "shared"}
        assert groups == {DependencyGroup.PROD, DependencyGroup.DEV}
        assert "shared" not in collect_dev_direct_names(deps)

    def test_duplicate_across_dev_profiles_deduped(self, tmp_path):
        # Same (name, group) declared in both test and dev profiles → one dep.
        (tmp_path / "rebar.config").write_text(
            '{profiles, [{test, [{deps, [{meck, "1.0"}]}]}, {dev, [{deps, [{meck, "1.0"}]}]}]}.\n'
        )
        deps, _ = discover_all_dependencies(tmp_path)
        meck = [d for d in deps if d.name == "meck"]
        assert len(meck) == 1
        assert meck[0].group == DependencyGroup.DEV

    def test_atomless_entry_in_deps_skipped(self, tmp_path):
        (tmp_path / "rebar.config").write_text('{deps, [{42, "x"}, {real, "1.0"}]}.\n')
        deps, _ = discover_rebar_config_dependencies(tmp_path)
        assert {d.name for d in deps} == {"real"}

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "rebar.config").write_text('{deps, [{cowlib, "2.0"}]}.\n')

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        deps, filtered = discover_rebar_config_dependencies(tmp_path)
        assert deps == []
        assert filtered == 0

    def test_deps_outside_the_test_and_dev_profiles_are_production(self, tmp_path):
        # Only the test and dev profiles are development profiles. A prod
        # profile, and a profile under any other name, ships.
        (tmp_path / "rebar.config").write_text(
            "{erl_opts, [debug_info]}.\n"
            '{deps, [{base_lib, "1.0.0"}]}.\n'
            "{profiles, [\n"
            '    {prod, [{deps, [{release_lib, "2.0.0"}]}, {relx, [{dev_mode, false}]}]},\n'
            '    {bench, [{deps, [{bench_lib, "3.0.0"}]}]},\n'
            '    {test, [{deps, [{test_lib, "4.0.0"}]}]},\n'
            '    {dev, [{deps, [{dev_lib, "5.0.0"}]}]}\n'
            "]}.\n",
            encoding="utf-8",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {(d.name, d.version_constraint, d.group) for d in deps} == {
            ("base_lib", "1.0.0", DependencyGroup.PROD),
            ("release_lib", "2.0.0", DependencyGroup.PROD),
            ("bench_lib", "3.0.0", DependencyGroup.PROD),
            ("test_lib", "4.0.0", DependencyGroup.DEV),
            ("dev_lib", "5.0.0", DependencyGroup.DEV),
        }
        assert {d.source for d in deps} == {"rebar.config"}

    def test_dep_in_a_production_profile_and_the_test_profile_is_production(self, tmp_path):
        (tmp_path / "rebar.config").write_text(
            "{profiles, [\n"
            '    {test, [{deps, [{shared, "1.0.0"}, {test_only, "1.0.0"}]}]},\n'
            '    {prod, [{deps, [{shared, "1.0.0"}]}]}\n'
            "]}.\n",
            encoding="utf-8",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.group for d in deps} == {
            "shared": DependencyGroup.PROD,
            "test_only": DependencyGroup.DEV,
        }
        assert collect_dev_direct_names(deps) == {"test_only"}

    def test_deps_nested_in_another_term_are_not_the_project_deps(self, tmp_path):
        # An overrides entry rewrites one dependency's own configuration. Its
        # deps list is not the project's, wherever the term sits in the file.
        overrides = '{overrides, [{override, patched_app, [{deps, [{forced_lib, "9.0.0"}]}]}]}.\n'
        deps_term = '{deps, [{real_lib, "1.0.0"}, {patched_app, "2.0.0"}]}.\n'
        expected = {("real_lib", "1.0.0"), ("patched_app", "2.0.0")}
        for content in (overrides + deps_term, deps_term + overrides, deps_term):
            (tmp_path / "rebar.config").write_text(content, encoding="utf-8")
            deps, _ = discover_all_dependencies(tmp_path)
            assert {(d.name, d.version_constraint) for d in deps} == expected
            assert all(d.group == DependencyGroup.PROD for d in deps)

    def test_overrides_term_alone_declares_no_dependencies(self, tmp_path):
        (tmp_path / "rebar.config").write_text(
            '{overrides, [{override, patched_app, [{deps, [{forced_lib, "9.0.0"}]}]}]}.\n',
            encoding="utf-8",
        )
        assert discover_all_dependencies(tmp_path)[0] == []

    def test_every_top_level_deps_term_is_read(self, tmp_path):
        (tmp_path / "rebar.config").write_text(
            '{deps, [{first, "1.0.0"}]}.\n{plugins, [a_plugin]}.\n{deps, [{second, "2.0.0"}]}.\n',
            encoding="utf-8",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name for d in deps} == {"first", "second"}

    def test_terms_of_another_shape_are_skipped(self, tmp_path):
        # A deps or profiles value that is not a list, a profile entry that is
        # not a {Name, Options} pair, and a term that is not a pair at all.
        (tmp_path / "rebar.config").write_text(
            "{deps, undefined}.\n"
            "{minimum_otp_vsn}.\n"
            "{profiles, undefined}.\n"
            '{profiles, [docs, {lint}, {test, undefined}, {prod, [{deps, [{kept, "1.0.0"}]}]}]}.\n',
            encoding="utf-8",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.group) for d in deps] == [("kept", DependencyGroup.PROD)]

    def test_truncated_final_term_keeps_the_complete_terms(self, tmp_path):
        (tmp_path / "rebar.config").write_text(
            '{deps, [{complete, "1.0.0"}]}.\n{profiles, [{prod, [{deps, [{cut_off, "2.0.0"}',
            encoding="utf-8",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["complete"]


class TestRebarConfigScript:
    @pytest.mark.parametrize("config", [None, '{deps, [{a, "1.0.0"}]}.\n'])
    def test_presence_is_a_gap(self, tmp_path, config):
        app = tmp_path / "apps" / "one"
        app.mkdir(parents=True)
        script = app / "rebar.config.script"
        script.write_text('[{deps, [{b, "1.0.0"}]} | CONFIG].\n', encoding="utf-8")
        if config:
            (app / "rebar.config").write_text(config, encoding="utf-8")
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == (["a"] if config else [])
        assert [(d.path, d.reason, d.is_gap) for d in diagnostics] == [
            (script, _gap("a configuration that code computes"), True)
        ]


class TestRebarConfigOwnCode:
    def test_path_source_the_scan_reads_is_not_a_dependency(self, tmp_path):
        for app in ("local_a", "local_b"):
            (tmp_path / "apps" / app).mkdir(parents=True)
        (tmp_path / "rebar.config").write_text(
            "{deps, [\n"
            '    {cowlib, "2.0"},\n'
            '    {local_a, {path, "apps/local_a"}},\n'
            '    {local_b, {path, "apps/local_b"}},\n'
            '    {outside, {path, "../outside"}}\n'
            "]}.\n"
            '{profiles, [{test, [{deps, [{local_a, {path, "apps/local_a"}}]}]}]}.\n',
            encoding="utf-8",
        )
        deps, filtered = discover_rebar_config_dependencies(
            tmp_path, workspace_names=frozenset({"local_a"})
        )
        assert [(d.name, d.origin) for d in deps] == [("cowlib", ""), ("outside", "../outside")]
        # Only the one that is a workspace app counts as a filtered reference,
        # once for each group that declares it.
        assert filtered == 2

    def test_path_is_relative_to_the_file_that_declares_it(self, tmp_path):
        (tmp_path / "shared").mkdir()
        (tmp_path / "apps" / "one").mkdir(parents=True)
        (tmp_path / "apps" / "one" / "rebar.config").write_text(
            '{deps, [{shared, {path, "../../shared"}}, {beyond, {path, "../../../beyond"}}]}.\n',
            encoding="utf-8",
        )
        deps, _ = discover_rebar_config_dependencies(tmp_path)
        assert [(d.name, d.origin, d.source) for d in deps] == [
            ("beyond", "../../../beyond", "apps/one/rebar.config")
        ]


class TestParseRebarDep:
    @staticmethod
    def _parse(entry: str, tmp_path: Path) -> tuple[str, str, str | None]:
        reader = _RebarConfigReader("rebar.config", tmp_path, tmp_path)
        reader.read(f"{{deps, [{entry}]}}.")
        if reader.own:
            return reader.own[0], "", None
        rows = [(d.name, d.version_constraint, d.origin) for d in reader.deps]
        return rows[0] if rows else ("", "", "")

    def test_bare_atom(self, tmp_path):
        assert self._parse("cowlib", tmp_path) == ("cowlib", "", "")

    def test_name_version(self, tmp_path):
        assert self._parse('{ranch, "1.8.0"}', tmp_path) == ("ranch", "1.8.0", "")

    def test_name_version_and_options(self, tmp_path):
        assert self._parse('{ranch, "1.8.0", [raw]}', tmp_path) == ("ranch", "1.8.0", "")

    def test_git_off_registry(self, tmp_path):
        entry = '{jsx, {git, "https://x/y.git", {tag, "v3"}}}'
        assert self._parse(entry, tmp_path) == ("jsx", "", "git+https://x/y.git@v3")

    def test_git_branch_and_bare_forms(self, tmp_path):
        assert self._parse('{a, {git, "https://x/a.git", {branch, "main"}}}', tmp_path)[2] == (
            "git+https://x/a.git@main"
        )
        assert self._parse('{b, { git , "https://x/b.git"}}', tmp_path)[2] == "git+https://x/b.git"

    def test_legacy_form_with_a_version_pattern_before_the_source(self, tmp_path):
        entry = '{c, ".*", {git, "https://x/c.git", {ref, "abc"}}}'
        assert self._parse(entry, tmp_path) == ("c", "", "git+https://x/c.git@abc")
        assert self._parse('{c, ".*", {path, "../c"}, [raw]}', tmp_path) == ("c", "", "../c")

    def test_git_subdir_and_hg(self, tmp_path):
        entry = '{d, {git_subdir, "https://x/mono.git", {tag, "v1"}, "apps/d"}}'
        assert self._parse(entry, tmp_path)[2] == "git+https://x/mono.git@v1"
        assert self._parse('{e, {hg, "https://x/e", {tag, "tip"}}}', tmp_path)[2] == (
            "hg+https://x/e@tip"
        )

    def test_git_source_with_no_literal_url_records_no_source(self, tmp_path):
        assert self._parse("{f, {git, Url, {tag, Tag}}}", tmp_path) == (
            "f",
            "",
            "unrecorded source",
        )

    def test_other_source_with_a_location_keeps_its_name(self, tmp_path):
        entry = '{g, {svn, "https://u:p@svn.example.org/g/trunk"}}'
        assert self._parse(entry, tmp_path) == ("g", "", "svn+https://svn.example.org/g/trunk")

    def test_source_tuple_of_an_unknown_shape_records_no_source(self, tmp_path):
        for source in ("{custom, an_atom}", '{custom, an_atom, "1.0"}', "{}"):
            assert self._parse(f"{{h, {source}}}", tmp_path) == ("h", "", "unrecorded source")

    def test_path_outside_the_scanned_directory(self, tmp_path):
        assert self._parse('{i, {path, "../i"}}', tmp_path) == ("i", "", "../i")
        assert self._parse('{i, { path , "/opt/i"}}', tmp_path) == ("i", "", "/opt/i")

    def test_path_the_scan_reads_is_own_code(self, tmp_path):
        (tmp_path / "apps" / "j").mkdir(parents=True)
        assert self._parse('{j, {path, "apps/j"}}', tmp_path) == ("j", "", None)
        # One the scan does not walk is a dependency.
        assert self._parse('{j, {path, "vendor/j"}}', tmp_path) == ("j", "", "vendor/j")

    def test_path_with_no_literal_directory_records_no_source(self, tmp_path):
        for source in ("{path, Dir}", '{path, ""}'):
            assert self._parse(f"{{k, {source}}}", tmp_path) == ("k", "", "unrecorded source")

    def test_pkg_rename(self, tmp_path):
        assert self._parse('{renamed, {pkg, real_name, "2.0.0"}}', tmp_path) == (
            "real_name",
            "2.0.0",
            "",
        )
        assert self._parse('{renamed, "2.0.0", {pkg, real_name}}', tmp_path) == (
            "real_name",
            "2.0.0",
            "",
        )
        assert self._parse("{renamed, {pkg, real_name}}", tmp_path) == ("real_name", "", "")

    def test_empty_entry(self, tmp_path):
        assert self._parse("", tmp_path) == ("", "", "")

    def test_atomless_braced_entry(self, tmp_path):
        assert self._parse('{42, "x"}', tmp_path) == ("", "", "")

    def test_atomless_bare_entry(self, tmp_path):
        assert self._parse("123", tmp_path) == ("", "", "")


class TestRebarConfigTerms:
    @staticmethod
    def _read(root: Path, text: str) -> tuple[list[tuple[str, str, str, str]], set[str]]:
        """The dependencies of a ``rebar.config`` (name, constraint, group, origin) and its gaps."""
        (root / "rebar.config").write_text(text, encoding="utf-8")
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_rebar_config_dependencies(root)
        assert all(d.is_gap and d.path == root / "rebar.config" for d in diagnostics)
        rows = [(d.name, d.version_constraint, d.group.value, d.origin) for d in deps]
        return rows, {d.reason for d in diagnostics}

    @pytest.mark.parametrize(
        "term",
        [
            pytest.param('%% {deps, [{no, "1"}]}. " \' {', id="comment"),
            pytest.param("{sep, [$%, $x, $\\s, $\\^a]}.", id="percent-character"),
            pytest.param('{quote, [$", $\', ${, $\\"]}.', id="quote-character"),
            pytest.param("{name, 'a \" { %'}.", id="quoted-atom"),
            pytest.param(r'{text, "19\" [ %"}.', id="escaped-quote"),
            pytest.param('{bin, <<"{">>, <<1, 2>>}.', id="binary"),
            pytest.param("{vsn, 1.5, 16#ff, a.b, -1, #{k => v}, Var}.", id="other-tokens"),
            pytest.param("{'deps_dir', \"deps\"}.% end", id="dot-before-a-comment"),
            pytest.param("{shell, [{apps, [a]}]}", id="missing-dot"),
        ],
    )
    def test_terms_before_the_dependencies(self, tmp_path, term):
        rows, gaps = self._read(tmp_path, f'{term}\n{{deps, [{{a, "1.0.0"}}, b]}}.\n')
        assert rows == [("a", "1.0.0", "prod", ""), ("b", "", "prod", "")]
        assert gaps == set()

    @pytest.mark.parametrize(
        ("term", "what"),
        [
            ('{erl_opts, [debug_info, {i, "include"]}.', UNPAIRED),
            ("{erl_opts, [debug_info]]}.", UNPAIRED),
            ("{deps, undefined}.", "a `deps` value that is not a list"),
            ("{profiles, undefined}.", _NOT_A_PROFILE),
            ("{profiles, [{test}]}.", _NOT_A_PROFILE),
            ("{profiles, [{test, undefined}]}.", _NOT_A_PROFILE),
            ('{deps, [{42, "1.0.0"}]}.', "a dependency whose name is not an atom"),
        ],
    )
    def test_what_is_not_read_is_a_gap_and_the_rest_is_read(self, tmp_path, term, what):
        rows, gaps = self._read(tmp_path, f'{term}\n{{deps, [{{a, "1.0.0"}}]}}.\n')
        assert (rows, gaps) == ([("a", "1.0.0", "prod", "")], {_gap(what)})

    def test_literal_that_does_not_end_is_a_gap(self, tmp_path):
        rows, gaps = self._read(tmp_path, '{deps, [a]}.\n{text, "never closed}.\n')
        assert _names(rows) == ["a"]
        assert gaps == {_gap(UNENDED), _gap(UNPAIRED)}

    def test_quoted_atoms(self, tmp_path):
        text = "{deps, [{'a', \"1.0.0\"}, 'b', {c, {pkg, 'c_real', \"2.0.0\"}}]}.\n"
        rows, gaps = self._read(tmp_path, text)
        assert rows == [
            ("a", "1.0.0", "prod", ""),
            ("b", "", "prod", ""),
            ("c_real", "2.0.0", "prod", ""),
        ]
        assert gaps == set()

    @pytest.mark.parametrize(
        "entry",
        [
            *("{a, Vsn}", "{a, {pkg}}", "{a, {pkg, Name}}"),
            *("{a, {git, ?URL}}", '{a, ".*", {git, Url, {tag, "v1"}}}', "{a, {path, Dir}}"),
        ],
    )
    def test_argument_that_is_not_a_literal(self, tmp_path, entry):
        rows, gaps = self._read(tmp_path, f"{{deps, [{entry}]}}.\n")
        assert (rows, gaps) == ([("a", "", "prod", UNRECORDED)], {_gap(_NOT_AN_ARGUMENT)})

    def test_dep_declared_at_two_versions_has_both(self, tmp_path):
        rows, _ = self._read(tmp_path, '{deps, [{a, "1.0.0"}]}.\n{deps, [{a, "2.0.0"}]}.\n')
        assert [version for _, version, *_ in rows] == ["1.0.0", "2.0.0"]


class TestErlangTermsThatTookForever:
    """Text that was gone over again for each entry that could start in it."""

    _LONG = 300_000
    _MANY = 20_000

    @pytest.mark.parametrize(
        "text",
        [
            '{<<"a">>,' * _MANY,
            '{<<"a">>,{pkg,' * _MANY,
            "{deps, [" * _MANY,
            "{" * _MANY + "}" * _MANY,
            '"' * (_LONG + 1),
            "'a\n" * _LONG,
            "{a}. " * _MANY,
            "%" * _LONG,
        ],
        ids=lambda text: text[:16].replace(" ", "_"),
    )
    def test_reading_ends(self, tmp_path, text):
        for name in ("rebar.config", "rebar.lock"):
            (tmp_path / name).write_text(text, encoding="utf-8")
        assert discover_all_dependencies(tmp_path)[0] == []
        lock = tmp_path / "rebar.lock"
        assert parse_rebar_lock(lock) == []


class TestDiscoverErlangMk:
    def test_prod_and_dev_split(self):
        ws = workspace_hex_names(_ERLANG_MK_FIXTURES / "simple")
        deps, filtered = discover_erlang_mk_dependencies(
            _ERLANG_MK_FIXTURES / "simple", workspace_names=ws
        )
        prod = {d.name for d in deps if d.group == DependencyGroup.PROD}
        dev = {d.name for d in deps if d.group == DependencyGroup.DEV}
        # ranch is git (off-registry) but still a prod dep; recon is REL_DEPS;
        # jsx is renamed to its hex package jsx_renamed.
        assert prod == {"cowlib", "ranch", "jsx_renamed", "recon"}
        # The words of both branches of an $(if ...) count.
        assert dev == {"ci.erlang.mk", "meck", "proper", "rebar3"}
        assert filtered == 1  # internal_sibling (a workspace app)

    def test_versions_sources_and_ecosystem(self):
        ws = workspace_hex_names(_ERLANG_MK_FIXTURES / "simple")
        deps, _ = discover_erlang_mk_dependencies(
            _ERLANG_MK_FIXTURES / "simple", workspace_names=ws
        )
        by_name = {d.name: d for d in deps}
        assert by_name["cowlib"].version_constraint == "==2.12.1"
        assert by_name["cowlib"].source == "Makefile"  # registry, manifest path
        assert by_name["ranch"].origin == "git+https://github.com/ninenines/ranch@1.8.1"
        assert by_name["ranch"].source == "Makefile"
        assert by_name["ranch"].version_constraint == ""
        # A plugin of erlang.mk itself, which no dep_ line says the source of.
        assert by_name["ci.erlang.mk"].origin == UNRECORDED
        assert {d.name for d in deps if d.origin} == {"ranch", "ci.erlang.mk"}
        assert by_name["jsx_renamed"].version_constraint == "==3.1.0"
        assert by_name["recon"].version_constraint == ""  # hex-by-name (no dep_ line)
        assert by_name["meck"].version_constraint == ""
        for dep in deps:
            assert dep.ecosystem == Ecosystem.HEX

    def test_local_deps_and_make_tokens_skipped(self):
        deps, _ = discover_erlang_mk_dependencies(
            _ERLANG_MK_FIXTURES / "simple",
            workspace_names=workspace_hex_names(_ERLANG_MK_FIXTURES / "simple"),
        )
        names = {d.name for d in deps}
        assert "crypto" not in names and "ssl" not in names  # LOCAL_DEPS (OTP)
        # The function and its condition are not names.
        assert not any("$" in n or n in ("if", "CI") for n in names)

    def test_non_erlang_mk_makefile_ignored(self, tmp_path):
        (tmp_path / "Makefile").write_text("all:\n\tgcc -o x x.c\nDEPS = fake\n")
        deps, _ = discover_erlang_mk_dependencies(tmp_path)
        assert deps == []

    def test_duplicate_dep_deduped(self, tmp_path):
        (tmp_path / "Makefile").write_text("DEPS = cowlib\nDEPS += cowlib\ninclude erlang.mk\n")
        deps, _ = discover_erlang_mk_dependencies(tmp_path)
        assert sum(1 for d in deps if d.name == "cowlib") == 1

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "Makefile").write_text("DEPS = cowlib\ninclude erlang.mk\n")

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        deps, filtered = discover_erlang_mk_dependencies(tmp_path)
        assert deps == []
        assert filtered == 0


class TestErlangMkSpellings:
    @staticmethod
    def _read(root: Path, text: str) -> tuple[list[tuple[str, str, str, str]], set[str]]:
        """The dependencies of a Makefile (name, constraint, group, origin) and its gaps."""
        makefile = root / "Makefile"
        makefile.write_bytes(f"PROJECT = app\n{text}\ninclude erlang.mk\n".encode())
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_erlang_mk_dependencies(root)
        assert all(d.is_gap and d.path == makefile for d in diagnostics)
        rows = [(d.name, d.version_constraint, d.group.value, d.origin) for d in deps]
        return rows, {d.reason for d in diagnostics}

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param(
                "DEPS = a\nifneq ($(WITH_B),no)\n  DEPS += b\nendif", id="in-a-conditional"
            ),
            pytest.param("DEPS = a\nifdef B\n\tDEPS += b\nendif", id="after-a-tab"),
            pytest.param("all:: app\n\t@echo DEPS = no\n\nDEPS = a b", id="after-a-rule"),
            pytest.param(
                "all: app\nifdef B\n\tDEPS = no\nendif\nDEPS = a b", id="command-in-a-conditional"
            ),
            pytest.param("export DEPS := a\noverride DEPS ::= b", id="modifiers"),
            pytest.param("DEPS ?= a\nDEPS += b", id="operators"),
            pytest.param("MORE = b\nDEPS = a $(MORE)", id="variable"),
            pytest.param(
                "DEPS = a ${MORE}\nMORE = $(B)\nB = b $(MORE)", id="variable-of-variables"
            ),
            pytest.param("DEPS := a\nDEPS := $(DEPS) b", id="own-value"),
            pytest.param("DEPS = $(if $(CI),a,$(if $(B),b))", id="if"),
            pytest.param("DEPS = a \\\n  b # \\\n  no", id="comment-over-a-continuation"),
            pytest.param("# DEPS = no \\\nDEPS = no\nDEPS = a b", id="comment-with-a-continuation"),
            pytest.param("DEPS = a \\\r\n b\r", id="carriage-returns"),
            pytest.param("DEPS = a\nall: DEPS += b", id="for-a-target"),
            pytest.param("all:: private DEPS=a\nci test-%:DEPS := b", id="for-some-targets"),
            pytest.param("DEPS = a\nall: DEPS += b\n\nall: DEPS\n\tX = 1", id="target-and-rule"),
            pytest.param("TITLE = x \\\\\nDEPS = a b", id="escaped-backslash"),
        ],
    )
    def test_dependencies_are_found(self, tmp_path, text):
        rows, gaps = self._read(tmp_path, text)
        assert (_names(rows), gaps) == (["a", "b"], set())

    @pytest.mark.parametrize(
        "value",
        [
            "a $(MORE)",
            "a $(filter-out x,$(ALL))",
            "a $(shell cat deps)",
            "a $(PREFIX)_b",
            "a $(if $(CI),$(MORE))",
            "a $(DEPS_$(TARGET))",
            "a $X",
            "a $(MORE",
            "a b,c",
            "a (KNOWN)",
        ],
    )
    def test_names_that_are_not_in_the_file_are_a_gap(self, tmp_path, value):
        rows, gaps = self._read(tmp_path, f"KNOWN = no\nPREFIX = no\nDEPS = {value}")
        assert (_names(rows), gaps) == (["a"], {_gap(_NOT_IN_MAKEFILE)})

    @pytest.mark.parametrize(
        "text",
        ["DEPS != cat deps", "define DEPS\na\nendef", "all: x\noverride define DEPS =\na\nendef"],
    )
    def test_value_in_another_form_is_a_gap(self, tmp_path, text):
        assert self._read(tmp_path, text) == ([], {_gap(_NOT_IN_MAKEFILE)})

    def test_fetch_line_for_a_target(self, tmp_path):
        text = "DEPS = a\nall: dep_a = git https://example.org/a.git v1"
        rows, gaps = self._read(tmp_path, text)
        assert rows == [("a", "", "prod", "git+https://example.org/a.git@v1")]
        assert gaps == set()

    def test_fetch_line_in_a_conditional_keeps_the_package_off_the_registry(self, tmp_path):
        text = "DEPS = a\nifndef UPSTREAM\n  dep_a = git https://example.org/a.git v1\nendif"
        rows, _ = self._read(tmp_path, text)
        assert rows == [("a", "", "prod", "git+https://example.org/a.git@v1")]

    def test_every_fetch_line_counts(self, tmp_path):
        text = (
            "DEPS = a\nifdef FORK\ndep_a = git https://example.org/a.git v1\n"
            "else\ndep_a = hex 1.0.0\nendif\ndep_a = hex 1.0.0"
        )
        rows, _ = self._read(tmp_path, text)
        assert rows == [
            ("a", "", "prod", "git+https://example.org/a.git@v1"),
            ("a", "==1.0.0", "prod", ""),
        ]

    def test_name_that_no_application_has(self, tmp_path):
        # erlang.mk's own plugins have such names. hex.pm has no package of
        # one, and nothing is asked about it there.
        text = "TEST_DEPS = ci.erlang.mk own.mk\ndep_own.mk = git https://example.org/own.mk main"
        rows, _ = self._read(tmp_path, text)
        assert rows == [
            ("ci.erlang.mk", "", "dev", UNRECORDED),
            ("own.mk", "", "dev", "git+https://example.org/own.mk@main"),
        ]

    @pytest.mark.parametrize(
        ("fetch", "row"),
        [
            ("hex $(A_VSN)", ("a", "==1.2.3", "prod", "")),
            ("git $(BASE)/a.git $(A_VSN)", ("a", "", "prod", "git+https://x.org/a.git@1.2.3")),
            ("git https://x.org/a.git $(NO)", ("a", "", "prod", "git+https://x.org/a.git")),
            ("git $(NO)/a.git v1", ("a", "", "prod", UNRECORDED)),
            ("git ${TWICE}/a.git v1", ("a", "", "prod", UNRECORDED)),
            ("git $(LONG)/a.git v1", ("a", "", "prod", UNRECORDED)),
            ("cp $(NO)/a", ("a", "", "prod", UNRECORDED)),
            ("$(NO) https://x.org/a.git", ("a", "", "prod", UNRECORDED)),
        ],
    )
    def test_variables_in_a_fetch_line(self, tmp_path, fetch, row):
        variables = (
            "A_VSN = 1.2.3\nBASE = https://x.org\nTWICE = x\nTWICE = y\n"
            f"LONG = https://x.org/{'x' * 2_000}\n"
        )
        rows, gaps = self._read(tmp_path, f"{variables}DEPS = a\ndep_a = {fetch}")
        assert (rows, gaps) == ([row], set())

    @pytest.mark.parametrize(
        ("fetch", "origin"), [("hex $(NO)", ""), ("hex 1.0.0 $(NO)", UNRECORDED)]
    )
    def test_hex_version_or_name_that_is_not_in_the_file(self, tmp_path, fetch, origin):
        rows, gaps = self._read(tmp_path, f"DEPS = a\ndep_a = {fetch}")
        assert [(name, group, source) for name, _, group, source in rows] == [("a", "prod", origin)]
        assert gaps == {
            _gap("a dependency whose version or package name is not in the file"),
        }

    def test_commented_include_is_not_erlang_mk(self, tmp_path):
        (tmp_path / "Makefile").write_text("DEPS = a\n# include erlang.mk\n", encoding="utf-8")
        assert discover_erlang_mk_dependencies(tmp_path) == ([], 0)

    @pytest.mark.parametrize(
        "text",
        [
            "DEPS = " + "$(if x," * 20_000,
            "DEPS = " + "$(" * 20_000 + ")" * 20_000,
            "".join(f"V{n} = $(V{n + 1}) $(V{n + 1})\n" for n in range(5_000)) + "DEPS = $(V0)",
            "DEPS " + " " * 300_000 + "x",
            "DEPS = " + "\\" * 300_000,
            "export " * 100_000,
            "a " * 100_000 + ": DEPS",
            "a:" * 100_000,
        ],
        ids=["if", "nested", "doubling", "spaces", "backslashes", "modifiers", "targets", "colons"],
    )
    def test_reading_ends(self, tmp_path, text):
        rows, _ = self._read(tmp_path, text)
        assert len(rows) <= 1


class TestParseDepDef:
    @staticmethod
    def _parse(value: str, tmp_path: Path):
        return _parse_dep_def(value, tmp_path, tmp_path)

    def test_hex_with_version(self, tmp_path):
        assert self._parse("hex 2.12.1", tmp_path) == (None, "2.12.1", "")

    def test_hex_with_rename(self, tmp_path):
        assert self._parse("hex 3.1.0 realpkg", tmp_path) == ("realpkg", "3.1.0", "")

    def test_hex_no_version(self, tmp_path):
        assert self._parse("hex", tmp_path) == (None, "", "")

    def test_git_off_registry(self, tmp_path):
        assert self._parse("git https://x/y 1.0", tmp_path) == (None, "", "git+https://x/y@1.0")

    def test_git_without_a_commit(self, tmp_path):
        assert self._parse("git https://x/y", tmp_path)[2] == "git+https://x/y"

    def test_git_subfolder_is_a_git_repository(self, tmp_path):
        assert self._parse("git-subfolder https://x/mono v2 apps/y", tmp_path)[2] == (
            "git+https://x/mono@v2"
        )

    def test_other_vcs_keeps_its_name(self, tmp_path):
        assert self._parse("hg https://x/y tip", tmp_path)[2] == "hg+https://x/y@tip"
        assert self._parse("svn https://x/y", tmp_path)[2] == "svn+https://x/y"

    def test_legacy_form_without_a_fetch_method(self, tmp_path):
        assert self._parse("https://x/y 1.0", tmp_path)[2] == "git+https://x/y@1.0"
        assert self._parse("git@example.org:x/y.git 1.0", tmp_path)[2] == (
            "git+example.org:x/y.git@1.0"
        )

    def test_copied_path_outside_the_scanned_directory(self, tmp_path):
        assert self._parse("cp ../elsewhere", tmp_path)[2] == "../elsewhere"
        assert self._parse("ln /opt/elsewhere", tmp_path)[2] == "/opt/elsewhere"

    def test_copied_directory_the_scan_walks_is_own_code(self, tmp_path):
        (tmp_path / "local" / "thing").mkdir(parents=True)
        assert self._parse("cp local/thing", tmp_path) == (None, "", None)
        # One the scan does not walk is a dependency.
        assert self._parse("cp vendor/thing", tmp_path) == (None, "", "vendor/thing")

    def test_method_without_a_source_records_none(self, tmp_path):
        for value in ("", "git", "cp", "git-submodule", "fail unsupported"):
            assert self._parse(value, tmp_path) == (None, "", "unrecorded source"), value


class TestErlangMkOwnCode:
    def test_dep_copied_from_inside_the_tree_is_not_a_dependency(self, tmp_path):
        for app in ("local_a", "local_b"):
            (tmp_path / "apps" / app).mkdir(parents=True)
        (tmp_path / "Makefile").write_text(
            "DEPS = cowlib local_a local_b\n"
            "dep_local_a = cp apps/local_a\n"
            "dep_local_b = ln apps/local_b\n"
            "include erlang.mk\n"
        )
        deps, filtered = discover_erlang_mk_dependencies(
            tmp_path, workspace_names=frozenset({"local_a"})
        )
        assert [d.name for d in deps] == ["cowlib"]
        # Only the one that is a workspace app counts as a filtered reference.
        assert filtered == 1

    def test_dep_line_that_names_a_source_outranks_an_app_of_the_tree(self, tmp_path):
        (tmp_path / "Makefile").write_text(
            "DEPS = by_name published renamed repository monorepo\n"
            "dep_published = hex 1.0.0\n"
            "dep_renamed = hex 1.0.0 published_name\n"
            "dep_repository = git https://example.org/repository.git v1\n"
            "dep_monorepo = git_monorepo monorepo main\n"
            "include erlang.mk\n"
        )
        names = frozenset({"by_name", "published", "renamed", "repository", "monorepo"})
        deps, filtered = discover_erlang_mk_dependencies(tmp_path, workspace_names=names)
        assert {d.name: (d.version_constraint, d.origin) for d in deps} == {
            "published": ("==1.0.0", ""),
            "published_name": ("==1.0.0", ""),
            "repository": ("", "git+https://example.org/repository.git@v1"),
        }
        assert filtered == 2


class TestWorkspaceErlangMkProjectNames:
    def test_collects_project_names(self):
        names = workspace_erlang_mk_project_names(_ERLANG_MK_FIXTURES / "simple")
        assert names == frozenset({"myapp", "internal_sibling"})

    def test_workspace_hex_names_union(self):
        # No mix.exs in this tree, so the union equals the erlang.mk PROJECTs.
        assert workspace_hex_names(_ERLANG_MK_FIXTURES / "simple") == frozenset(
            {"myapp", "internal_sibling"}
        )

    def test_non_erlang_mk_makefile_skipped(self, tmp_path):
        (tmp_path / "Makefile").write_text("PROJECT = generic\nall:\n\tgcc\n")
        assert workspace_erlang_mk_project_names(tmp_path) == frozenset()

    def test_project_after_other_lines(self, tmp_path):
        # PROJECT not on the first line — earlier non-matching lines are skipped.
        (tmp_path / "Makefile").write_text("DEPS = cowlib\nPROJECT = late_app\ninclude erlang.mk\n")
        assert workspace_erlang_mk_project_names(tmp_path) == frozenset({"late_app"})

    def test_erlang_mk_without_project(self, tmp_path):
        # An erlang.mk Makefile with no PROJECT line contributes nothing.
        (tmp_path / "Makefile").write_text("DEPS = cowlib\ninclude erlang.mk\n")
        assert workspace_erlang_mk_project_names(tmp_path) == frozenset()

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "Makefile").write_text("PROJECT = x\ninclude erlang.mk\n")

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        assert workspace_erlang_mk_project_names(tmp_path) == frozenset()


class TestErlangMkLogicalLines:
    def test_continuation_joined(self):
        # Spacing is collapsed downstream by split(); assert tokens, not exact spaces.
        lines = _logical_lines("DEPS = a \\\n b\nFOO = x\n")
        assert lines[0].split() == ["DEPS", "=", "a", "b"]
        assert lines[1] == "FOO = x"

    def test_comment_stripped(self):
        assert _logical_lines("DEPS = a # comment\nFOO = \\# x") == ["DEPS = a ", "FOO = \\# x"]

    def test_trailing_backslash_flushed_at_eof(self):
        # A continuation with no following line flushes the pending buffer.
        assert "a" in _logical_lines("X = a \\")[0]
