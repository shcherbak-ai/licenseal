"""Tests for the mix.lock parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.hex._erlang import read_terms
from licenseal.discovery.hex.mix_lock import find_mix_lockfiles, parse_mix_lock
from licenseal.discovery.hex.rebar_lock import (
    _parse_lock_entry,
    find_rebar_lockfiles,
    parse_rebar_lock,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem

_FIXTURES = Path(__file__).parent / "fixtures" / "mix"
_REBAR_FIXTURES = Path(__file__).parent / "fixtures" / "rebar"


def _direct_names() -> set[str]:
    """Direct dep names declared in the simple fixture's mix.exs."""
    return {"phoenix", "ecto_sql", "jason", "credo", "ex_doc", "my_fork", "vendored"}


def _dev_direct_names() -> set[str]:
    return {"credo", "ex_doc"}


class TestFindMixLockfiles:
    def test_finds_lock_in_simple_fixture(self):
        locks = find_mix_lockfiles(_FIXTURES / "simple")
        assert len(locks) == 1
        assert locks[0].name == "mix.lock"

    def test_empty_when_absent(self, tmp_path):
        assert find_mix_lockfiles(tmp_path) == []


class TestMixLockWithANameTwice:
    def test_each_version_and_each_source_is_a_row(self, tmp_path):
        (tmp_path / "mix.lock").write_text(
            "%{\n"
            '  "a": {:hex, :a, "1.0.0", "h", [:mix], [{:b, "~> 1.0", []}], "hexpm", "h"},\n'
            '  "a": {:hex, :a, "2.0.0", "h", [:mix], [{:c, "~> 1.0", []}], "hexpm", "h"},\n'
            '  "a": {:hex, :a, "2.0.0", "h", [:mix], [], "hexpm", "h"},\n'
            '  "a": {:git, "https://git.example.org/team/a.git", "abc", []},\n'
            '  "b": {:hex, :b, "1.0.0", "h", [:mix], [], "hexpm", "h"},\n'
            '  "c": {:hex, :c, "1.0.0", "h", [:mix], [], "hexpm", "h"},\n'
            "}\n"
        )
        deps = parse_mix_lock(
            tmp_path / "mix.lock", direct_names={"a"}, dev_direct_names=set(), include_dev=False
        )
        assert [(d.name, d.version_constraint, d.origin, d.direct_ancestors) for d in deps] == [
            ("a", "==1.0.0", "", ()),
            ("a", "==2.0.0", "", ()),
            ("a", "", "git+https://git.example.org/team/a.git@abc", ()),
            ("b", "==1.0.0", "", ("a",)),
            ("c", "==1.0.0", "", ("a",)),
        ]


class TestMixLockLineThatTookForever:
    @pytest.mark.parametrize(
        ("body", "names"),
        [
            ("{}" + " " * 300_000 + "x", ["b"]),
            ("{" * 100_000 + "}" * 100_000, ["b"]),
            ('{:hex, :a, "1.0.0", ' + "[" * 100_000 + "]" * 100_000 + "}", ["a", "b"]),
            # Brackets that close nothing, and a string that does not end.
            ("{}" + " }" * 300_000 + "x", []),
            ('{"' + " }" * 300_000, []),
        ],
        ids=["blanks", "tuples", "lists", "closed-twice", "open-string"],
    )
    def test_reading_ends(self, tmp_path, body, names):
        (tmp_path / "mix.lock").write_text(
            f'%{{\n  "a": {body},\n  "b": {{:hex, :b, "1.0.0"}},\n}}\n'
        )
        deps = parse_mix_lock(
            tmp_path / "mix.lock", direct_names=set(), dev_direct_names=set(), include_dev=False
        )
        assert [d.name for d in deps] == names


def _lock_without_the_fork(tmp_path: Path) -> Path:
    """The simple fixture's mix.lock without its git entry, which lists no requirements."""
    lines = (_FIXTURES / "simple" / "mix.lock").read_text().splitlines(keepends=True)
    path = tmp_path / "mix.lock"
    path.write_text("".join(line for line in lines if ":git" not in line))
    return path


class TestParseMixLock:
    def test_prod_specs_no_dev_excluded(self, tmp_path):
        deps = parse_mix_lock(
            _lock_without_the_fork(tmp_path),
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=False,
        )
        names = {d.name for d in deps}
        assert {
            "phoenix",
            "phoenix_pubsub",
            "plug",
            "plug_crypto",
            "ecto_sql",
            "ecto",
            "decimal",
            "jason",
        } <= names
        # DEV-only chains dropped.
        assert "credo" not in names
        assert "ex_doc" not in names
        assert "bunt" not in names  # transitive of dev-only credo

    def test_dev_included_when_flag_set(self, tmp_path):
        deps = parse_mix_lock(
            _lock_without_the_fork(tmp_path),
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=True,
        )
        dev_names = {d.name for d in deps if d.group == DependencyGroup.DEV}
        assert "credo" in dev_names
        assert "ex_doc" in dev_names
        assert "bunt" in dev_names  # transitive of dev root credo

    def test_prod_outranks_dev_for_shared_transitive(self):
        # jason is both a prod direct dep AND a dep of dev-only credo;
        # prod wins.
        deps = parse_mix_lock(
            _FIXTURES / "simple" / "mix.lock",
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=True,
        )
        jason = next(d for d in deps if d.name == "jason")
        assert jason.group == DependencyGroup.PROD

    def test_pinned_versions(self):
        deps = parse_mix_lock(
            _FIXTURES / "simple" / "mix.lock",
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=True,
        )
        by_name = {d.name: d.version_constraint for d in deps}
        assert by_name["phoenix"] == "==1.7.10"
        assert by_name["decimal"] == "==2.1.1"

    def test_direct_vs_transitive_depth(self):
        deps = parse_mix_lock(
            _FIXTURES / "simple" / "mix.lock",
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        assert by_name["phoenix"].depth == 0
        assert by_name["plug"].depth == 1  # transitive of phoenix

    def test_direct_ancestors_attributed(self):
        deps = parse_mix_lock(
            _FIXTURES / "simple" / "mix.lock",
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=True,
        )
        by_name = {d.name: d for d in deps}
        # plug_crypto is reached only via plug ← phoenix.
        assert "phoenix" in by_name["plug_crypto"].direct_ancestors
        # decimal via ecto ← ecto_sql.
        assert "ecto_sql" in by_name["decimal"].direct_ancestors
        # direct deps carry no ancestors.
        assert by_name["phoenix"].direct_ancestors == ()

    def test_git_spec_carries_repository_and_locked_commit(self):
        deps = parse_mix_lock(
            _FIXTURES / "simple" / "mix.lock",
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=True,
        )
        my_fork = next(d for d in deps if d.name == "my_fork")
        assert my_fork.origin == "git+https://github.com/me/my_fork.git@abcdef1234567890"
        assert my_fork.source == ""
        assert my_fork.version_constraint == ""
        assert my_fork.depth == 0  # declared direct
        assert all(d.origin == "" for d in deps if d.name != "my_fork")

    def test_path_entry_outside_the_scanned_directory_is_a_row(self, tmp_path):
        project = tmp_path / "project"
        (project / "apps" / "own").mkdir(parents=True)
        (project / "mix.lock").write_text(
            '%{\n  "elsewhere": {:path, "../elsewhere"},\n  "own": {:path, "apps/own"},\n}\n'
        )
        deps = parse_mix_lock(
            project / "mix.lock", direct_names=set(), dev_direct_names=set(), include_dev=True
        )
        # ``apps/own`` is a directory the scan walks: the project's own code.
        assert [(d.name, d.origin) for d in deps] == [("elsewhere", "../elsewhere")]

    def test_ecosystem_stamped_as_hex(self):
        deps = parse_mix_lock(
            _FIXTURES / "simple" / "mix.lock",
            direct_names=_direct_names(),
            dev_direct_names=_dev_direct_names(),
            include_dev=True,
        )
        assert all(d.ecosystem == Ecosystem.HEX for d in deps)

    def test_renamed_dep_carries_hex_registry_name(self, tmp_path):
        # `{:my_dep, "~> 1.0", hex: :real_pkg}` in mix.exs → lock key "my_dep"
        # (the local app name), but the tuple's 2nd element is the real hex.pm
        # package name. The dep keeps the app name (graph/display) and carries
        # the hex name as registry_name so resolution targets it instead of
        # 404ing on the alias and surfacing UNKNOWN.
        (tmp_path / "mix.lock").write_text(
            '%{\n  "my_dep": {:hex, :real_pkg, "1.0.0", "h", [:mix], [], "hexpm", "h2"},\n}\n'
        )
        deps = parse_mix_lock(
            tmp_path / "mix.lock",
            direct_names={"my_dep"},
            dev_direct_names=set(),
            include_dev=True,
        )
        assert len(deps) == 1
        assert deps[0].name == "my_dep"  # graph key + display = the app name
        assert deps[0].registry_name == "real_pkg"  # resolution target
        assert deps[0].effective_registry_name == "real_pkg"
        assert deps[0].depth == 0
        assert deps[0].version_constraint == "==1.0.0"

    def test_non_renamed_dep_has_empty_registry_name(self, tmp_path):
        # When the hex package name equals the lock key (the common case),
        # registry_name stays empty — byte-identical to pre-fix output.
        (tmp_path / "mix.lock").write_text(
            '%{\n  "jason": {:hex, :jason, "1.4.1", "h", [:mix], [], "hexpm", "h2"},\n}\n'
        )
        deps = parse_mix_lock(
            tmp_path / "mix.lock",
            direct_names={"jason"},
            dev_direct_names=set(),
            include_dev=True,
        )
        assert [d.name for d in deps] == ["jason"]
        assert deps[0].registry_name == ""
        assert deps[0].effective_registry_name == "jason"

    def test_unreadable_lockfile_returns_empty(self, tmp_path):
        path = tmp_path / "mix.lock"
        path.mkdir()  # OSError on read_text
        assert (
            parse_mix_lock(path, direct_names=set(), dev_direct_names=set(), include_dev=False)
            == []
        )

    def test_empty_lockfile_returns_empty(self, tmp_path):
        path = tmp_path / "mix.lock"
        path.write_text("%{}\n")
        assert (
            parse_mix_lock(path, direct_names=set(), dev_direct_names=set(), include_dev=False)
            == []
        )

    def test_orphan_transitive_defaults_to_prod(self, tmp_path):
        # An entry reachable from no root (empty direct_names) → PROD.
        (tmp_path / "mix.lock").write_text(
            '%{\n  "orphan" => {:hex, :orphan, "1.0.0", "h", [:mix], [], "hexpm", "h2"},\n}\n'
        )
        deps = parse_mix_lock(
            tmp_path / "mix.lock",
            direct_names=set(),
            dev_direct_names=set(),
            include_dev=False,
        )
        assert deps[0].name == "orphan"
        assert deps[0].group == DependencyGroup.PROD
        assert deps[0].depth == 1  # not in direct_names

    def test_dev_root_with_no_edges(self, tmp_path):
        (tmp_path / "mix.lock").write_text(
            '%{\n  "credo" => {:hex, :credo, "1.7.5", "h", [:mix], [], "hexpm", "h2"},\n}\n'
        )
        deps = parse_mix_lock(
            tmp_path / "mix.lock",
            direct_names={"credo"},
            dev_direct_names={"credo"},
            include_dev=True,
        )
        assert deps[0].group == DependencyGroup.DEV

    def test_a_comment_is_no_entry(self, tmp_path):
        (tmp_path / "mix.lock").write_text(
            "%{\n"
            "  # a comment line\n"
            '  "jason" => {:hex, :jason, "1.4.4", "h", [:mix], [], "hexpm", "h2"},\n'
            "}\n"
        )
        deps = parse_mix_lock(
            tmp_path / "mix.lock",
            direct_names={"jason"},
            dev_direct_names=set(),
            include_dev=False,
        )
        assert {d.name for d in deps} == {"jason"}

    def test_both_key_syntaxes_parse(self, tmp_path):
        # `mix deps.get` emits the keyword form ``"name":``; the map-literal
        # ``"name" =>`` form is accepted too. Both must yield the pinned dep.
        tuple_body = '{:hex, :jason, "1.4.4", "h", [:mix], [], "hexpm", "h2"}'
        for sep in (":", " =>"):
            (tmp_path / "mix.lock").write_text(f'%{{\n  "jason"{sep} {tuple_body},\n}}\n')
            deps = parse_mix_lock(
                tmp_path / "mix.lock",
                direct_names={"jason"},
                dev_direct_names=set(),
                include_dev=False,
            )
            assert [(d.name, d.version_constraint) for d in deps] == [("jason", "==1.4.4")]


class TestMixLockEntryWithoutRequirements:
    """``leaf`` is known to be needed by the dev dependency ``tool`` only."""

    _FORK = '{:git, "https://git.example.org/team/fork.git", "abc", []}'

    @staticmethod
    def _groups(root: Path, fork: str, *, dev: set[str], direct: set[str]) -> dict[str, str]:
        """``name: group`` of each row, which ``--no-dev`` must hold for each production one."""
        (root / "mix.lock").write_text(
            "%{\n"
            f'  "fork": {fork},\n'
            '  "leaf": {:hex, :leaf, "1.0.0", "h", [:mix], [], "hexpm", "h"},\n'
            '  "tool": {:hex, :tool, "1.0.0", "h", [:mix], [{:leaf, "~> 1.0", []}], "hexpm", "h"}'
            "\n}\n"
        )
        rows, production = (
            parse_mix_lock(
                root / "mix.lock",
                direct_names=direct,
                dev_direct_names=dev,
                include_dev=include_dev,
                scan_root=root,
            )
            for include_dev in (True, False)
        )
        assert production == [row for row in rows if row.group == DependencyGroup.PROD]
        return {row.name: row.group.value for row in rows}

    @pytest.mark.parametrize(
        "fork",
        [
            _FORK,
            '{:path, "../fork", []}',
            '{:git, "", "abc", []}',
            # Hex wrote no list of requirements in its first lockfiles.
            '{:hex, :fork, "1.0.0"}',
            '{:hex, :fork, "1.0.0", "h", [:mix]}',
        ],
        ids=["git", "path", "git-without-a-url", "hex-version", "hex-build-tools"],
    )
    @pytest.mark.parametrize("direct", [{"tool", "fork"}, {"tool"}], ids=["declared", "orphan"])
    def test_everything_is_production_while_production_needs_it(self, tmp_path, fork, direct):
        assert self._groups(tmp_path, fork, dev={"tool"}, direct=direct) == dict.fromkeys(
            ("fork", "leaf", "tool"), "prod"
        )

    def test_one_that_only_a_dev_dependency_needs_hides_nothing(self, tmp_path):
        names = {"tool", "fork"}
        assert self._groups(tmp_path, self._FORK, dev=names, direct=names) == dict.fromkeys(
            ("fork", "leaf", "tool"), "dev"
        )

    def test_the_requirements_of_a_path_that_the_scan_reads_are_known(self, tmp_path):
        (tmp_path / "fork").mkdir()
        groups = self._groups(tmp_path, '{:path, "fork", []}', dev={"tool"}, direct={"tool"})
        assert groups == {"leaf": "dev", "tool": "dev"}

    def test_an_empty_list_is_a_list(self, tmp_path):
        entry = '{:hex, :fork, "1.0.0", "h", [:mix], [], "hexpm", "h"}'
        groups = self._groups(tmp_path, entry, dev={"tool"}, direct={"tool", "fork"})
        assert groups == {"fork": "prod", "leaf": "dev", "tool": "dev"}


class TestMixLockIsReadAsElixir:
    """A ``mix.lock`` is one map, read whatever its layout is."""

    @staticmethod
    def _parse(tmp_path: Path, text: str) -> tuple[list[Dependency], list[str]]:
        """The rows of a ``mix.lock`` and the reasons of the gaps on it."""
        (tmp_path / "mix.lock").write_text(text, encoding="utf-8", newline="\n")
        with collect_read_diagnostics() as diags:
            deps = parse_mix_lock(
                tmp_path / "mix.lock", direct_names={"a"}, dev_direct_names=set(), include_dev=False
            )
        assert all(diag.is_gap for diag in diags)
        return deps, [diag.reason for diag in diags]

    _A = '"a": {:hex, :a, "1.0.0", "h", [:mix], [{:b, "~> 1.0", [hex: :b]}], "hexpm", "h"}'
    _B = '"b": {:hex, :b, "2.0.0", "h", [:mix], [], "hexpm", "h"}'
    _C = '"c": {:git, "https://git.example.org/team/c.git", "abc", []}'

    @pytest.mark.parametrize(
        "text",
        [
            f"%{{\n  {_A},\n  {_B},\n  {_C},\n}}\n",
            f"%{{{_A},\n  {_B},\n  {_C}}}\n",
            f"%{{{_A}, {_B}, {_C}}}",
            f"%{{{_A}, {_B},\n  {_C}}}\n".replace(", [", ",\n    [").replace("{:", "{\n :"),
            f"# locked\n%{{\n  {_A}, # a, }}\n  {_B}, # {{\n  {_C} # c\n}}\n# end\n",
            f"%{{\n  {_A},\n  {_B},\n  {_C},\n}}\n".replace("\n", "\r\n"),
            f"%{{\n  {_A},\n  {_B},\n  {_C},\n}}\n".replace('": {', '" => {'),
            f"%{{\n  {_A},\n  {_B},\n  {_C},\n}}\n".replace('"a": ', "a: ").replace(
                '"b": ', ":b\n =>\n "
            ),
        ],
        ids=[
            "as-written-today",
            "first-and-last-entry-on-the-line-of-a-brace",
            "one-line",
            "entries-over-several-lines",
            "comments",
            "crlf",
            "arrows",
            "atom-keys",
        ],
    )
    def test_the_layout_does_not_matter(self, tmp_path, text):
        deps, gaps = self._parse(tmp_path, text)
        assert [(d.name, d.version_constraint, d.origin, d.direct_ancestors) for d in deps] == [
            ("a", "==1.0.0", "", ()),
            ("b", "==2.0.0", "", ("a",)),
            ("c", "", "git+https://git.example.org/team/c.git@abc", ()),
        ]
        assert gaps == []

    @pytest.mark.parametrize(
        ("value", "origin"),
        [
            ('{:git, "https://token@example.org/x/y.git"}', "git+https://example.org/x/y.git"),
            # Another SCM keeps its own name.
            ('{:hg, "https://example.org/repo", "tip"}', "hg+https://example.org/repo@tip"),
            ("{:git}", "unrecorded source"),
            ("{:custom, [url: 1]}", "unrecorded source"),
            ("{:path, @dir}", "unrecorded source"),
        ],
    )
    def test_a_tuple_of_another_scm_is_off_registry(self, tmp_path, value, origin):
        deps, gaps = self._parse(tmp_path, f'%{{\n  "x": {value},\n  {self._B},\n}}\n')
        assert [(d.name, d.version_constraint, d.origin) for d in deps] == [
            ("x", "", origin),
            ("b", "==2.0.0", ""),
        ]
        assert gaps == []

    @pytest.mark.parametrize(
        "entry",
        [
            '"x": {:hex, :x}',
            '"x": {:hex}',
            '"x": {:hex, :x, version}',
            '"x": {:hex, "x", "1.0.0"}',
            '"x": {:hex, :x, "1.0.0"} |> pin()',
            '"x": {:hex, :x, "1.#{minor}"}',
            # Mix once wrote a version alone; it is not the location of an SCM.
            '"x": {:package, "1.0.0"}',
            '"x": {}',
            '"x": nil',
            '"x": {"hex", :x, "1.0.0"}',
            '"#{name}": {:hex, :x, "1.0.0"}',
            'key("x") => {:hex, :x, "1.0.0"}',
            "x",
        ],
    )
    def test_an_entry_in_another_form_is_a_gap_and_the_rest_is_read(self, tmp_path, entry):
        deps, gaps = self._parse(tmp_path, f"%{{\n  {entry},\n  {self._B},\n}}\n")
        assert [d.name for d in deps] == ["b"]
        assert gaps == [
            "holds an entry in a form that Mix does not write, which is not read; "
            "dependencies may be missing or incomplete"
        ]

    @pytest.mark.parametrize(
        "text",
        [
            f"%{{\n  {_A},\n  {_B[:30]}",
            f"%{{\n  {_A},\n  {_B}",
            f"%{{\n  {_A},\n  {_B},\n",
            f"%{{\n  {_A},\n  {_B[:25]}\n}}\n",
            f"  {_A},\n  {_B},\n}}\n",
            f"%{{\n  {_A},\n}}\n%{{\n  {_B},\n}}\n",
            f"[{_A}]\n",
            "x\n",
        ],
        ids=[
            "cut-in-an-entry",
            "cut-after-an-entry",
            "cut-before-the-brace",
            "string-not-closed",
            "map-not-opened",
            "two-maps",
            "keyword-list",
            "no-map",
        ],
    )
    def test_a_file_that_is_not_one_whole_map_is_skipped_as_a_gap(self, tmp_path, text):
        assert self._parse(tmp_path, text) == ([], ["is not valid Elixir; skipped"])

    def test_an_edge_that_names_no_package_is_left_out(self, tmp_path):
        text = f"%{{\n  {self._A.replace('[{:b,', '[{}, nil, {Mod}, {:b,')},\n  {self._B},\n}}\n"
        deps, gaps = self._parse(tmp_path, text)
        assert [(d.name, d.direct_ancestors) for d in deps] == [("a", ()), ("b", ("a",))]
        assert gaps == []


class TestFindRebarLockfiles:
    def test_finds_lock_in_simple_fixture(self):
        locks = find_rebar_lockfiles(_REBAR_FIXTURES / "simple")
        assert len(locks) == 1
        assert locks[0].name == "rebar.lock"

    def test_empty_when_absent(self, tmp_path):
        assert find_rebar_lockfiles(tmp_path) == []


class TestParseRebarLock:
    def test_every_entry_is_prod_at_its_level(self):
        # The ``test`` profile of the fixture's rebar.config declares meck.
        # rebar3 locks the default profile only: meck is there for production.
        deps = parse_rebar_lock(_REBAR_FIXTURES / "simple" / "rebar.lock")
        assert [(d.name, d.version_constraint, d.depth) for d in deps] == [
            ("cowlib", "==2.12.1", 0),
            ("meck", "==0.9.2", 0),
            ("telemetry", "==1.2.1", 1),  # 4-tuple pkg with hash
            ("myfork", "", 0),
        ]
        assert {d.group for d in deps} == {DependencyGroup.PROD}
        assert {d.direct_ancestors for d in deps} == {()}
        assert {d.ecosystem for d in deps} == {Ecosystem.HEX}

    def test_git_entry_off_registry(self):
        deps = parse_rebar_lock(_REBAR_FIXTURES / "simple" / "rebar.lock")
        myfork = next(d for d in deps if d.name == "myfork")
        assert myfork.origin == "git+https://github.com/me/myfork.git@abc123"
        assert myfork.source == ""

    def test_unreadable_returns_empty(self, tmp_path):
        path = tmp_path / "rebar.lock"
        path.mkdir()
        assert parse_rebar_lock(path) == []


class TestRebarLockHelpers:
    @staticmethod
    def _parse(elements: list[str], tmp_path: Path):
        (code,) = read_terms("{" + ",".join(elements) + "}")
        return _parse_lock_entry(code, 0, len(code.tokens), tmp_path, tmp_path)

    def test_parse_lock_entry_pkg_three_tuple(self, tmp_path):
        elements = ['<<"cowlib">>', '{pkg,<<"cowlib">>,<<"2.12.1">>}', "0"]
        assert self._parse(elements, tmp_path) == ("cowlib", "2.12.1", 0, "")

    def test_parse_lock_entry_pkg_four_tuple(self, tmp_path):
        elements = ['<<"t">>', '{pkg,<<"t">>,<<"1.0">>,<<"hash">>}', "1"]
        assert self._parse(elements, tmp_path) == ("t", "1.0", 1, "")

    def test_parse_lock_entry_git(self, tmp_path):
        elements = ['<<"jsx">>', '{git,"https://x/y.git",{ref,"abc"}}', "0"]
        assert self._parse(elements, tmp_path) == ("jsx", "", 0, "git+https://x/y.git@abc")

    def test_parse_lock_entry_git_subdir_is_a_git_repository(self, tmp_path):
        elements = ['<<"sub">>', '{git_subdir,"https://x/mono.git",{ref,"abc"},"apps/sub"}', "1"]
        assert self._parse(elements, tmp_path) == ("sub", "", 1, "git+https://x/mono.git@abc")

    def test_parse_lock_entry_other_scm_keeps_its_name(self, tmp_path):
        elements = ['<<"old">>', '{hg,"https://x/old",{ref,"tip"}}', "0"]
        assert self._parse(elements, tmp_path) == ("old", "", 0, "hg+https://x/old@tip")

    def test_parse_lock_entry_without_a_url_records_no_source(self, tmp_path):
        elements = ['<<"odd">>', "{raw,something}", "0"]
        assert self._parse(elements, tmp_path) == ("odd", "", 0, "unrecorded source")

    @pytest.mark.parametrize(
        "elements",
        [
            ['<<"x">>', "{pkg}", "0"],
            ['<<"x">>', '{pkg,<<"x">>}', "0"],
            ['<<"x">>', "{pkg,<<>>,<<>>}", "0"],
            ['<<"x">>', '{pkg,<<"x">>,<<"1.0">>}'],
            ['<<"x">>', '{pkg,<<"x">>,<<"1.0">>}', "zero"],
            ['<<"x">>', '{pkg,<<"x">>,<<"1.0">>}', "-1"],
            ["x", '{pkg,<<"x">>,<<"1.0">>}', "0"],
            ['<<"x">>', '<<"hash">>'],
        ],
        ids=lambda elements: ",".join(elements),
    )
    def test_parse_lock_entry_in_a_form_rebar3_does_not_write(self, tmp_path, elements):
        assert self._parse(elements, tmp_path) is None

    def test_parse_lock_entry_path_outside_the_scanned_directory(self, tmp_path):
        elements = ['<<"near">>', '{path,"../near",{mtime,<<"2024-01-01T00:00:00Z">>}}', "0"]
        assert self._parse(elements, tmp_path) == ("near", "", 0, "../near")

    def test_parse_lock_entry_path_the_scan_reads_is_own_code(self, tmp_path):
        (tmp_path / "apps" / "own").mkdir(parents=True)
        elements = ['<<"own">>', '{path,"apps/own"}', "0"]
        assert self._parse(elements, tmp_path) == ("own", "", 0, None)

    def test_parse_lock_entry_path_without_a_directory_records_no_source(self, tmp_path):
        elements = ['<<"odd">>', "{path,Dir}", "0"]
        assert self._parse(elements, tmp_path) == ("odd", "", 0, "unrecorded source")


class TestRebarLockPathEntries:
    _LOCK = (
        '{"1.2.0",\n'
        '[{<<"cowlib">>,{pkg,<<"cowlib">>,<<"2.12.1">>},0},\n'
        ' {<<"own">>,{path,"apps/own",{mtime,<<"2024-01-01T00:00:00Z">>}},0},\n'
        ' {<<"near">>,{path,"../near",{mtime,<<"2024-01-01T00:00:00Z">>}},0}]}.\n'
    )

    def test_path_entry_the_scan_reads_has_no_row(self, tmp_path):
        project = tmp_path / "project"
        (project / "apps" / "own").mkdir(parents=True)
        (project / "rebar.lock").write_text(self._LOCK, encoding="utf-8")
        deps = parse_rebar_lock(project / "rebar.lock")
        assert [(d.name, d.version_constraint, d.origin) for d in deps] == [
            ("cowlib", "==2.12.1", ""),
            ("near", "", "../near"),
        ]

    def test_path_is_judged_against_the_scanned_directory(self, tmp_path):
        # The lockfile is in a subdirectory: ``../near`` leaves that directory
        # but not the scan, where it is a directory the walk enters.
        project = tmp_path / "project"
        (project / "sub" / "apps" / "own").mkdir(parents=True)
        (project / "near").mkdir()
        lock = project / "sub" / "rebar.lock"
        lock.write_text(self._LOCK, encoding="utf-8")
        alone = parse_rebar_lock(lock)
        assert [d.name for d in alone] == ["cowlib", "near"]
        whole = parse_rebar_lock(lock, scan_root=project)
        assert [d.name for d in whole] == ["cowlib"]
