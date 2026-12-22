"""Tests for Ruby (Gemfile + *.gemspec) discovery."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from licenseal.discovery import ProjectLicense, detect_project_license, discover_all_dependencies
from licenseal.discovery._origin import UNRECORDED
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery._tokens import UNENDED, UNPAIRED
from licenseal.discovery.ruby.gemfile import (
    collect_dev_direct_names,
    discover_gemfile_dependencies,
)
from licenseal.discovery.ruby.gemspec import (
    detect_project_license_gemspec,
    discover_gemspec_dependencies,
    workspace_gemspec_names,
)
from licenseal.models import DependencyGroup, Ecosystem

_FIXTURES = Path(__file__).parent / "fixtures" / "gemfile"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


def _gap(what: str) -> str:
    return f"holds {what}, which is not read; dependencies may be missing or incomplete"


def _gemfile(root: Path, text: str) -> tuple[dict[str, tuple[str, str, str]], set[str]]:
    """Read ``text`` as a Gemfile: ``{gem: (constraint, group, origin)}`` and the gaps."""
    _write(root / "Gemfile", text)
    with collect_read_diagnostics() as diagnostics:
        deps, _ = discover_gemfile_dependencies(root)
    assert all(d.is_gap and d.path == root / "Gemfile" for d in diagnostics)
    rows = {d.name: (d.version_constraint, d.group.value, d.origin) for d in deps}
    assert len(rows) == len(deps)
    return rows, {d.reason for d in diagnostics}


def _gemspec(root: Path, body: str) -> tuple[dict[str, tuple[str, str]], set[str]]:
    """Read a gemspec with ``body``: ``{gem: (constraint, group)}`` and the gaps."""
    text = f"Gem::Specification.new do |s|\n{textwrap.dedent(body)}\nend\n"
    gemspec = _write(root / "acme.gemspec", text)
    with collect_read_diagnostics() as diagnostics:
        deps, _ = discover_gemspec_dependencies(root)
    assert all(d.is_gap and d.path == gemspec for d in diagnostics)
    rows = {d.name: (d.version_constraint, d.group.value) for d in deps}
    return rows, {d.reason for d in diagnostics}


class TestDiscoverGemfileDependencies:
    def test_simple_fixture_extracts_prod_and_dev(self):
        deps, filtered = discover_gemfile_dependencies(_FIXTURES / "simple")
        assert filtered == 0
        names_by_group = {
            DependencyGroup.PROD: {d.name for d in deps if d.group == DependencyGroup.PROD},
            DependencyGroup.DEV: {d.name for d in deps if d.group == DependencyGroup.DEV},
        }
        assert "rails" in names_by_group[DependencyGroup.PROD]
        assert "pg" in names_by_group[DependencyGroup.PROD]
        assert "puma" in names_by_group[DependencyGroup.PROD]
        assert "rspec-rails" in names_by_group[DependencyGroup.DEV]
        assert "factory_bot_rails" in names_by_group[DependencyGroup.DEV]
        assert "rubocop" in names_by_group[DependencyGroup.DEV]
        assert "byebug" in names_by_group[DependencyGroup.DEV]

    def test_version_constraints_preserved(self):
        deps, _ = discover_gemfile_dependencies(_FIXTURES / "simple")
        by_name = {d.name: d.version_constraint for d in deps}
        assert by_name["rails"] == "~> 7.1.0"
        assert by_name["pg"] == ">= 1.5"
        assert by_name["puma"] == ""

    def test_git_and_github_gems_carry_their_origin(self):
        # git: / github: gems are emitted (not skipped) so their group +
        # direct-ness survive; the origin says where each comes from.
        deps, _ = discover_gemfile_dependencies(_FIXTURES / "simple")
        origins = {d.name: d.origin for d in deps if d.origin}
        assert origins == {
            "edge": "git+https://github.com/example/edge.git@main",
            "shorthand": "git+https://github.com/example/shorthand.git",
            # ``path: "vendor/foo"``: nothing scans ``vendor/``, so the gem
            # is a dependency with that path as its origin.
            "vendored": "vendor/foo",
        }

    def test_path_gem_in_a_directory_the_scan_walks_is_not_a_dependency(self, tmp_path):
        (tmp_path / "components" / "own").mkdir(parents=True)
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\ngem "own", path: "components/own"\ngem "rack"\n'
        )
        deps, filtered = discover_gemfile_dependencies(tmp_path)
        assert [d.name for d in deps] == ["rack"]
        assert filtered == 0

    def test_ecosystem_and_source_stamped(self):
        deps, _ = discover_gemfile_dependencies(_FIXTURES / "simple")
        for dep in deps:
            assert dep.ecosystem == Ecosystem.RUBY
            assert dep.source == "Gemfile"

    def test_monorepo_walks_nested_gemfiles(self):
        deps, _ = discover_gemfile_dependencies(_FIXTURES / "monorepo")
        names = {d.name for d in deps}
        assert "rails" in names
        assert "sinatra" in names
        assert "puma" in names
        sources = {d.source for d in deps}
        assert "Gemfile" in sources
        assert any("apps/api/Gemfile" in s for s in sources)

    def test_only_a_path_makes_a_gem_the_projects_own(self, tmp_path):
        # Bundler takes a gem without a source from rubygems.org, whatever
        # gems the tree holds. The one with a path is counted as the
        # project's own.
        (tmp_path / "components" / "by-path").mkdir(parents=True)
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            'gem "by-name"\n'
            'gem "by-path", path: "components/by-path"\n'
            'gem "forked", git: "https://git.example.org/team/forked.git"\n'
            'gem "somewhere", path: File.join(ROOT, "components", "somewhere")\n'
            'gem "elsewhere", path: File.join(ROOT, "elsewhere")\n'
        )
        deps, filtered = discover_gemfile_dependencies(
            tmp_path, workspace_names=frozenset({"by-name", "by-path", "forked", "somewhere"})
        )
        assert {d.name: d.origin for d in deps} == {
            "by-name": "",
            "forked": "git+https://git.example.org/team/forked.git",
            "elsewhere": "unrecorded source",
        }
        # ``somewhere`` has a source that is not read, and is a gem of the tree.
        assert filtered == 2

    def test_comment_stripping(self, tmp_path):
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n# gem "rejected", "1.0"\ngem "kept" # trailing\n'
        )
        deps, _ = discover_gemfile_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert names == {"kept"}

    def test_multiline_continuation(self, tmp_path):
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\ngem "rails",\n  "~> 7.1.0",\n  ">= 7.1.2"\n'
        )
        deps, _ = discover_gemfile_dependencies(tmp_path)
        by_name = {d.name: d.version_constraint for d in deps}
        assert by_name["rails"] == "~> 7.1.0, >= 7.1.2"

    def test_inline_group_kwarg_array_form(self, tmp_path):
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\ngem "rspec", groups: [:development, :test]\n'
        )
        deps, _ = discover_gemfile_dependencies(tmp_path)
        assert deps[0].group == DependencyGroup.DEV

    def test_production_group_classified_as_prod(self, tmp_path):
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\ngroup :production do\n  gem "newrelic_rpm"\nend\n'
        )
        deps, _ = discover_gemfile_dependencies(tmp_path)
        assert deps[0].group == DependencyGroup.PROD

    def test_nested_do_block_inside_group_keeps_group(self, tmp_path):
        # A non-group ``do`` block (platforms) nested inside a group must not
        # pop the group context: gems after the inner block stay DEV.
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            "group :test do\n"
            '  gem "a"\n'
            "  platforms :mri do\n"
            '    gem "b"\n'
            "  end\n"
            '  gem "c"\n'
            "end\n"
            'gem "d"\n'
        )
        deps, _ = discover_gemfile_dependencies(tmp_path)
        by_name = {d.name: d.group for d in deps}
        assert by_name["a"] == DependencyGroup.DEV
        assert by_name["b"] == DependencyGroup.DEV
        assert by_name["c"] == DependencyGroup.DEV  # was PROD before the fix
        assert by_name["d"] == DependencyGroup.PROD  # top-level

    def test_nested_keyword_block_inside_group_keeps_group(self, tmp_path):
        # An ``if`` guard (keyword block, no trailing ``do``) nested in a
        # group — same balance via the leading-keyword opener detection.
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            "group :development do\n"
            '  gem "a"\n'
            '  if RUBY_VERSION >= "3.0"\n'
            '    gem "b"\n'
            "  end\n"
            '  gem "c"\n'
            "end\n"
        )
        deps, _ = discover_gemfile_dependencies(tmp_path)
        by_name = {d.name: d.group for d in deps}
        assert by_name["a"] == DependencyGroup.DEV
        assert by_name["b"] == DependencyGroup.DEV
        assert by_name["c"] == DependencyGroup.DEV

    def test_stray_end_is_recorded_and_the_gems_are_read(self, tmp_path):
        rows, gaps = _gemfile(tmp_path, 'gem "a"\nend\ngem "b"\n')
        assert set(rows) == {"a", "b"}
        assert gaps == {_gap(UNPAIRED)}

    def test_top_level_do_block_gems_are_prod(self, tmp_path):
        # A ``do`` block at top level (no enclosing group) → gems PROD; the
        # block's ``end`` pops nothing (no group frames).
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\nplatforms :mri do\n  gem "a"\nend\ngem "b"\n'
        )
        deps, _ = discover_gemfile_dependencies(tmp_path)
        by_name = {d.name: d.group for d in deps}
        assert by_name["a"] == DependencyGroup.PROD
        assert by_name["b"] == DependencyGroup.PROD

    def test_unreadable_gemfile_skipped(self, tmp_path):
        # Gemfile is a directory — read_text raises OSError. The walker
        # finds it, but the parser drops it silently.
        (tmp_path / "Gemfile").mkdir()
        deps, filtered = discover_gemfile_dependencies(tmp_path)
        # Walker only finds plain files; the directory is invisible to it,
        # so the call returns empty without exercising the OSError branch.
        assert deps == []
        assert filtered == 0

    @pytest.mark.parametrize("name", ['""', '"   "'])
    def test_blank_gem_name_has_no_row_and_is_recorded(self, tmp_path, name):
        rows, gaps = _gemfile(tmp_path, f'gem {name}\ngem "real"\n')
        assert set(rows) == {"real"}
        assert gaps == {_gap("a `gem` call whose name is not a string literal")}

    def test_gem_declared_twice(self, tmp_path):
        # Two lines that ask for the same are one dependency; two that ask
        # for different versions, or name different sources, are two.
        _write(
            tmp_path / "Gemfile",
            """\
            gem "same", "1.0"
            gem "same", "1.0"
            gem "versions"
            gem "versions", "7.0"
            if ENV["EDGE"]
              gem "sources", git: "https://git.example.org/team/sources.git"
            else
              gem "sources", "~> 7.0"
            end
            """,
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.origin) for d in deps] == [
            ("same", "1.0", ""),
            ("versions", "", ""),
            ("versions", "7.0", ""),
            ("sources", "", "git+https://git.example.org/team/sources.git"),
            ("sources", "~> 7.0", ""),
        ]

    def test_own_gem_with_a_released_alternative(self, tmp_path):
        (tmp_path / "engines" / "engine").mkdir(parents=True)
        rows, gaps = _gemfile(
            tmp_path,
            """\
            if ENV["LOCAL"]
              gem "engine", path: "engines/engine"
            else
              gem "engine", "~> 1.0"
            end
            """,
        )
        assert rows == {"engine": ("~> 1.0", "prod", "")}
        assert gaps == set()

    def test_pending_continuation_at_eof(self, tmp_path):
        # File ends mid-continuation (trailing comma, no closing line) —
        # the pending buffer is flushed at end-of-input.
        (tmp_path / "Gemfile").write_text('source "https://rubygems.org"\ngem "rails",\n')
        deps, _ = discover_gemfile_dependencies(tmp_path)
        assert {d.name for d in deps} == {"rails"}

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        # The walker finds the Gemfile but read_text raises an OSError;
        # the loop's except branch swallows it and continues.
        (tmp_path / "Gemfile").write_text('source "https://rubygems.org"\ngem "x"\n')

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        deps, filtered = discover_gemfile_dependencies(tmp_path)
        assert deps == []
        assert filtered == 0


def _gemfile_groups(tmp_path, body: str) -> dict[str, DependencyGroup]:
    """Write ``body`` as the project's Gemfile and return ``{gem: group}``."""
    (tmp_path / "Gemfile").write_text('source "https://rubygems.org"\n' + body, encoding="utf-8")
    deps, _ = discover_all_dependencies(tmp_path)
    return {d.name: d.group for d in deps}


class TestGemfileGroupClassification:
    """A gem is DEV only when it is in at least one group and every one of
    them is ``development`` or ``test``; any other group ships."""

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            ("group :development do", DependencyGroup.DEV),
            ("group :test do", DependencyGroup.DEV),
            ("group :development, :test do", DependencyGroup.DEV),
            ("group(:development, :test) do", DependencyGroup.DEV),
            # Keyword options are not group names.
            ("group :test, optional: true do", DependencyGroup.DEV),
            ("group :development, :test, :optional => true do", DependencyGroup.DEV),
            # Custom groups ship with a deployed bundle.
            ("group :assets do", DependencyGroup.PROD),
            ("group :database do", DependencyGroup.PROD),
            ("group :jobs, optional: true do", DependencyGroup.PROD),
            ("group :docs do", DependencyGroup.PROD),
            ("group :default do", DependencyGroup.PROD),
            ("group :production do", DependencyGroup.PROD),
            ("group :staging do", DependencyGroup.PROD),
            # One non-dev group in the list is enough.
            ("group :production, :test do", DependencyGroup.PROD),
            ("group :development, :staging do", DependencyGroup.PROD),
            ("group :test, :web do", DependencyGroup.PROD),
            # A quoted string names a group like a symbol does.
            ('group "test" do', DependencyGroup.DEV),
            ("group 'development', 'test' do", DependencyGroup.DEV),
            ('group :development, "test" do', DependencyGroup.DEV),
            ('group("development", "test") do', DependencyGroup.DEV),
            ('group "production" do', DependencyGroup.PROD),
            ('group :test, "ci" do', DependencyGroup.PROD),
            # A splatted word list names one group per word, in any bracket
            # delimiter.
            ("group *%w[development test] do", DependencyGroup.DEV),
            ("group(*%i[development test]) do", DependencyGroup.DEV),
            ("group *%i(development test) do", DependencyGroup.DEV),
            ("group(*%w(development test)) do", DependencyGroup.DEV),
            ("group *%w{development test} do", DependencyGroup.DEV),
            ("group *%i<development test> do", DependencyGroup.DEV),
            ("group *%W[development test], optional: true do", DependencyGroup.DEV),
            ("group *%w[development production] do", DependencyGroup.PROD),
            ("group *%i[test], :assets do", DependencyGroup.PROD),
            # A name the parser can't read is never assumed dev.
            ("group :test, EXTRA_GROUP do", DependencyGroup.PROD),
            ("group *DEV_GROUPS do", DependencyGroup.PROD),
            ('group "test" + SUFFIX do', DependencyGroup.PROD),
            # Any delimiter opens a word list, and only its own closes it.
            ("group *%w|development test| do", DependencyGroup.DEV),
            ("group *%w[development test) do", DependencyGroup.PROD),
            # No names at all: Bundler's implicit default group.
            ("group do", DependencyGroup.PROD),
            ("group *%w[] do", DependencyGroup.PROD),
        ],
    )
    def test_block_form(self, tmp_path, header, expected):
        groups = _gemfile_groups(tmp_path, f'{header}\n  gem "in-block"\nend\ngem "after-block"\n')
        assert groups == {"in-block": expected, "after-block": DependencyGroup.PROD}

    @pytest.mark.parametrize(
        ("options", "expected"),
        [
            ("group: :test", DependencyGroup.DEV),
            ("group: :development", DependencyGroup.DEV),
            ("groups: [:development, :test]", DependencyGroup.DEV),
            ("group: [:development, :test]", DependencyGroup.DEV),
            (":group => :test", DependencyGroup.DEV),
            (":groups => [:development, :test]", DependencyGroup.DEV),
            (":groups=>[:test]", DependencyGroup.DEV),
            # Other options on the line are not groups.
            ('"~> 1.0", require: false, group: :test, platforms: :mri', DependencyGroup.DEV),
            (":require => false, :group => :development", DependencyGroup.DEV),
            # Custom and mixed lists ship.
            ("group: :database", DependencyGroup.PROD),
            ("group: :production", DependencyGroup.PROD),
            ("groups: [:production, :test]", DependencyGroup.PROD),
            ("groups: [:development, :assets]", DependencyGroup.PROD),
            (":group => :web", DependencyGroup.PROD),
            (":groups => [:staging, :development]", DependencyGroup.PROD),
            # A quoted string names a group like a symbol does.
            ('group: "test"', DependencyGroup.DEV),
            ("group: 'development'", DependencyGroup.DEV),
            ('groups: ["development", "test"]', DependencyGroup.DEV),
            ('groups: [:development, "test"]', DependencyGroup.DEV),
            ('group: "production"', DependencyGroup.PROD),
            ('groups: [:test, "ci"]', DependencyGroup.PROD),
            # A word list names one group per word, in any bracket delimiter.
            ("groups: %i[development test]", DependencyGroup.DEV),
            ("groups: %w[development test]", DependencyGroup.DEV),
            ("groups: %w(development test)", DependencyGroup.DEV),
            ("groups: %i{development test}", DependencyGroup.DEV),
            ("groups: %w<development test>", DependencyGroup.DEV),
            ("groups: %I[development test]", DependencyGroup.DEV),
            (":groups => %w[development test]", DependencyGroup.DEV),
            ('"~> 1.0", groups: %i[development test], require: false', DependencyGroup.DEV),
            ("groups: %w[development production]", DependencyGroup.PROD),
            ("groups: %i[test assets]", DependencyGroup.PROD),
            # Values the parser can't read are never assumed dev.
            ("groups: []", DependencyGroup.PROD),
            ("groups: %w[]", DependencyGroup.PROD),
            ("groups: %w|development test|", DependencyGroup.DEV),
            ("groups: %w[development test] + EXTRA_GROUPS", DependencyGroup.PROD),
            ("groups: %w[development test].map(&:to_sym)", DependencyGroup.PROD),
            ("groups: [%w[development test]]", DependencyGroup.PROD),
            ('group: "test suite"', DependencyGroup.PROD),
            ("group: BUILD_GROUP", DependencyGroup.PROD),
            # A different option whose name merely ends in "group".
            ("subgroup: :test", DependencyGroup.PROD),
            ("require: false", DependencyGroup.PROD),
        ],
    )
    def test_inline_form(self, tmp_path, options, expected):
        groups = _gemfile_groups(tmp_path, f'gem "inline-gem", {options}\n')
        assert groups == {"inline-gem": expected}

    def test_nested_groups_accumulate(self, tmp_path):
        groups = _gemfile_groups(
            tmp_path,
            "group :development do\n"
            '  gem "dev-only"\n'
            "  group :test do\n"
            '    gem "dev-and-test"\n'
            "  end\n"
            "  group :assets do\n"
            '    gem "dev-and-custom"\n'
            "  end\n"
            '  gem "dev-again"\n'
            "end\n"
            "group :production do\n"
            "  group :test do\n"
            '    gem "prod-and-test"\n'
            "  end\n"
            "end\n",
        )
        assert groups == {
            "dev-only": DependencyGroup.DEV,
            "dev-and-test": DependencyGroup.DEV,
            "dev-and-custom": DependencyGroup.PROD,
            "dev-again": DependencyGroup.DEV,
            "prod-and-test": DependencyGroup.PROD,
        }

    def test_inline_groups_add_to_the_enclosing_block(self, tmp_path):
        groups = _gemfile_groups(
            tmp_path,
            "group :development do\n"
            '  gem "block-dev-inline-test", group: :test\n'
            '  gem "block-dev-inline-custom", group: :database\n'
            '  gem "block-dev-inline-unreadable", groups: BUILD_GROUPS\n'
            "end\n"
            "group :production do\n"
            '  gem "block-prod-inline-test", group: :test\n'
            "end\n",
        )
        assert groups == {
            "block-dev-inline-test": DependencyGroup.DEV,
            "block-dev-inline-custom": DependencyGroup.PROD,
            "block-dev-inline-unreadable": DependencyGroup.PROD,
            "block-prod-inline-test": DependencyGroup.PROD,
        }

    def test_dev_roots_exclude_custom_and_mixed_groups(self, tmp_path):
        # The Gemfile.lock parser propagates DEV from these roots, so a gem in
        # a custom or mixed group must not be among them.
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            'gem "runtime-gem"\n'
            "group :database do\n"
            '  gem "db-adapter"\n'
            "end\n"
            "group :production, :test do\n"
            '  gem "mixed-gem"\n'
            "end\n"
            "group :development, :test do\n"
            '  gem "test-tool"\n'
            "end\n"
            'gem "inline-dev", group: :development\n'
            'gem "inline-custom", groups: [:jobs, :development]\n'
            # Declared dev-only on one line and in a custom group on another:
            # the non-dev declaration wins.
            'gem "twice", group: :test\n'
            'gem "twice", group: :assets\n',
            encoding="utf-8",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert collect_dev_direct_names(deps) == {"test-tool", "inline-dev"}
        assert next(d for d in deps if d.name == "twice").group == DependencyGroup.PROD


class TestCollectDevDirectNames:
    def test_prod_outranks_dev(self):
        # Gem declared in both prod and dev → final classification is prod;
        # not in dev_direct_names.
        from licenseal.models import Dependency

        deps = [
            Dependency(
                name="rails",
                version_constraint="",
                ecosystem=Ecosystem.RUBY,
                group=DependencyGroup.PROD,
            ),
            Dependency(
                name="rails",
                version_constraint="",
                ecosystem=Ecosystem.RUBY,
                group=DependencyGroup.DEV,
            ),
            Dependency(
                name="rspec",
                version_constraint="",
                ecosystem=Ecosystem.RUBY,
                group=DependencyGroup.DEV,
            ),
        ]
        assert collect_dev_direct_names(deps) == {"rspec"}

    def test_non_ruby_deps_ignored(self):
        from licenseal.models import Dependency

        deps = [
            Dependency(
                name="some-npm-dev",
                version_constraint="",
                ecosystem=Ecosystem.NPM,
                group=DependencyGroup.DEV,
            ),
        ]
        assert collect_dev_direct_names(deps) == set()


class TestDiscoverGemspecDependencies:
    def test_gemspec_only_runtime_and_dev(self):
        deps, _ = discover_gemspec_dependencies(_FIXTURES / "gemspec_only")
        names_by_group = {
            DependencyGroup.PROD: {d.name for d in deps if d.group == DependencyGroup.PROD},
            DependencyGroup.DEV: {d.name for d in deps if d.group == DependencyGroup.DEV},
        }
        assert "rack" in names_by_group[DependencyGroup.PROD]
        assert "puma" in names_by_group[DependencyGroup.PROD]
        assert "rspec" in names_by_group[DependencyGroup.DEV]

    def test_workspace_filter_applied(self, tmp_path):
        (tmp_path / "foo.gemspec").write_text(
            "Gem::Specification.new do |s|\n"
            '  s.name = "foo"\n'
            '  s.add_dependency "internal-sibling"\n'
            '  s.add_dependency "external"\n'
            "end\n"
        )
        deps, filtered = discover_gemspec_dependencies(
            tmp_path, workspace_names=frozenset({"internal-sibling"})
        )
        assert {d.name for d in deps} == {"external"}
        assert filtered == 1

    def test_unreadable_gemspec_skipped(self, tmp_path):
        (tmp_path / "a.gemspec").mkdir()
        deps, _ = discover_gemspec_dependencies(tmp_path)
        assert deps == []

    def test_dep_line_with_no_constraints(self, tmp_path):
        (tmp_path / "x.gemspec").write_text(
            'Gem::Specification.new do |s|\n  s.add_dependency "rack"\nend\n'
        )
        deps, _ = discover_gemspec_dependencies(tmp_path)
        assert deps[0].version_constraint == ""

    def test_dependency_added_twice(self, tmp_path):
        # As the gemspecs RubyGems generates do, one call for each API.
        _write(
            tmp_path / "x.gemspec",
            """\
            Gem::Specification.new do |s|
              if s.respond_to? :add_runtime_dependency then
                s.add_runtime_dependency "rack", "1.0"
              else
                s.add_dependency "rack", "1.0"
              end
              s.add_dependency "rack", "2.0" if RUBY_VERSION >= "3"
            end
            """,
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [("rack", "1.0"), ("rack", "2.0")]

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "x.gemspec").write_text(
            'Gem::Specification.new do |s|\n  s.add_dependency "rack"\nend\n'
        )

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        deps, _ = discover_gemspec_dependencies(tmp_path)
        assert deps == []


class TestWorkspaceGemspecNames:
    def test_extracts_spec_name(self, tmp_path):
        (tmp_path / "alpha.gemspec").write_text(
            'Gem::Specification.new do |s|\n  s.name = "alpha-canonical"\nend\n'
        )
        names = workspace_gemspec_names(tmp_path)
        assert "alpha-canonical" in names

    def test_fallback_to_filename_stem(self, tmp_path):
        (tmp_path / "beta.gemspec").write_text(
            "Gem::Specification.new do |s|\n  s.name = SOMECONST\nend\n"
        )
        names = workspace_gemspec_names(tmp_path)
        assert "beta" in names

    def test_unreadable_gemspec_skipped(self, tmp_path):
        (tmp_path / "broken.gemspec").mkdir()
        assert workspace_gemspec_names(tmp_path) == frozenset()

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "a.gemspec").write_text(
            'Gem::Specification.new do |s|\n  s.name = "real"\nend\n'
        )

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        assert workspace_gemspec_names(tmp_path) == frozenset()


class TestDetectProjectLicenseGemspec:
    def test_plural_array_joined(self):
        gemspec = _FIXTURES / "gemspec_only" / "mygem.gemspec"
        assert detect_project_license_gemspec(gemspec) == "MIT OR Apache-2.0"

    def test_singular_string(self, tmp_path):
        (tmp_path / "a.gemspec").write_text(
            'Gem::Specification.new do |s|\n  s.license = "MIT"\nend\n'
        )
        assert detect_project_license_gemspec(tmp_path / "a.gemspec") == "MIT"

    def test_plural_after_singular(self, tmp_path):
        # Both set the same field.
        (tmp_path / "a.gemspec").write_text(
            "Gem::Specification.new do |s|\n"
            '  s.license = "MIT"\n'
            '  s.licenses = ["Apache-2.0"]\n'
            "end\n"
        )
        assert detect_project_license_gemspec(tmp_path / "a.gemspec") == "Apache-2.0"

    def test_non_literal_license_returns_empty(self, tmp_path):
        (tmp_path / "a.gemspec").write_text(
            "Gem::Specification.new do |s|\n  s.license = MY_CONST\nend\n"
        )
        assert detect_project_license_gemspec(tmp_path / "a.gemspec") == ""

    def test_gemspec_that_is_a_directory_is_not_read(self, tmp_path):
        # The walk lists files only, so a directory with a gemspec's name is
        # never handed to the probe.
        (tmp_path / "x.gemspec").mkdir()
        assert detect_project_license(tmp_path) == ProjectLicense()

    def test_multiple_gemspecs_pick_first(self, tmp_path):
        (tmp_path / "a.gemspec").write_text(
            "Gem::Specification.new do |s|\n  s.licenses = []\nend\n"
        )
        (tmp_path / "b.gemspec").write_text(
            'Gem::Specification.new do |s|\n  s.license = "BSD-3-Clause"\nend\n'
        )
        # Plural empty in a.gemspec declares nothing; b.gemspec singular wins.
        assert detect_project_license_gemspec(tmp_path / "a.gemspec") == ""
        assert detect_project_license(tmp_path) == ProjectLicense(
            license="BSD-3-Clause", source="b.gemspec", declared=(("b.gemspec", "BSD-3-Clause"),)
        )

    def test_read_error_swallowed(self, tmp_path, monkeypatch):
        (tmp_path / "a.gemspec").write_text(
            'Gem::Specification.new do |s|\n  s.license = "MIT"\nend\n'
        )

        def _raise(*args, **kwargs):
            raise OSError("simulated")

        monkeypatch.setattr(Path, "open", _raise)
        assert detect_project_license_gemspec(tmp_path / "a.gemspec") == ""


class TestGemspecSpellings:
    """Every way a gemspec writes a string, and the ones that are not read."""

    @pytest.mark.parametrize(
        ("call", "expected"),
        [
            # What RubyGems itself generates.
            ('add_runtime_dependency(%q<gem-a>.freeze, ["~> 1.0"])', "~> 1.0"),
            ('add_dependency(%q<gem-a>, [">= 1.5", "< 3"])', ">= 1.5, < 3"),
            ('add_dependency("gem-a".freeze, "~> 1.0".freeze)', "~> 1.0"),
            ('add_dependency "gem-a", ["~> 1.0".freeze].freeze', "~> 1.0"),
            ("add_dependency 'gem-a', %w[>=1.5 <3]", ">=1.5, <3"),
            ('add_dependency "gem-a", *["~> 1.0"]', "~> 1.0"),
            ('add_dependency "gem-a",\n  "~> 1.0"', "~> 1.0"),
            ('add_dependency "gem-a", # why\n\n  # and more\n  "~> 1.0"', "~> 1.0"),
            ('add_dependency "gem-a", \\\n  "~> 1.0"', "~> 1.0"),
            ('add_dependency(\n  "gem-a",\n  "~> 1.0",\n)', "~> 1.0"),
            ('add_dependency ("gem-a"), "~> 1.0"', "~> 1.0"),
            ('add_dependency "gem-a", "~> 1.0" if RUBY_VERSION > "3"', "~> 1.0"),
            ('add_dependency "gem-a", "~> 1.0"; s.version = "1"', "~> 1.0"),
            ("add_dependency %Q(gem-a), %|~> 1.0|", "~> 1.0"),
            ("add_dependency 'gem-a', []", ""),
        ],
    )
    def test_name_and_constraint(self, tmp_path, call, expected):
        assert _gemspec(tmp_path, f"s.{call}") == ({"gem-a": (expected, "prod")}, set())

    @pytest.mark.parametrize(
        "requirement",
        [
            "Acme::RACK",
            '"~> #{Acme::RACK}"',
            '["~> 1.0", LIMIT].compact',
            '"a" "b"',
            'File.read("RACK_VERSION").strip',
            'File.read(File.expand_path("../VERSION", __FILE__))',
            'ENV["RACK"] || "~> 1.0"',
        ],
    )
    def test_requirement_that_is_not_a_literal(self, tmp_path, requirement):
        rows, gaps = _gemspec(tmp_path, f's.add_dependency "gem-a", {requirement}, "< 9"')
        assert rows == {"gem-a": ("< 9", "prod")}
        assert gaps == {_gap("a version requirement that is not a string literal")}

    @pytest.mark.parametrize(
        "body",
        [
            '%w[a-gem b-gem].each { |name| s.add_dependency name, "~> 1.0" }',
            's.add_dependency "gem-#{suffix}"',
            's.add_dependency ""',
            's.add_dependency "   "',
            "s.add_dependency",
        ],
    )
    def test_name_that_is_not_a_literal(self, tmp_path, body):
        rows, gaps = _gemspec(tmp_path, f'{body}\ns.add_development_dependency "real"')
        assert rows == {"real": ("", "dev")}
        assert gaps == {_gap("a dependency whose name is not a string literal")}

    @pytest.mark.parametrize(
        "statement",
        [
            's.dependencies.concat [Gem::Dependency.new("gem-a", "~> 1.0")]',
            's.dependencies << Gem::Dependency.new("gem-a")',
            "s.dependencies.push(*SHARED)",
            "s.dependencies += SHARED",
            "s.dependencies |= SHARED",
            "s.dependencies = SHARED",
            's.send(:add_dependency, "gem-a")',
            's.public_send "add_development_dependency", "gem-a"',
        ],
    )
    def test_dependency_that_is_added_in_another_way(self, tmp_path, statement):
        rows, gaps = _gemspec(tmp_path, f'{statement}\ns.add_dependency "real"')
        assert rows == {"real": ("", "prod")}
        assert gaps == {_gap("a dependency that no `add_dependency` call adds")}

    def test_dependency_list_that_is_only_looked_at(self, tmp_path):
        body = """
        s.add_dependency "real"
        s.dependencies.each { |dependency| puts dependency }
        puts s.dependencies | [], s.dependencies == [], s.dependencies
        s.send(:validate)
        dependencies = []
        """
        assert _gemspec(tmp_path, body) == ({"real": ("", "prod")}, set())

    def test_own_gem_with_a_computed_version_is_not_a_gap(self, tmp_path):
        # The gems of a multi-gem repository require each other at the
        # version they share, which is a constant. Nothing is missing.
        _write(tmp_path / "core.gemspec", 'Gem::Specification.new { |s| s.name = "acme-core" }\n')
        _write(
            tmp_path / "web.gemspec",
            'Gem::Specification.new { |s| s.add_dependency "acme-core", Acme::VERSION }\n',
        )
        with collect_read_diagnostics() as diagnostics:
            deps, filtered = discover_all_dependencies(tmp_path)
        assert (deps, filtered[Ecosystem.RUBY], diagnostics) == ([], 1, [])

    def test_methods_and_symbols_of_the_same_name_are_not_calls(self, tmp_path):
        rows, gaps = _gemspec(
            tmp_path,
            """
            s.respond_to?(:add_dependency)
            add_dependency "no-receiver"
            s.name = "acme"
            """,
        )
        assert (rows, gaps) == ({}, set())


# Comments and literals that hold what would be a dependency, a license, or a
# name if it were code. Whatever comes after each of them is still read.
_NOT_CODE = {
    "comment": '# s.add_dependency "gone"\n# s.license = "GPL-3.0-only"',
    "trailing comment": 's.version = "1" # s.license = "GPL-3.0-only"',
    "hash sign in a string": "s.summary = 'C# and F#' # s.license = \"GPL-3.0-only\"",
    "line that starts like a marker": "_x = 1\n=begins",
    "block comment": '\n=begin\ns.add_dependency "gone"\ns.license = "GPL-3.0-only"\n=end',
    "string": "s.summary = 's.license = \"GPL-3.0-only\"'",
    "escaped quote": r's.summary = "a 19\" rack: s.license = \"GPL-3.0-only\""',
    "interpolation": 's.summary = "#{names.map { |n| "s.license = \'}\'" }.join("}")} \\#{x}"',
    "single quotes": r"s.summary = 'it\'s \\'",
    "percent literal": 's.summary = %q{it\'s {s.license = "GPL-3.0-only"}}',
    "percent literal with a line of its own": '%(\ns.add_dependency "gone"\n)',
    "heredoc": 's.description = <<~TEXT\n  It\'s\n  s.add_dependency "gone"\n  TEXT',
    "two heredocs": (
        's.description = [<<-A, <<"B"]\n  s.add_dependency "gone"\n  A\n  s.license = "GPL-2.0"\nB'
    ),
    "command": "s.files = `git ls-files \"s.license = 'GPL-3.0-only'\"`.split($\\)",
    "regular expression": 's.files = files.grep(/[\'"#]/i) + files.grep_v(%r{^(test|"spec)/}x)',
    "regular expression without parentheses": 's.files = Dir["*"].grep /[\'"]/',
    "character": 's.summary = [?", ?\'].join(?")',
    "global variable": "s.files = $\".map { |f| f } + [$', $:]",
    "symbol": "s.metadata = { :\"it's\" => 1, :'b' => 2, \"c's\": 3 }",
    "division": 's.version = (10 / 2).to_s + "/" + (9 % 4 / 2).to_s',
    "shift": 's.files << "a" << NAME',
    "after the program": "",
}


class TestRubyCommentsAndLiterals:
    @pytest.mark.parametrize("text", _NOT_CODE.values(), ids=_NOT_CODE)
    def test_gemspec(self, tmp_path, text):
        gemspec = _write(tmp_path / "acme.gemspec", "")
        gemspec.write_text(
            'Gem::Specification.new do |s|\ns.name = "real-name"\ns.license = "MIT"\n'
            f'{text}\ns.add_dependency "kept", "~> 1.0"\nend\n'
            '__END__\ns.license = "GPL-3.0-only"\ns.add_dependency "gone"\n',
            encoding="utf-8",
        )
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_gemspec_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [("kept", "~> 1.0")]
        assert diagnostics == []
        assert detect_project_license_gemspec(gemspec) == "MIT"
        assert workspace_gemspec_names(tmp_path) == {"real-name"}

    @pytest.mark.parametrize("text", _NOT_CODE.values(), ids=_NOT_CODE)
    def test_gemfile(self, tmp_path, text):
        (tmp_path / "Gemfile").write_text(
            f'group :test do\n{text.replace("s.add_dependency", "gem")}\ngem "kept"\nend\n'
            'gem "after"\n__END__\ngem "gone"\n',
            encoding="utf-8",
        )
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_gemfile_dependencies(tmp_path)
        assert [(d.name, d.group.value) for d in deps] == [("kept", "dev"), ("after", "prod")]
        assert diagnostics == []

    @pytest.mark.parametrize(
        ("unended", "after"),
        [
            ('s.summary = "never closed', ["after"]),
            ("s.summary = %q{ {}", ["after"]),
            ("s.summary = \"never closed\ns.authors = 'a', 'b', 'c", ["after"]),
            ("s.description = <<~TEXT", ["after"]),
            ("=begin", []),
        ],
    )
    def test_literal_without_an_end(self, tmp_path, unended, after):
        # Ruby does not load such a file. What comes before the literal and
        # on the lines after it is reported, and the file is a gap.
        _write(
            tmp_path / "acme.gemspec",
            f"s.add_dependency 'before'\n{unended}\ns.add_dependency 'after'\n",
        )
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_gemspec_dependencies(tmp_path)
        assert [d.name for d in deps] == ["before", *after]
        assert [d.reason for d in diagnostics] == [_gap(UNENDED)]


class TestGemspecLicense:
    @pytest.mark.parametrize(
        ("body", "expected"),
        [
            ('s.licenses = ["MIT".freeze]', "MIT"),
            ("s.licenses = ['MIT', \"Apache-2.0\"]", "MIT OR Apache-2.0"),
            ("s.licenses = %w[MIT Ruby]", "MIT OR Ruby"),
            ("s.licenses = [\n  'MIT', # ours\n  'Ruby',\n]", "MIT OR Ruby"),
            ("s.license = %q(MIT)", "MIT"),
            ('s.license     = "MIT".freeze', "MIT"),
            # Both set one field, so the last one counts.
            ('s.licenses = ["GPL-3.0-only"]\ns.license = "MIT"', "MIT"),
            ('# s.license = "MIT"\ns.license = "GPL-3.0-only"', "GPL-3.0-only"),
            # A part that is not read could be the strictest one.
            ('s.licenses = ["MIT", Acme::LICENSE]', ""),
            ('s.license = "MIT #{x}"', ""),
            ("s.licenses = []", ""),
            ("s.licenses = ", ""),
            ('puts s.license if s.license == "MIT"', ""),
        ],
    )
    def test_value(self, tmp_path, body, expected):
        gemspec = _write(tmp_path / "a.gemspec", f"Gem::Specification.new do |s|\n{body}\nend\n")
        assert detect_project_license_gemspec(gemspec) == expected


class TestGemfileSpellings:
    @pytest.mark.parametrize(
        ("line", "expected"),
        [
            ('gem("gem-a", "~> 1.0")', ("~> 1.0", "prod", "")),
            ('gem("gem-a")', ("", "prod", "")),
            ('gem ("gem-a"), "~> 1.0"', ("~> 1.0", "prod", "")),
            ('gem ("gem-a") if RUBY_VERSION > "3"', ("", "prod", "")),
            ('gem(\n  "gem-a",\n  "~> 1.0",\n)', ("~> 1.0", "prod", "")),
            ('gem "gem-a", ["~> 1.0", ">= 1.2"]', ("~> 1.0, >= 1.2", "prod", "")),
            ('gem %q<gem-a>.freeze, "~> 1.0"', ("~> 1.0", "prod", "")),
            ('gem "gem-a", "~> 1.0" if RUBY_VERSION > "3"', ("~> 1.0", "prod", "")),
            ('gem "gem-a", "~> 1.0", require: false unless ENV["CI"]', ("~> 1.0", "prod", "")),
            ('gem "gem-a", { "require" => false, group: :test }', ("", "dev", "")),
            ('gem "gem-a",\n\n  # why\n\n  "~> 1.0"', ("~> 1.0", "prod", "")),
            ('gem "gem-a", \\\n  "~> 1.0"', ("~> 1.0", "prod", "")),
            ('gem "gem-a",\n  # our patch\n  path: "../x"', ("", "prod", "../x")),
            ('gem "gem-a",\n  path:\n    "../x"', ("", "prod", "../x")),
            ('gem "gem-a", "path": "../x"', ("", "prod", "../x")),
            ('gem "gem-a", gitlab: "team/x"', ("", "prod", "git+https://gitlab.com/team/x.git")),
            ('gem "gem-a", source: "https://gems.example.org"', ("", "prod", "")),
            ('source "https://gems.example.org" do\n  gem "gem-a"\nend', ("", "prod", "")),
            ('gem "gem-a", platforms: %i[mri windows], require: ["a", "b"]', ("", "prod", "")),
            ('platforms :mri do\n  gem "gem-a"\nend', ("", "prod", "")),
            ('gem "gem-a", install_if: -> { RUBY_PLATFORM =~ /x/ }', ("", "prod", "")),
            ('install_if -> { RUBY_PLATFORM =~ /x/ } do\n  gem "gem-a"\nend', ("", "prod", "")),
            # The commit is not known, and the repository is.
            (
                'gem "gem-a", github: "team/x", branch: ENV["BRANCH"]',
                ("", "prod", "git+https://github.com/team/x.git"),
            ),
        ],
    )
    def test_gem_call(self, tmp_path, line, expected):
        assert _gemfile(tmp_path, line + "\n") == ({"gem-a": expected}, set())

    @pytest.mark.parametrize(
        ("argument", "expected"),
        [
            # These can only be a version.
            ('"~> #{RAILS}"', ("", "prod", "")),
            ('ENV["RAILS"]', ("", "prod", "")),
            ('ENV.fetch("RAILS", "~> 7.0")', ("", "prod", "")),
            ('ENV["RAILS"] || "~> 7.0", "< 9"', ("< 9", "prod", "")),
            ('File.read("RAILS_VERSION").strip', ("", "prod", "")),
            ('File.read(File.expand_path("../V", __FILE__)).chomp', ("", "prod", "")),
            ('RUBY_VERSION > "3" ? "7.0" : ENV["RAILS"]', ("", "prod", UNRECORDED)),
            # These can hold a source.
            ("version", ("", "prod", UNRECORDED)),
            ("**options", ("", "prod", UNRECORDED)),
            ('"~> 7.0", options', ("~> 7.0", "prod", UNRECORDED)),
            ('ENV["EDGE"] ? { github: "team/x" } : "7.0"', ("", "prod", UNRECORDED)),
            # The source is written, and the rest is not read.
            (
                'version, git: "https://git.example.org/x.git"',
                ("", "prod", "git+https://git.example.org/x.git"),
            ),
        ],
    )
    def test_argument_that_is_not_a_literal(self, tmp_path, argument, expected):
        rows, gaps = _gemfile(tmp_path, f'gem "gem-a", {argument}\n')
        assert rows == {"gem-a": expected}
        assert gaps == {_gap("a `gem` call with an argument that is not a literal")}

    def test_argument_that_is_not_a_literal_inside_a_source_block(self, tmp_path):
        rows, _ = _gemfile(tmp_path, 'path "../x" do\n  gem "gem-a", version\nend\n')
        assert rows == {"gem-a": ("", "prod", "../x")}

    @pytest.mark.parametrize(
        ("text", "what"),
        [
            (
                '%w[a-gem b-gem].each do |name|\n  gem name, "~> 1.0"\nend',
                "a `gem` call whose name is not a string literal",
            ),
            (
                "%w[a-gem b-gem].each { |name| gem name }",
                "a `gem` call whose name is not a string literal",
            ),
            ('eval_gemfile "shared.gemfile"', "a call of `eval_gemfile`"),
            ('eval_gemfile("shared.gemfile") if ENV["X"]', "a call of `eval_gemfile`"),
            ('instance_eval File.read("Gemfile.local")', "a call of `instance_eval`"),
            ('eval(File.read("Gemfile.local"), binding)', "a call of `eval`"),
            ('path "engines"', "a `path` source without a block"),
            ('gemspec path: "../other"', "a `gemspec` call for a directory that is not scanned"),
            ("gemspec path: DIR", "a `gemspec` call for a directory that is not scanned"),
            (
                'gemspec path: File.expand_path("../other", __dir__)',
                "a `gemspec` call for a directory that is not scanned",
            ),
        ],
    )
    def test_construct_that_is_not_read(self, tmp_path, text, what):
        rows, gaps = _gemfile(tmp_path, f'{text}\ngem "real"\n')
        assert rows == {"real": ("", "prod", "")}
        assert gaps == {_gap(what)}

    def test_what_only_looks_like_a_declaration(self, tmp_path):
        (tmp_path / "engines").mkdir()
        rows, gaps = _gemfile(
            tmp_path,
            """\
            gemspec
            gemspec path: "engines", name: "engine"
            gemspec path: File.expand_path("engines", __dir__)
            ruby file: ".ruby-version"
            ruby File.read(".ruby-version").strip, engine: "jruby"
            source ENV["GEM_SERVER"] || "https://gems.example.org"
            path = File.expand_path("..", __dir__)
            group = :test
            Bundler.gem "no"
            Bundler
              .gem "no"
            def gem(*) = super
            specs.each { |gem| puts gem.name, git, gem }
            git_source(:partial)
            group :test
            """,
        )
        assert (rows, gaps) == ({}, set())

    @pytest.mark.parametrize(
        "text", ["gem (", "gem ()", "gem", "gem *", "group", "git_source(:x) {"]
    )
    def test_call_without_its_arguments(self, tmp_path, text):
        rows, gaps = _gemfile(tmp_path, text)
        assert rows == {}
        assert gaps <= {_gap(UNPAIRED), _gap("a `gem` call whose name is not a string literal")}


class TestBundlerPlugin:
    def test_is_a_dev_dependency(self, tmp_path):
        rows, gaps = _gemfile(
            tmp_path,
            """\
            source "https://rubygems.org"
            plugin "one", "~> 1.0"
            plugin("two", git: "https://git.example.org/two.git")
            plugin "three", path: "../three"
            group(:production) { plugin "four" }
            gem "real"
            """,
        )
        assert rows == {
            "one": ("~> 1.0", "dev", ""),
            "two": ("", "dev", "git+https://git.example.org/two.git"),
            "three": ("", "dev", "../three"),
            "four": ("", "dev", ""),
            "real": ("", "prod", ""),
        }
        assert gaps == set()

    def test_that_is_not_a_literal_is_a_gap(self, tmp_path):
        rows, gaps = _gemfile(tmp_path, 'plugin NAME\nplugin "one", VERSION\nplugin = 1\n')
        assert rows == {"one": ("", "dev", "unrecorded source")}
        assert gaps == {
            _gap("a `plugin` call whose name is not a string literal"),
            _gap("a `plugin` call with an argument that is not a literal"),
        }


class TestGemsRb:
    """``gems.rb`` and ``gems.locked``, Bundler's other names for its two files."""

    @staticmethod
    def _found(root: Path, text: str) -> tuple[list[tuple[str, str, str]], list[str]]:
        _write(root / "app" / "gems.rb", text)
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_all_dependencies(root)
        return [(d.name, d.group.value, d.source) for d in deps], [d.reason for d in diagnostics]

    def test_is_read_as_a_gemfile(self, tmp_path):
        text = 'source "https://rubygems.org"\ngem "one"\ngroup(:test) { gem "two" }\n'
        assert self._found(tmp_path, text) == (
            [("one", "prod", "app/gems.rb"), ("two", "dev", "app/gems.rb")],
            [],
        )

    @pytest.mark.parametrize(
        ("text", "what"),
        [
            ('eval_gemfile "../shared.rb"', "a call of `eval_gemfile`"),
            (
                'source "https://rubygems.org"\nNAMES.each { |name| gem name }',
                "a `gem` call whose name is not a string literal",
            ),
        ],
    )
    def test_that_cannot_be_read_is_a_gap(self, tmp_path, text, what):
        assert self._found(tmp_path, text) == ([], [_gap(what)])

    def test_source_file_of_that_name_is_not_a_manifest(self, tmp_path):
        text = """\
        module Tool
          def self.each(source = nil)
            path Dir.pwd
            NAMES.each { |name| gem name }
            spec.source || self.source
          end
        """
        assert self._found(tmp_path, text) == ([], [])


class TestGemfileComputedPath:
    """A path that depends on nothing but where the Gemfile is."""

    @pytest.mark.parametrize(
        "path",
        [
            '"../%s"',
            'File.expand_path("../%s", __dir__)',
            "File.expand_path('../../%s', __FILE__)",
            'File.expand_path("%s", File.expand_path("..", __dir__))',
            'File.expand_path(File.join(__dir__, "..", "%s"))',
            'File.expand_path("../%s", File.dirname(__FILE__))',
            'File.expand_path(__FILE__ + "/../../%s")',
            'File.join(__dir__, "../", "/%s")',
            'File.join([__dir__, "..", "%s"])',
            'File.join(File.dirname(__FILE__), "..", "%s")',
            'File.join(File.dirname(__dir__), "%s")',
            'File.join(File.dirname(File.dirname(__FILE__)), "%s")',
            'File.join("..", "%s")',
            '"#{__dir__}/../%s"',
            '"#{File.dirname(__FILE__)}/../%s"',
            """"#{File.expand_path('..', __dir__)}/%s\"""",
            '__dir__ + "/../%s"',
            '(__dir__ + "/..") + "/%s"',
            'Pathname.new(__dir__).join("..", "%s")',
            'Pathname(__dir__) + ".." + "%s"',
            'Pathname(__dir__).parent / "%s"',
            'Pathname.new(__FILE__).dirname.join("../%s").to_s.freeze',
            'Pathname.new("../%s").expand_path(__dir__).to_s',
            '"#{Pathname.new(__dir__)}/../%s"',
        ],
    )
    def test_path_from_the_place_of_the_file(self, tmp_path, path):
        web = tmp_path / "web"
        (tmp_path / "libs" / "own").mkdir(parents=True)
        text = f'gem "own", path: {path % "libs/own"}\ngem "other", path: {path % "gone"}\n'
        _write(web / "Gemfile", f"{text}path {path % 'libs/own'} do\n  gem 'too'\nend\n")
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_gemfile_dependencies(tmp_path)
        assert [(d.name, d.origin) for d in deps] == [("other", "../gone")]
        assert diagnostics == []

    @pytest.mark.parametrize(
        ("path", "origin"),
        [
            ("__dir__", None),
            ("File.dirname(__dir__)", ".."),
            ("File.dirname(File.dirname(File.dirname(__FILE__)))", "../.."),
            ("__FILE__", "Gemfile"),
            # From no directory, so it is reported as it is written.
            ('File.expand_path("/opt/x", __dir__)', "/opt/x"),
            ('File.expand_path("~/x", __dir__)', "~/x"),
            ('File.expand_path("x", "/opt")', "/opt/x"),
            ("File.expand_path('C:\\x', __dir__)", "C:\\x"),
        ],
    )
    def test_other_places(self, tmp_path, path, origin):
        rows, gaps = _gemfile(tmp_path, f'gem "gem-a", path: {path}\n')
        assert rows == ({"gem-a": ("", "prod", origin)} if origin else {})
        assert gaps == set()

    @pytest.mark.parametrize(
        "path",
        [
            'ENV["X"]',
            'File.join(ENV["HOME"], "x")',
            'File.join(__dir__, ENV.fetch("X", "x"))',
            '"#{ENV["HOME"]}/x"',
            '"#{__dir__}/#{name}"',
            '"#{__dir__}x"',
            '"#{__dir__}/x\\n"',
            "path",
            "Acme::ROOT",
            'File.join(ROOT, "x")',
            'File.expand_path("x", ROOT)',
            'ROOT + "/x"',
            '__dir__ + "/x" + name',
            'Pathname(ROOT).join("x")',
            'Acme.root.join("x")',
            # The working directory is not the place of the file.
            'File.expand_path("x")',
            'File.expand_path("x", "libs")',
            "Dir.pwd",
            'Pathname.pwd.join("x")',
            # These name another directory than the text shows.
            '__dir__ + "x"',
            'Pathname(__dir__) + "/x"',
            'Pathname(__dir__).join("x", "/y")',
            'Pathname("x") + __dir__',
            'File.dirname(__dir__ + "/x/..")',
            'File.dirname("x/y")',
            'File.join("x", __dir__)',
            '"x" + __dir__',
            # Functions that are not known, and calls that are not whole.
            'File.realpath("x", __dir__)',
            "__dir__.sub(/x/, '')",
            "File",
            "File.join",
            "File.join()",
            'File::join(__dir__, "x")',
            "(__dir__ -)",
            '__dir__ - "x"',
            "x ? __dir__ : y",
            # Longer than any path is.
            f'"{"x" * 2_000}"',
            "__dir__ " + "+ '/x' " * 200,
            "(" * 5_000 + "__dir__" + ")" * 5_000,
        ],
    )
    def test_path_that_is_not_read(self, tmp_path, path):
        rows, gaps = _gemfile(tmp_path, f'gem "gem-a", path: {path}\n')
        assert rows == {"gem-a": ("", "prod", UNRECORDED)}
        assert gaps == {_gap("a `path` source that is not a literal")}

    @pytest.mark.parametrize("kind", ["git", "github", "path"])
    def test_source_block_that_is_not_read(self, tmp_path, kind):
        rows, gaps = _gemfile(tmp_path, f'{kind} ENV["X"] do\n  gem "gem-a"\nend\n')
        assert rows == {"gem-a": ("", "prod", UNRECORDED)}
        assert gaps == {_gap(f"a `{kind}` source that is not a literal")}


class TestVersionByCondition:
    """Which arm of ``condition ? one : other`` applies is known only when the code runs."""

    @pytest.mark.parametrize(
        "requirement",
        [
            'RUBY_VERSION >= "3.0" ? "~> 2.0" : "~> 1.0"',
            '(RUBY_VERSION >= "3.0" ? "~> 2.0" : "~> 1.0")',
            'ENV["X"] ? ["~> 2.0"] : ["~> 1.0"]',
        ],
    )
    def test_both_versions_are_rows(self, tmp_path, requirement):
        _write(tmp_path / "Gemfile", f'gem "gem-a", ">= 1", {requirement}, "< 9", group: :test\n')
        _write(tmp_path / "x.gemspec", f's.add_dependency "gem-b", {requirement}\n')
        with collect_read_diagnostics() as diagnostics:
            gems, _ = discover_gemfile_dependencies(tmp_path)
            required, _ = discover_gemspec_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.group.value) for d in gems] == [
            ("gem-a", ">= 1, ~> 2.0, < 9", "dev"),
            ("gem-a", ">= 1, ~> 1.0, < 9", "dev"),
        ]
        assert [d.version_constraint for d in required] == ["~> 2.0", "~> 1.0"]
        assert diagnostics == []

    @pytest.mark.parametrize(
        ("requirement", "read"),
        [
            ('x ? "1" : nil', [""]),
            ('x ? "1" : y ? "2" : "3"', [""]),
            ('x ? "1" : "2", y ? "3" : "4"', ["1", "2"]),
            ('x ? "1"', [""]),
        ],
    )
    def test_requirement_that_is_not_read(self, tmp_path, requirement, read):
        _write(tmp_path / "x.gemspec", f's.add_dependency "gem-a", {requirement}\n')
        with collect_read_diagnostics() as diagnostics:
            deps, _ = discover_gemspec_dependencies(tmp_path)
        assert [d.version_constraint for d in deps] == read
        assert [d.reason for d in diagnostics] == [
            _gap("a version requirement that is not a string literal")
        ]

    def test_own_gem_is_counted_once(self, tmp_path):
        _write(tmp_path / "x.gemspec", 's.add_dependency "gem-a", x ? "1" : "2"\n')
        assert discover_gemspec_dependencies(tmp_path, workspace_names=frozenset({"gem-a"})) == (
            [],
            1,
        )


class TestGemfileGitSource:
    @pytest.mark.parametrize(
        ("definition", "option", "origin"),
        [
            (
                'git_source(:internal) { |repo| "https://git.example.org/#{repo}.git" }',
                'internal: "team/x", tag: "v1"',
                "git+https://git.example.org/team/x.git@v1",
            ),
            (
                'git_source "internal" do |name|\n  "https://git.example.org/#{name}"\nend',
                ':internal => "team/x"',
                "git+https://git.example.org/team/x",
            ),
            (
                'git_source(:github) { |repo| "https://mirror.example.org/#{repo}.git" }',
                'github: "team/x"',
                "git+https://mirror.example.org/team/x.git",
            ),
            # The block does more than put the value into a URL. The gem is
            # still not one of rubygems.org.
            (
                'git_source(:internal) { |repo| "https://#{HOST}/#{repo}.git" }',
                'internal: "team/x"',
                UNRECORDED,
            ),
            ('git_source(:internal) { |repo| "https://x" }', 'internal: "team/x"', UNRECORDED),
            ("git_source(:internal) { |repo| url(repo) }", 'internal: "team/x"', UNRECORDED),
            # Repeated for every gem that names it.
            (
                f'git_source(:internal) {{ |repo| "https://x/{"y" * 2_000}/#{{repo}}" }}',
                'internal: "team/x"',
                UNRECORDED,
            ),
            ("git_source(NAME) { |repo| repo }", 'internal: "team/x"', UNRECORDED),
            ("", 'internal: "team/x"', UNRECORDED),
            # Bundler's own meaning stands where the block is not read.
            (
                "git_source(:github) do |repo|\n"
                '  repo = "#{repo}/#{repo}" unless repo.include?("/")\n'
                '  "https://github.com/#{repo}.git"\nend',
                'github: "solo"',
                "git+https://github.com/solo/solo.git",
            ),
        ],
    )
    def test_origin(self, tmp_path, definition, option, origin):
        rows, gaps = _gemfile(tmp_path, f'{definition}\ngem "gem-a", {option}\n')
        assert rows == {"gem-a": ("", "prod", origin)}
        assert gaps == set()


class TestGemfileBlocks:
    @pytest.mark.parametrize(
        "inside",
        [
            'if RUBY_VERSION >= "3.4" then gem "x" end',
            'gem "x" if ENV["X"]\ngem "y" unless ENV["Y"]',
            'x = if ENV["X"] then 1 else 2 end',
            "while i < 3 do i += 1 end",
            "until done? do step end",
            "for i in 1..3 do puts i end",
            "begin; step; end while pending?",
            "case ENV['DB']\nwhen 'pg' then gem 'pg'\nelse gem 'sqlite'\nend",
            "def helper(x)\n  return if x\n  x.end\nend",
            "def short(x) = x + 1",
            "[1, 2].each do |x| puts x end",
            "platforms(:ruby) { gem 'x' }",
            "class Helper; def self.if; end; end",
            "install_if -> { true } do\n  gem 'x'\nend",
            "x = { end: 1, if: 2, :end => 3 }",
            "begin\n  step\nrescue\n  nil\nend",
        ],
    )
    def test_block_ends_where_ruby_ends_it(self, tmp_path, inside):
        rows, gaps = _gemfile(
            tmp_path, f'group :test do\n{inside}\n  gem "in-group"\nend\ngem "after"\n'
        )
        assert (rows["in-group"][1], rows["after"][1]) == ("dev", "prod")
        assert gaps == set()

    @pytest.mark.parametrize("modifier", ['unless ENV["PRODUCTION"]', "if DEV"])
    def test_end_with_a_modifier_closes_the_group(self, tmp_path, modifier):
        rows, gaps = _gemfile(
            tmp_path, f'group :test do\n  gem "in-group"\nend {modifier}\ngem "after"\n'
        )
        assert rows == {"in-group": ("", "dev", ""), "after": ("", "prod", "")}
        assert gaps == set()

    @pytest.mark.parametrize(
        "text",
        [
            'group :test do\n  gem "in-group"\ngem "after"\n',
            'group :test do\n  if X\n    gem "in-group"\nend\ngem "after"\n',
            'group :test do\n  gem "in-group", groups: [:test\nend\ngem "after"\n',
        ],
    )
    def test_no_gem_is_dev_when_the_blocks_do_not_pair_up(self, tmp_path, text):
        # Where the group ends is not known, so ``after`` may be a gem that
        # is deployed.
        rows, gaps = _gemfile(tmp_path, text)
        assert {name: group for name, (_, group, _) in rows.items()} == {
            "in-group": "prod",
            "after": "prod",
        }
        assert gaps == {_gap(UNPAIRED)}


class TestRubyInputThatTookForever:
    """Text the line patterns went over again and again.

    Each input is long enough that code that starts over for every character
    of it, or for every token, does not come to an end.
    """

    _LONG = 300_000
    _MANY = 20_000

    @pytest.mark.parametrize(
        "text",
        [
            "group" + " " * _LONG + "x",
            "x do" + " " * _LONG + "x",
            ",\n" * _MANY,
            "gem " * _MANY,
            "gem(" * _MANY,
            "group :test do\n" * _MANY + 'gem "x"\n' * _MANY,
            "'" * (_LONG + 1),
            "%(" * _LONG,
            "'a' " * _MANY + '"',
            "x <<A" * _MANY,
            "=begin\n" * _LONG,
            '"#{' * _LONG,
            "[(" * _MANY + "]" * _MANY,
            "end " * _MANY,
            "def a " * _MANY,
        ],
        ids=lambda text: text[:8].replace(" ", "_"),
    )
    def test_gemfile_and_gemspec(self, tmp_path, text):
        (tmp_path / "Gemfile").write_text(text + '\ngem "kept"\n', encoding="utf-8")
        (tmp_path / "x.gemspec").write_text(text, encoding="utf-8")
        discover_all_dependencies(tmp_path)
        detect_project_license(tmp_path)

    @pytest.mark.parametrize("call", ["s.add_dependency ", "s.licenses=[ ", "s.license = "])
    def test_gemspec_calls(self, tmp_path, call):
        gemspec = tmp_path / "x.gemspec"
        for text in (call * self._MANY, call + " " * self._LONG + "x"):
            gemspec.write_text(text, encoding="utf-8")
            assert discover_gemspec_dependencies(tmp_path) == ([], 0)
            assert detect_project_license_gemspec(gemspec) == ""
