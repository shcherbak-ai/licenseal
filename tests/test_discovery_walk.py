"""Tests for licenseal.discovery._walk — the shared project-file walker.

Covers deep-nesting discovery, permission-error handling, symlink skipping,
nested-``.git`` auto-skip (cloned repos / submodules), and explicit
``exclude_paths`` pruning. The walker is ecosystem-neutral; ``package.json``
is used here only as a convenient target filename.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery._walk import is_walked_directory, walk_project_files
from licenseal.models import DependencyGroup
from tests._helpers import _deny_listing, _resolve, _write


class TestPackageJsonEdgeCases:
    def test_deeply_nested_package_json_is_found(self, tmp_path):
        """Nested project-owned package.json files should still be discovered."""
        deep = tmp_path
        for i in range(12):
            deep = deep / f"d{i}"
        deep.mkdir(parents=True)
        (deep / "package.json").write_text(json.dumps({"dependencies": {"deep-pkg": "1.0"}}))
        results = walk_project_files(tmp_path, "package.json")
        assert deep / "package.json" in results

    def test_unlistable_root_is_a_gap(self, tmp_path, monkeypatch):
        (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"a": "1.0"}}))
        _deny_listing(monkeypatch, tmp_path.name)
        with collect_read_diagnostics() as diags:
            assert walk_project_files(tmp_path, "package.json") == []
        assert [(d.path, d.reason) for d in diags] == [(tmp_path, _NOT_TRAVERSED)]


_NOT_TRAVERSED = (
    "directory could not be traversed (PermissionError); manifests under it were not scanned"
)


def _patch_stat(
    monkeypatch: pytest.MonkeyPatch, answer: Callable[[Path, os.stat_result | None], object]
) -> None:
    """Let ``answer`` replace what ``Path.stat`` gives when it does not follow links.

    ``answer`` gets the path and its real status (``None`` when there is no
    such file) and returns a status, returns ``None`` to leave the call as it
    is, or raises.
    """
    real_stat = Path.stat

    def stat(self: Path, *, follow_symlinks: bool = True) -> object:
        if not follow_symlinks:
            try:
                real = real_stat(self, follow_symlinks=False)
            except FileNotFoundError:
                real = None
            answered = answer(self, real)
            if answered is not None:
                return answered
        return real_stat(self, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", stat)


class TestDirectoryThatCannotBeLookedInto:
    """A directory of another owner (a container's data volume) is a gap, never a crash.

    The refusal is simulated where it differs between Python versions: a stat
    of something in the directory, which some answer with an exception.
    """

    @staticmethod
    def _tree(root: Path) -> Path:
        (root / "package.json").write_text(json.dumps({"name": "root"}))
        (root / "z-last").mkdir()
        (root / "z-last" / "package.json").write_text(json.dumps({"name": "last"}))
        locked = root / "data"
        locked.mkdir()
        (locked / "package.json").write_text(json.dumps({"name": "unseen"}))
        return locked

    @staticmethod
    def _refuse(monkeypatch: pytest.MonkeyPatch, refused: Callable[[Path], bool]) -> None:
        def answer(path: Path, _real: object) -> None:
            if refused(path):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))

        _patch_stat(monkeypatch, answer)

    def test_no_search_permission(self, tmp_path, monkeypatch):
        locked = self._tree(tmp_path)
        self._refuse(monkeypatch, lambda path: locked in path.parents)
        with collect_read_diagnostics() as diags:
            found = walk_project_files(tmp_path, "package.json")
        assert found == [tmp_path / "package.json", tmp_path / "z-last" / "package.json"]
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [(locked, _NOT_TRAVERSED, True)]

    def test_directory_itself_cannot_be_examined(self, tmp_path, monkeypatch):
        locked = self._tree(tmp_path)
        self._refuse(monkeypatch, lambda path: path == locked)
        with collect_read_diagnostics() as diags:
            found = walk_project_files(tmp_path, "package.json")
        assert found == [tmp_path / "package.json", tmp_path / "z-last" / "package.json"]
        assert [(d.path, d.reason) for d in diags] == [(locked, _NOT_TRAVERSED)]

    def test_excluded_directory_is_not_a_gap(self, tmp_path, monkeypatch):
        # ``--exclude-dirs`` is what the user has to say that it does not matter.
        locked = self._tree(tmp_path)
        self._refuse(monkeypatch, lambda path: locked in path.parents)
        with collect_read_diagnostics() as diags:
            found = walk_project_files(
                tmp_path, "package.json", exclude_paths=frozenset({locked.resolve()})
            )
        assert len(found) == 2
        assert diags == []

    def test_scan_goes_on_and_reports_the_gap(self, tmp_path, monkeypatch):
        locked = self._tree(tmp_path)
        (tmp_path / "requirements.txt").write_text("alpha==1.0\n")
        self._refuse(monkeypatch, lambda path: locked in path.parents)
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["alpha"]
        assert {(d.path, d.reason) for d in diags} == {(locked, _NOT_TRAVERSED)}

    @pytest.mark.skipif(
        sys.platform == "win32" or not hasattr(os, "geteuid") or os.geteuid() == 0,
        reason="needs POSIX permissions, which root is not subject to",
    )
    @pytest.mark.parametrize("mode", [0o000, 0o400])
    def test_real_permissions(self, tmp_path, mode):  # pragma: no cover - POSIX only
        locked = self._tree(tmp_path)
        locked.chmod(mode)
        try:
            with collect_read_diagnostics() as diags:
                found = walk_project_files(tmp_path, "package.json")
        finally:
            locked.chmod(0o700)
        assert found == [tmp_path / "package.json", tmp_path / "z-last" / "package.json"]
        assert [(d.path, d.reason) for d in diags] == [(locked, _NOT_TRAVERSED)]


_TOOL_CACHES = (
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".pytype",
    ".ipynb_checkpoints",
)


class TestToolCacheSkip:
    """Tool caches never hold a manifest: an unreadable one is not a gap."""

    @pytest.mark.parametrize("cache", _TOOL_CACHES)
    def test_unreadable_tool_cache_is_not_a_gap(self, tmp_path, monkeypatch, cache):
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        cache_dir = tmp_path / "worktree" / cache
        cache_dir.mkdir(parents=True)
        (cache_dir / "package.json").write_text(json.dumps({"name": "cached"}))
        _deny_listing(monkeypatch, cache)
        with collect_read_diagnostics() as diags:
            results = walk_project_files(tmp_path, "package.json")
        assert results == [tmp_path / "package.json"]
        assert diags == []

    def test_unreadable_directory_of_another_name_is_a_gap(self, tmp_path, monkeypatch):
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        (tmp_path / "worktree" / ".cache").mkdir(parents=True)
        _deny_listing(monkeypatch, ".cache")
        with collect_read_diagnostics() as diags:
            results = walk_project_files(tmp_path, "package.json")
        assert results == [tmp_path / "package.json"]
        assert len(diags) == 1
        assert diags[0].is_gap
        assert diags[0].path == tmp_path / "worktree" / ".cache"
        assert "could not be traversed (PermissionError)" in diags[0].reason

    def test_manifest_beside_the_caches_is_found(self, tmp_path):
        project = tmp_path / "pkg"
        project.mkdir()
        (project / "package.json").write_text(json.dumps({"name": "pkg"}))
        for cache in _TOOL_CACHES:
            (project / cache).mkdir()
            (project / cache / "package.json").write_text(json.dumps({"name": cache}))
        assert walk_project_files(tmp_path, "package.json") == [project / "package.json"]


class TestSymlinkSkip:
    def test_symlink_skipped_in_discovery(self, tmp_path):
        """Symlinks should be skipped during package.json discovery."""
        (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"real-pkg": "1.0"}}))
        target = tmp_path / "target"
        target.mkdir()
        (target / "package.json").write_text(json.dumps({"dependencies": {"symlinked-pkg": "1.0"}}))
        link = tmp_path / "linked"
        try:
            link.symlink_to(target)
        except OSError:
            pytest.skip("symlinks not supported")
        results = walk_project_files(tmp_path, "package.json")
        names = [str(r) for r in results]
        assert not any("linked" in n for n in names)

    @pytest.mark.parametrize(
        ("mode", "reparse_tag"),
        [
            pytest.param(stat.S_IFLNK | 0o777, 0, id="symlink"),
            # What Windows gives for a directory junction: a directory, whose
            # reparse tag marks it as standing for another path.
            pytest.param(stat.S_IFDIR | 0o777, 0xA0000003, id="junction"),
        ],
    )
    def test_directory_that_stands_for_another_is_not_entered(
        self, tmp_path, monkeypatch, mode, reparse_tag
    ):
        # Simulated, for the systems that have no junctions and those that
        # need a privilege for a symbolic link.
        self._tree(tmp_path)
        _patch_stat(
            monkeypatch,
            lambda path, _real: (
                SimpleNamespace(st_mode=mode, st_reparse_tag=reparse_tag)
                if path.name == "linked"
                else None
            ),
        )
        with collect_read_diagnostics() as diags:
            assert walk_project_files(tmp_path, "package.json") == [tmp_path / "package.json"]
        assert diags == []

    def test_other_reparse_points_are_entered(self, tmp_path, monkeypatch):
        # A directory a cloud-storage client keeps online is a reparse point
        # too, and is the directory itself.
        self._tree(tmp_path)
        _patch_stat(
            monkeypatch,
            lambda path, _real: (
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_reparse_tag=0x9000701A)
                if path.name == "linked"
                else None
            ),
        )
        assert walk_project_files(tmp_path, "package.json") == [
            tmp_path / "package.json",
            tmp_path / "linked" / "package.json",
        ]

    @staticmethod
    def _tree(root: Path) -> None:
        (root / "package.json").write_text(json.dumps({"name": "root"}))
        (root / "linked").mkdir()
        (root / "linked" / "package.json").write_text(json.dumps({"name": "linked"}))

    @pytest.mark.skipif(sys.platform != "win32", reason="directory junctions are Windows only")
    def test_real_junction_is_not_entered(self, tmp_path):  # pragma: no cover - Windows only
        import _winapi

        project, elsewhere = tmp_path / "project", tmp_path / "elsewhere"
        for directory in (project, elsewhere):
            directory.mkdir()
            (directory / "package.json").write_text(json.dumps({"name": directory.name}))
        _winapi.CreateJunction(str(elsewhere), str(project / "linked"))
        assert walk_project_files(project, "package.json") == [project / "package.json"]

    def test_what_a_link_points_at_is_not_looked_at(self, tmp_path, monkeypatch):
        # On Windows the mere question whether a link leads to a directory
        # opens its target, which can be a network share.
        entry = SimpleNamespace(name="linked", followed=[])

        def is_dir(*, follow_symlinks: bool = True) -> bool:
            entry.followed.append(follow_symlinks)
            return False

        entry.is_dir = is_dir
        monkeypatch.setattr(os, "scandir", lambda _path: contextlib.nullcontext(iter([entry])))
        assert walk_project_files(tmp_path, "package.json") == []
        assert entry.followed == [False]


class TestInstallDirectories:
    """What a package manager fetched into the project is not the project's own source.

    Read as such, the manifest of a fetched package makes that package one of
    the project's own, and own packages are not reported.
    """

    @pytest.mark.parametrize(
        ("beside", "installed"),
        [
            pytest.param({}, "_build/default/lib/pkg", id="rebar3"),
            pytest.param({}, ".bundle/ruby/3.3.0/gems/pkg-1.0", id="bundler"),
            pytest.param({}, "vendor/bundle/ruby/3.3.0/gems/pkg-1.0", id="bundler-vendor"),
            pytest.param({"mix.exs": ""}, "deps/pkg", id="mix"),
            pytest.param({"apps/web/mix.exs": ""}, "apps/web/deps/pkg", id="mix-nested"),
            pytest.param({"rebar.config": ""}, "deps/pkg", id="rebar"),
            pytest.param({"Makefile": "include erlang.mk\n"}, "deps/pkg", id="erlang.mk"),
            pytest.param(
                {"Makefile": "include erlang.mk\n", "deps/pkg/Makefile": "include erlang.mk\n"},
                "deps/pkg",
                id="erlang.mk-package-with-its-own",
            ),
            pytest.param({}, "renv/library/R-4.3/x86_64/pkg", id="renv"),
            pytest.param({}, "renv/profiles/ci/renv/library/R-4.3/pkg", id="renv-profile"),
            pytest.param({}, "renv/staging/1/pkg", id="renv-staging"),
            pytest.param({}, "renv/sandbox/R-4.3/pkg", id="renv-sandbox"),
            pytest.param({}, "renv/python/envs/pkg", id="renv-python"),
            pytest.param({}, "renv/cache/v5/pkg", id="renv-cache"),
            pytest.param({}, "packrat/lib/x86_64/4.3.1/pkg", id="packrat"),
            pytest.param({}, "packrat/lib-R/x86_64/pkg", id="packrat-base"),
            pytest.param({}, "packrat/src/pkg", id="packrat-sources"),
            pytest.param({}, "revdep/library.noindex/pkg/new/other", id="revdepcheck"),
            pytest.param({}, "revdep/checks/pkg", id="revdepcheck-checks"),
            pytest.param({}, ".cargo/registry/src/index/pkg-1.0", id="cargo-home"),
            pytest.param({}, ".cargo/git/checkouts/pkg/abc", id="cargo-home-git"),
            pytest.param(
                {".go/pkg/mod/cache/download/x": ""}, ".go/pkg/mod/host/pkg@v1.0.0", id="go"
            ),
        ],
    )
    def test_fetched_package_is_not_read(self, tmp_path, beside, installed):
        for name, text in beside.items():
            _write(tmp_path / name, text)
        own = _write(tmp_path / "package.json", "{}")
        _write(tmp_path / installed / "package.json", "{}")
        assert walk_project_files(tmp_path, "package.json") == [own]
        assert not is_walked_directory(tmp_path / installed, tmp_path)

    @pytest.mark.parametrize(
        ("beside", "directory"),
        [
            pytest.param({}, "deps/own", id="deps-without-a-package-manager"),
            pytest.param({"Makefile": "all:\n\tcc x.c\n"}, "deps/own", id="deps-of-a-c-project"),
            pytest.param({"mix.exs": ""}, "lib/deps/own", id="deps-elsewhere-in-a-mix-project"),
            pytest.param({}, "library/own", id="library"),
            pytest.param({}, "src/python/own", id="python"),
            pytest.param({}, "renv/R/own", id="other-directory-in-renv"),
            pytest.param({}, "pkg/mod/own", id="go-package-named-mod"),
        ],
    )
    def test_same_name_elsewhere_is_read(self, tmp_path, beside, directory):
        for name, text in beside.items():
            _write(tmp_path / name, text)
        own = _write(tmp_path / directory / "package.json", "{}")
        assert walk_project_files(tmp_path, "package.json") == [own]
        assert is_walked_directory(tmp_path / directory, tmp_path)

    @pytest.mark.parametrize("name", ["renv", "packrat", "deps"])
    def test_name_of_the_scanned_directory_is_no_evidence(self, tmp_path, name):
        # A checkout can be called anything, and ``--path deps`` asks for it.
        _write(tmp_path / "mix.exs", "")
        found = [_write(tmp_path / name / sub / "package.json", "{}") for sub in ("library", "src")]
        assert walk_project_files(tmp_path / name, "package.json") == found

    def test_own_applications_beside_fetched_ones_are_read(self, tmp_path):
        # A large erlang.mk project keeps its applications in ``deps``, where
        # erlang.mk fetches the others. Its own include the project's erlang.mk.
        _write(tmp_path / "Makefile", "PROJECT = server\nDEPS = core http\ninclude erlang.mk\n")
        _write(
            tmp_path / "deps" / "core" / "Makefile",
            "PROJECT = core\nDEPS = json\ninclude ../../erlang.mk\n",
        )
        _write(
            tmp_path / "deps" / "http" / "Makefile",
            "PROJECT = http\nDEPS = sockets\ninclude erlang.mk\n",
        )
        deps, filtered = discover_all_dependencies(tmp_path)
        assert [(d.name, d.source) for d in deps] == [
            ("http", "Makefile"),
            ("json", "deps/core/Makefile"),
        ]
        assert filtered["hex"] == 1

    _PROJECTS = {
        "mix": (
            {
                "mix.exs": "def project, do: [app: :app]\n"
                'defp deps do\n  [{:gpl, "~> 1.0"}]\nend\n',
                "mix.lock": '%{\n  "gpl": {:hex, :gpl, "1.2.0", "h", [:mix], [], "hexpm"},\n}\n',
            },
            {"deps/gpl/mix.exs": 'def project, do: [app: :gpl, version: "1.2.0"]\n'},
        ),
        "renv": (
            {
                "DESCRIPTION": "Package: app\nVersion: 0.1\nImports: gpl\n",
                "renv.lock": json.dumps(
                    {
                        "Packages": {
                            "gpl": {
                                "Package": "gpl",
                                "Version": "1.2.0",
                                "Source": "Repository",
                                "Repository": "CRAN",
                            }
                        }
                    }
                ),
            },
            {"renv/library/R-4.3/gpl/DESCRIPTION": "Package: gpl\nVersion: 1.2.0\n"},
        ),
        "bundler": (
            {
                "Gemfile": 'source "https://rubygems.org"\ngem "gpl"\n',
                "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n"
                "    gpl (1.2.0)\n\nDEPENDENCIES\n  gpl\n",
            },
            {".bundle/ruby/3.3.0/specifications/gpl-1.2.0.gemspec": 's.name = "gpl"\n'},
        ),
    }

    @pytest.mark.parametrize("tool", _PROJECTS)
    def test_scan_is_the_same_after_the_packages_were_fetched(self, tmp_path, tool):
        project, fetched = self._PROJECTS[tool]
        for name, text in project.items():
            _write(tmp_path / name, text)
        rows = {("gpl", "==1.2.0", DependencyGroup.PROD)}
        assert _resolve(tmp_path) == (rows, [])
        for name, text in fetched.items():
            _write(tmp_path / name, text)
        assert _resolve(tmp_path) == (rows, [])


class TestNestedGitAndExclude:
    """Auto-skip nested git repos + explicit ``exclude_paths`` in the walker.

    The auto-skip handles the common case of cloned/vendored projects under
    a parent project (e.g. licenseal-scans/<repo>/). The explicit
    ``exclude_paths`` covers vendored snapshots that don't have a ``.git``.
    """

    def test_walker_skips_subdir_with_git_directory(self, tmp_path):
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        inner = tmp_path / "cloned"
        (inner / ".git").mkdir(parents=True)
        (inner / "package.json").write_text(json.dumps({"name": "inner"}))
        results = walk_project_files(tmp_path, "package.json")
        assert tmp_path / "package.json" in results
        assert inner / "package.json" not in results

    def test_walker_skips_subdir_with_git_file(self, tmp_path):
        # Git submodules use a ``.git`` *file* (not directory) that points at
        # the parent's `.git/modules/<name>/`. The skip heuristic checks for
        # existence regardless of whether ``.git`` is a file or a directory.
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        submodule = tmp_path / "vendored-submodule"
        submodule.mkdir()
        (submodule / ".git").write_text("gitdir: ../.git/modules/vendored-submodule\n")
        (submodule / "package.json").write_text(json.dumps({"name": "sub"}))
        results = walk_project_files(tmp_path, "package.json")
        assert tmp_path / "package.json" in results
        assert submodule / "package.json" not in results

    def test_walker_does_not_skip_root_with_own_git(self, tmp_path):
        # The project root may itself be a git repo; the heuristic only fires
        # on descended children, so the root's manifest is still picked up.
        (tmp_path / ".git").mkdir()
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        results = walk_project_files(tmp_path, "package.json")
        assert results == [tmp_path / "package.json"]

    def test_walker_excludes_explicit_resolved_path(self, tmp_path):
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "package.json").write_text(json.dumps({"name": "vendored"}))
        results = walk_project_files(
            tmp_path,
            "package.json",
            exclude_paths=frozenset({vendor.resolve()}),
        )
        assert tmp_path / "package.json" in results
        assert vendor / "package.json" not in results

    def test_walker_exclude_nonexistent_path_is_noop(self, tmp_path):
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        results = walk_project_files(
            tmp_path,
            "package.json",
            exclude_paths=frozenset({(tmp_path / "missing").resolve()}),
        )
        assert results == [tmp_path / "package.json"]

    def test_walker_exclude_project_root_returns_empty(self, tmp_path):
        (tmp_path / "package.json").write_text(json.dumps({"name": "root"}))
        results = walk_project_files(
            tmp_path,
            "package.json",
            exclude_paths=frozenset({tmp_path.resolve()}),
        )
        assert results == []
