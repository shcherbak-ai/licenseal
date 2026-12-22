"""Tests for Go ``go.sum`` enumeration."""

from __future__ import annotations

import pytest

from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.go.lockfile import find_go_lockfiles, parse_go_sum_entries
from tests._helpers import _gaps


class TestParseGoSumEntries:
    def test_dedupe_zip_and_go_mod_rows(self, tmp_path):
        # Each Go module appears twice in go.sum — for ``.zip`` and ``/go.mod``.
        # Dedupe to a single (module_path, version) tuple per package.
        go_sum = tmp_path / "go.sum"
        go_sum.write_text(
            "github.com/foo/bar v1.2.3 h1:hash1\ngithub.com/foo/bar v1.2.3/go.mod h1:hash2\n",
            encoding="utf-8",
        )
        entries = parse_go_sum_entries(go_sum)
        assert entries == [("github.com/foo/bar", "v1.2.3")]

    def test_returns_entries_in_first_seen_order(self, tmp_path):
        go_sum = tmp_path / "go.sum"
        go_sum.write_text(
            "github.com/alpha v1.0.0 h1:h\n"
            "github.com/alpha v1.0.0/go.mod h1:h\n"
            "github.com/beta v2.0.0 h1:h\n"
            "github.com/beta v2.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        entries = parse_go_sum_entries(go_sum)
        assert entries == [
            ("github.com/alpha", "v1.0.0"),
            ("github.com/beta", "v2.0.0"),
        ]

    @pytest.mark.parametrize(
        "row",
        [
            "incomplete",
            "two fields",
            "github.com/bad v1.0.0 h1:hash trailing",
            # Go downloads nothing under these paths.
            "victim/other v1.0.0 h1:hash",
            "github.com/bad?x=1 v1.0.0 h1:hash",
        ],
    )
    def test_malformed_row_is_a_gap_and_the_rest_is_read(self, tmp_path, row):
        go_sum = tmp_path / "go.sum"
        go_sum.write_text(f"{row}\n\ngithub.com/good v1.0.0 h1:hash\n", encoding="utf-8")
        with collect_read_diagnostics() as diags:
            entries = parse_go_sum_entries(go_sum)
        assert entries == [("github.com/good", "v1.0.0")]
        assert _gaps(diags) == {
            (
                go_sum,
                "holds a malformed row, which is not read; "
                "dependencies may be missing or incomplete",
            )
        }

    def test_merge_conflict_markers_are_a_gap(self, tmp_path):
        go_sum = tmp_path / "go.sum"
        go_sum.write_text(
            "<<<<<<< HEAD\ngithub.com/a v1.0.0 h1:h\n=======\n"
            "github.com/a v1.1.0 h1:h\n>>>>>>> topic\n",
            encoding="utf-8",
        )
        with collect_read_diagnostics() as diags:
            assert parse_go_sum_entries(go_sum) == []
        assert _gaps(diags) == {(go_sum, "contains merge-conflict markers; skipped")}

    @pytest.mark.parametrize("content", ["", "\n", "github.com/a v1.0.0/go.mod h1:h\r\n"])
    def test_lockfile_without_a_module_to_report_is_clean(self, tmp_path, content):
        go_sum = tmp_path / "go.sum"
        go_sum.write_text(content, encoding="utf-8", newline="\n")
        with collect_read_diagnostics() as diags:
            assert parse_go_sum_entries(go_sum) == []
        assert diags == []

    def test_missing_file_returns_empty(self, tmp_path):
        nonexistent = tmp_path / "nonexistent.sum"
        assert parse_go_sum_entries(nonexistent) == []

    def test_duplicate_zip_rows_deduped(self, tmp_path):
        # Defensive: same (module, version) listed twice (e.g. concatenated
        # lockfiles or a corrupted regenerate) — dedupe.
        go_sum = tmp_path / "go.sum"
        go_sum.write_text(
            "github.com/dup v1.0.0 h1:h1\ngithub.com/dup v1.0.0 h1:h2\n",
            encoding="utf-8",
        )
        entries = parse_go_sum_entries(go_sum)
        assert entries == [("github.com/dup", "v1.0.0")]


class TestFindGoLockfiles:
    def test_finds_nested(self, tmp_path):
        (tmp_path / "go.sum").write_text("", encoding="utf-8")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "go.sum").write_text("", encoding="utf-8")
        found = find_go_lockfiles(tmp_path)
        assert len(found) == 2
