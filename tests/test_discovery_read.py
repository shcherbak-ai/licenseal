"""Tests for the encoding-aware discovery read helpers (``_read``)."""

from __future__ import annotations

import io
import itertools
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from licenseal.discovery import detect_project_license, discover_all_dependencies
from licenseal.discovery._read import (
    ReadDiagnostic,
    check_lockfile_version,
    collect_read_diagnostics,
    decode_text,
    load_json,
    load_toml,
    load_yaml,
    read_bytes,
    read_xml_bytes,
    record_parse_failure,
    record_walk_error,
    rejected_path_reference,
)
from licenseal.discovery._walk import scan_scope
from licenseal.discovery.php.lockfiles import read_composer_lock_licenses
from licenseal.models import DependencyGroup
from tests._helpers import (
    _DEEP,
    _NON_RELATIVE_PATH_VALUES,
    _link,
    _patch_stat,
    _record_path_io,
    _resolve,
    _write,
)


class TestDecodeText:
    def test_plain_utf8(self, tmp_path: Path):
        # write_bytes (not write_text) to avoid Windows newline translation —
        # decode_text reads raw bytes and must not rewrite line endings.
        p = tmp_path / "f.txt"
        p.write_bytes(b"flask==3.0.0\n")
        assert decode_text(p) == "flask==3.0.0\n"

    def test_utf8_bom_stripped(self, tmp_path: Path):
        # A UTF-8 BOM must not survive into the first line (it would corrupt
        # the first token); utf-8-sig strips it.
        p = tmp_path / "f.txt"
        p.write_bytes("flask==3.0.0\n".encode("utf-8-sig"))
        decoded = decode_text(p)
        assert decoded == "flask==3.0.0\n"
        assert not decoded.startswith("﻿")

    def test_utf16_le_bom(self, tmp_path: Path):
        p = tmp_path / "f.txt"
        p.write_bytes(b"\xff\xfe" + "requests==2.28\n".encode("utf-16-le"))
        assert decode_text(p) == "requests==2.28\n"

    def test_utf16_be_bom(self, tmp_path: Path):
        p = tmp_path / "f.txt"
        p.write_bytes(b"\xfe\xff" + "requests==2.28\n".encode("utf-16-be"))
        assert decode_text(p) == "requests==2.28\n"

    def test_utf32_le_bom(self, tmp_path: Path):
        # UTF-32 LE BOM (ff fe 00 00) must be detected before UTF-16 LE
        # (ff fe), which it shares a prefix with.
        p = tmp_path / "f.txt"
        p.write_bytes("django==5.0\n".encode("utf-32"))  # codec writes the BOM
        assert decode_text(p) == "django==5.0\n"

    def test_latin1_fallback_recovers_ascii(self, tmp_path: Path):
        # Invalid UTF-8 (a stray Latin-1 byte) falls back to latin-1, which
        # never raises and preserves the ASCII content.
        p = tmp_path / "f.txt"
        p.write_bytes(b"# Jos\xe9\nflask==3.0.0\n")
        decoded = decode_text(p)
        assert "flask==3.0.0" in decoded

    def test_unreadable_returns_none(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "f.txt"
        p.write_text("x\n", encoding="utf-8")

        def boom(self, *a, **k):
            raise OSError("denied")

        monkeypatch.setattr(Path, "open", boom)
        assert decode_text(p) is None

    @pytest.mark.parametrize(
        ("data", "label"),
        [
            # An odd byte count: the last code unit is cut in half.
            (b"\xff\xfe\x52", "UTF-16"),
            (b"\xfe\xff\x00", "UTF-16"),
            # A high surrogate with no low surrogate after it.
            (b"\xff\xfe" + b"\x00\xd8" + "a\n".encode("utf-16-le"), "UTF-16"),
            (b"\xff\xfe\x00\x00" + b"\x41\x00", "UTF-32"),
            # A code point past U+10FFFF.
            (b"\xff\xfe\x00\x00" + b"\x00\x00\x11\x00", "UTF-32"),
        ],
    )
    def test_bytes_invalid_for_the_bom_codec_are_a_gap(self, tmp_path: Path, data, label):
        # A UTF-16 / UTF-32 BOM commits the file to that codec. Bytes that are
        # not valid in it are recorded as a gap; they never raise.
        p = tmp_path / "f.txt"
        p.write_bytes(data)
        with collect_read_diagnostics() as diags:
            assert decode_text(p) is None
        assert len(diags) == 1
        assert diags[0].path == p
        assert diags[0].is_gap is True
        assert diags[0].reason == (
            f"has a {label} byte-order mark but is not valid {label}; skipped"
        )

    @pytest.mark.parametrize(
        "data",
        [
            pytest.param(b"\x00\x00\x00\x00", id="nul-bytes"),
            pytest.param(b"flask==3.0.0\n\x00", id="one-nul-at-the-end"),
            pytest.param("flask==3.0.0\n".encode("utf-16-le"), id="utf16-le-without-bom"),
            pytest.param("flask==3.0.0\n".encode("utf-16-be"), id="utf16-be-without-bom"),
            pytest.param("flask==3.0.0\n".encode("utf-32-le"), id="utf32-le-without-bom"),
            pytest.param(b"\xef\xbb\xbfflask==3.0.0\n\x00", id="after-a-utf8-bom"),
            # The mark names the codec; the decoded text still holds a NUL.
            pytest.param(
                b"\xff\xfe" + "flask\x00==3.0.0\n".encode("utf-16-le"), id="in-utf16-with-bom"
            ),
            # Not valid UTF-8 either: one gap, and no latin-1 recovery note.
            pytest.param(b"\x00\xff\xd8\xff", id="binary"),
        ],
    )
    @pytest.mark.parametrize("requires_utf8", ["", "TOML"])
    def test_text_that_holds_a_nul_character_is_a_gap(self, tmp_path: Path, data, requires_utf8):
        p = tmp_path / "f.txt"
        p.write_bytes(data)
        with collect_read_diagnostics() as diags:
            assert decode_text(p, requires_utf8=requires_utf8) is None
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [
            (
                p,
                "contains NUL characters and is not read as text "
                "(UTF-16 needs a byte-order mark); skipped",
                True,
            )
        ]

    def test_utf8_bom_with_invalid_byte_recovers_like_the_file_without_a_bom(self, tmp_path: Path):
        # A UTF-8 BOM in front of a stray non-UTF-8 byte must not change the
        # outcome: the same latin-1 recovery, the same text, the BOM dropped.
        body = b"# Jos\xe9\nflask==3.0.0\n"
        plain = tmp_path / "plain.txt"
        plain.write_bytes(body)
        with_bom = tmp_path / "bom.txt"
        with_bom.write_bytes(b"\xef\xbb\xbf" + body)
        with collect_read_diagnostics() as diags:
            decoded_plain = decode_text(plain)
            decoded_bom = decode_text(with_bom)
        assert decoded_bom == decoded_plain == "# Jos\xe9\nflask==3.0.0\n"
        assert [d.path for d in diags] == [plain, with_bom]
        assert diags[0].reason == diags[1].reason
        assert "latin-1" in diags[1].reason
        assert diags[1].is_gap is False


class TestReadXmlBytes:
    def test_returns_raw_bytes(self, tmp_path: Path):
        p = tmp_path / "pom.xml"
        p.write_bytes(b"<project/>")
        assert read_xml_bytes(p) == b"<project/>"

    def test_unreadable_returns_none(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "pom.xml"
        p.write_bytes(b"<project/>")

        def boom(self, *a, **k):
            raise OSError("denied")

        monkeypatch.setattr(Path, "open", boom)
        assert read_xml_bytes(p) is None


class TestDiagnostics:
    def test_latin1_fallback_records_diagnostic(self, tmp_path: Path):
        p = tmp_path / "f.txt"
        p.write_bytes(b"# Jos\xe9\nflask==3.0.0\n")
        with collect_read_diagnostics() as diags:
            decode_text(p)
        assert len(diags) == 1
        assert diags[0].path == p
        assert "latin-1" in diags[0].reason
        # A latin-1 recovery keeps the ASCII deps — it is NOT a gap.
        assert diags[0].is_gap is False

    def test_unreadable_records_diagnostic(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "f.txt"
        p.write_text("x\n", encoding="utf-8")

        def boom(self, *a, **k):
            raise OSError("denied")

        monkeypatch.setattr(Path, "open", boom)
        with collect_read_diagnostics() as diags:
            assert decode_text(p) is None
            assert read_xml_bytes(p) is None
        assert len(diags) == 2
        assert all("could not be read" in d.reason for d in diags)
        # An unreadable file is a gap (dependencies lost).
        assert all(d.is_gap for d in diags)

    def test_clean_utf8_records_nothing(self, tmp_path: Path):
        p = tmp_path / "f.txt"
        p.write_text("flask==3.0.0\n", encoding="utf-8")
        with collect_read_diagnostics() as diags:
            decode_text(p)
        assert diags == []

    def test_no_diagnostic_outside_active_context(self, tmp_path: Path):
        # ``_record`` is a no-op when no sink is active — decoding still works.
        p = tmp_path / "f.txt"
        p.write_bytes(b"# Jos\xe9\nflask==3.0.0\n")
        assert "flask==3.0.0" in decode_text(p)

    def test_reentrant_reuses_outer_sink(self, tmp_path: Path):
        # A nested ``collect_read_diagnostics`` must reuse the outer sink, so a
        # caller can wrap license detection and dependency discovery and drain
        # one combined list.
        p = tmp_path / "f.txt"
        p.write_bytes(b"# Jos\xe9\nflask==3.0.0\n")
        with collect_read_diagnostics() as outer:
            with collect_read_diagnostics() as inner:
                assert inner is outer
                decode_text(p)
            assert len(outer) == 1

    def test_read_diagnostic_is_frozen(self):
        d = ReadDiagnostic(path=Path("x"), reason="r", is_gap=True)
        with pytest.raises(AttributeError):
            d.reason = "other"  # type: ignore[misc]


class TestStructuredLoaders:
    def test_read_bytes_ok(self, tmp_path: Path):
        p = tmp_path / "f"
        p.write_bytes(b"abc")
        assert read_bytes(p) == b"abc"

    def test_load_json_ok(self, tmp_path: Path):
        p = tmp_path / "f.json"
        p.write_bytes(b'{"a": 1}')
        assert load_json(p) == {"a": 1}

    def test_load_json_parse_failure_is_gap(self, tmp_path: Path):
        p = tmp_path / "f.json"
        p.write_bytes(b"{not json")
        with collect_read_diagnostics() as diags:
            assert load_json(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "JSON" in diags[0].reason

    def test_load_json_unreadable_is_gap(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "f.json"
        p.write_bytes(b"{}")
        monkeypatch.setattr(Path, "open", lambda *a, **k: (_ for _ in ()).throw(OSError()))
        with collect_read_diagnostics() as diags:
            assert load_json(p) is None
        assert len(diags) == 1 and diags[0].is_gap

    def test_load_toml_ok(self, tmp_path: Path):
        p = tmp_path / "f.toml"
        p.write_bytes(b'a = "b"\n')
        assert load_toml(p) == {"a": "b"}

    def test_load_toml_parse_failure_is_gap(self, tmp_path: Path):
        p = tmp_path / "f.toml"
        p.write_bytes(b"this is = = not toml")
        with collect_read_diagnostics() as diags:
            assert load_toml(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "TOML" in diags[0].reason

    def test_load_toml_unreadable_is_gap(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "f.toml"
        p.write_bytes(b"a = 1\n")
        monkeypatch.setattr(Path, "open", lambda *a, **k: (_ for _ in ()).throw(OSError()))
        with collect_read_diagnostics() as diags:
            assert load_toml(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "could not be read" in diags[0].reason

    @pytest.mark.parametrize(
        "data",
        [
            # What a Windows shell redirect writes: UTF-16 LE with a BOM and
            # CRLF line endings.
            b"\xff\xfe" + 'a = "b"\r\n'.encode("utf-16-le"),
            b"\xfe\xff" + 'a = "b"\n'.encode("utf-16-be"),
            b"\xef\xbb\xbf" + b'a = "b"\n',
        ],
    )
    def test_load_toml_decodes_by_bom(self, tmp_path: Path, data):
        p = tmp_path / "f.toml"
        p.write_bytes(data)
        with collect_read_diagnostics() as diags:
            assert load_toml(p) == {"a": "b"}
        assert diags == []

    @pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"], ids=["no-bom", "utf8-bom"])
    @pytest.mark.parametrize(
        "body",
        [
            pytest.param(b'# Jos\xe9\na = "b"\n', id="stray-byte-in-a-comment"),
            pytest.param(b'a = "Jos\xe9"\n', id="stray-byte-in-a-value"),
            pytest.param(b'a = "b"\n\xff', id="trailing-byte"),
        ],
    )
    def test_load_toml_non_utf8_is_gap(self, tmp_path: Path, bom, body):
        # TOML must be UTF-8, so there is no latin-1 recovery: the file is not
        # valid TOML wherever the stray byte sits, with or without a UTF-8 BOM.
        p = tmp_path / "f.toml"
        p.write_bytes(bom + body)
        with collect_read_diagnostics() as diags:
            assert load_toml(p) is None
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [
            (p, "is not valid UTF-8, which TOML requires; skipped", True)
        ]

    def test_load_toml_reads_non_ascii_utf8(self, tmp_path: Path):
        # Control: non-ASCII content that is valid UTF-8 is read as written.
        p = tmp_path / "f.toml"
        p.write_bytes('a = "José"\n'.encode())
        with collect_read_diagnostics() as diags:
            assert load_toml(p) == {"a": "José"}
        assert diags == []

    def test_load_toml_undecodable_is_gap(self, tmp_path: Path):
        p = tmp_path / "f.toml"
        p.write_bytes(b"\xff\xfe\x52")
        with collect_read_diagnostics() as diags:
            assert load_toml(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "byte-order mark" in diags[0].reason

    @pytest.mark.parametrize(
        ("loader", "prefix", "opener", "core", "closer", "fmt"),
        [
            pytest.param(load_json, "", "[", "", "]", "JSON", id="json-arrays"),
            pytest.param(load_json, "", '{"a":', "1", "}", "JSON", id="json-objects"),
            pytest.param(load_toml, "a = ", "[", "", "]", "TOML", id="toml-arrays"),
            pytest.param(load_toml, "a = ", "{b = ", "1", "}", "TOML", id="toml-inline-tables"),
            pytest.param(load_yaml, "", "[", "", "]", "YAML", id="yaml-flow-sequences"),
            pytest.param(load_yaml, "", "{a: ", "1", "}", "YAML", id="yaml-flow-mappings"),
        ],
    )
    def test_document_nested_too_deeply_is_gap(
        self, tmp_path: Path, loader, prefix, opener, core, closer, fmt
    ):
        # A syntactically valid document nested past what the parser can
        # recurse through is a parse failure, not an uncaught RecursionError.
        p = tmp_path / "manifest"
        p.write_text(prefix + opener * _DEEP + core + closer * _DEEP + "\n", encoding="utf-8")
        with collect_read_diagnostics() as diags:
            assert loader(p) is None
        assert len(diags) == 1 and diags[0].is_gap
        assert diags[0].reason == f"is not valid {fmt}; skipped"

    @pytest.mark.parametrize(
        ("loader", "document", "fmt"),
        [
            pytest.param(load_json, '{"a": ' + "9" * 4301 + "}", "JSON", id="json-long-integer"),
            pytest.param(load_toml, "a = " + "9" * 4301, "TOML", id="toml-long-integer"),
            pytest.param(load_toml, "a = 2001-99-99", "TOML", id="toml-date"),
            pytest.param(load_yaml, "a: " + "9" * 4301, "YAML", id="yaml-long-integer"),
            pytest.param(load_yaml, "a: 2001-99-99", "YAML", id="yaml-date"),
            pytest.param(load_yaml, "a: 2001-01-01 99:99:99", "YAML", id="yaml-time"),
            pytest.param(load_yaml, "a: 2001-01-01T00:00:00+99:99", "YAML", id="yaml-offset"),
            pytest.param(load_yaml, "a: 1" + ":0" * 200 + ".0", "YAML", id="yaml-base-60-float"),
            pytest.param(load_yaml, 'a: "\\UFFFFFFFF"', "YAML", id="yaml-escape"),
            pytest.param(
                load_yaml, "%YAML 1." + "9" * 4301 + "\n---\na: b", "YAML", id="yaml-directive"
            ),
            # A tag forces a scalar into a constructor that was written for the
            # scalars the resolver would have sent it.
            pytest.param(load_yaml, "a: !!int x", "YAML", id="yaml-tagged-integer"),
            pytest.param(load_yaml, "a: !!int ''", "YAML", id="yaml-empty-integer"),
            pytest.param(load_yaml, "a: !!bool x", "YAML", id="yaml-tagged-boolean"),
            pytest.param(load_yaml, "a: !!timestamp x", "YAML", id="yaml-tagged-timestamp"),
        ],
    )
    def test_value_the_parser_cannot_convert_is_gap(self, tmp_path: Path, loader, document, fmt):
        # The document is well-formed; converting one value in it raises
        # something other than the parser's own error.
        p = tmp_path / "manifest"
        p.write_text(document + "\n", encoding="utf-8", newline="\n")
        with collect_read_diagnostics() as diags:
            assert loader(p) is None
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [
            (p, f"is not valid {fmt}; skipped", True)
        ]

    @pytest.mark.parametrize(
        ("name", "loader", "document"),
        [
            ("uv.lock", load_toml, "version = 0x" + "f" * 5000),
            ("pnpm-lock.yaml", load_yaml, "version: 0x" + "f" * 5000),
        ],
    )
    def test_version_too_long_to_print_is_unknown(self, tmp_path: Path, name, loader, document):
        # A hexadecimal integer has no digit limit when it is read, and one
        # when it is written out in decimal.
        p = tmp_path / name
        p.write_text(document + "\n", encoding="utf-8", newline="\n")
        data = loader(p)
        with collect_read_diagnostics() as diags:
            assert check_lockfile_version(p, data["version"], frozenset({1})) is True
        assert [(d.reason, d.is_gap) for d in diags] == [
            (
                "declares a lockfile version the parser does not know; read on a best-effort basis",
                False,
            )
        ]

    def test_load_yaml_ok(self, tmp_path: Path):
        p = tmp_path / "f.yaml"
        p.write_bytes(b"a: b\n")
        assert load_yaml(p) == {"a": "b"}

    def test_load_yaml_parse_failure_is_gap(self, tmp_path: Path):
        p = tmp_path / "f.yaml"
        p.write_bytes(b"a: [unterminated\n")
        with collect_read_diagnostics() as diags:
            assert load_yaml(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "YAML" in diags[0].reason

    def test_load_yaml_unreadable_returns_none(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "f.yaml"
        p.write_bytes(b"a: b\n")
        monkeypatch.setattr(Path, "open", lambda *a, **k: (_ for _ in ()).throw(OSError()))
        assert load_yaml(p) is None


_LINK = "is a symbolic link that does not lead to a file inside the scanned directory; skipped"
_NOT_REGULAR = "is not a regular file; skipped"


def _refused(*args: object, **kwargs: object) -> object:
    """Stand in for a call that must not be made."""
    raise AssertionError("opened")


class TestSymbolicLink:
    """A link is followed to a file inside the scanned directory, and nowhere else."""

    @staticmethod
    def _read(project: Path, path: Path) -> tuple[bytes | None, list[str]]:
        """Read ``path`` in a scan of ``project``; return the bytes and the gaps on it."""
        with collect_read_diagnostics() as diags, scan_scope(project, frozenset()):
            data = read_bytes(path)
        assert all(d.is_gap and d.path == path for d in diags)
        return data, [d.reason for d in diags]

    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        """A project with a file to link to, and one beside it that is not part of it."""
        project = tmp_path / "project"
        _write(project / "shared" / "base.txt", "inside")
        _write(project / "app" / "own.txt", "own")
        _write(tmp_path / "outside" / "base.txt", "outside")
        return project

    def test_link_to_a_file_inside_is_read(self, project, monkeypatch):
        link = project / "app" / "requirements.txt"
        prefix = "\\\\?\\" if os.name == "nt" else ""
        for target in (
            "own.txt",
            "./own.txt",
            "../shared/base.txt",
            "../../project/shared/base.txt",  # out and back in
            str(project / "shared" / "base.txt"),
            prefix + str(project / "shared" / "base.txt"),
        ):
            with monkeypatch.context() as patch:
                _link(patch, {link: target})
                expected = b"own" if target.endswith("own.txt") else b"inside"
                assert self._read(project, link) == (expected, []), target

    def test_link_through_other_links_is_read(self, project, monkeypatch):
        # ``..`` after a linked directory is the parent of what it links to.
        link = project / "requirements.txt"
        _write(project / "deep" / "er" / "leaf" / "x.txt", "")
        _write(project / "deep" / "er" / "found.txt", "deep")
        links = {
            link: "second",
            project / "second": "linked/../found.txt",
            project / "linked": "deep/er/leaf",
        }
        _link(monkeypatch, links)
        assert self._read(project, link) == (b"deep", [])

    @pytest.mark.parametrize(
        "target",
        [
            "../outside/base.txt",
            "../../../../../../../../../../../../../../etc/hostname",
            "/etc/hostname",
            "/dev/zero",
            "..",
            "/",
            # Without the drive-relative value, which pathlib joins as a relative one.
            *(v for v in _NON_RELATIVE_PATH_VALUES if v != "C:example.invalid"),
        ],
    )
    def test_link_out_of_the_scanned_directory_is_a_gap(self, project, monkeypatch, target):
        if os.name != "nt" and ("\\" in target or target.startswith("C:")):
            pytest.skip("a relative name on this system")
        link = project / "requirements.txt"
        _link(monkeypatch, {link: target})
        real_stat = Path.stat
        looked_at = []

        def recorded(self, *, follow_symlinks=True):
            looked_at.append(self)
            return real_stat(self, follow_symlinks=follow_symlinks)

        monkeypatch.setattr(Path, "stat", recorded)
        monkeypatch.setattr(Path, "open", _refused)
        assert self._read(project, link) == (None, [_LINK])
        # What the link names is not even looked at: it can be a share.
        assert set(looked_at) <= {link, project}

    def test_link_to_an_absolute_path_outside_is_a_gap(self, project, monkeypatch):
        link = project / "requirements.txt"
        _link(monkeypatch, {link: str(project.parent / "outside" / "base.txt")})
        assert self._read(project, link) == (None, [_LINK])

    def test_link_through_a_directory_link_that_leaves_is_a_gap(self, project, monkeypatch):
        link = project / "requirements.txt"
        _link(monkeypatch, {link: "linked/base.txt", project / "linked": "../outside"})
        assert self._read(project, link) == (None, [_LINK])

    def test_links_in_a_circle_are_a_gap(self, project, monkeypatch):
        link = project / "requirements.txt"
        _link(monkeypatch, {link: "other", project / "other": "requirements.txt"})
        assert self._read(project, link) == (None, [_LINK])

    def test_link_to_nothing_is_a_gap(self, project, monkeypatch):
        link = project / "requirements.txt"
        _link(monkeypatch, {link: "missing.txt"})
        reason = "could not be read (FileNotFoundError); skipped"
        assert self._read(project, link) == (None, [reason])

    @pytest.mark.parametrize("target", ["shared", "."])
    def test_link_to_a_directory_is_a_gap(self, project, monkeypatch, target):
        link = project / "requirements.txt"
        _link(monkeypatch, {link: target})
        assert self._read(project, link) == (None, [_NOT_REGULAR])

    def test_no_link_is_followed_outside_a_scan(self, project, monkeypatch):
        link = project / "requirements.txt"
        _link(monkeypatch, {link: "app/own.txt"})
        with collect_read_diagnostics() as diags:
            assert read_bytes(link) is None
        assert [d.reason for d in diags] == [_LINK]

    def test_every_stage_of_a_scan_follows_links(self, tmp_path, monkeypatch):
        manifest = _write(
            tmp_path / "files" / "manifest",
            '{"name": "acme/app", "license": "MIT", "require": {"acme/lib": "^1.0"}}',
        )
        lock = _write(
            tmp_path / "files" / "lock",
            '{"packages": [{"name": "acme/lib", "version": "1.2.0", "license": ["MIT"]}]}',
        )
        links = {
            _write(tmp_path / "composer.json", ""): str(manifest),
            _write(tmp_path / "composer.lock", ""): str(lock),
        }
        _link(monkeypatch, links)
        assert detect_project_license(tmp_path).license == "MIT"
        assert _resolve(tmp_path) == ({("acme/lib", "==1.2.0", DependencyGroup.PROD)}, [])
        assert list(read_composer_lock_licenses(project_path=tmp_path).values()) == ["MIT"]

    def test_real_link(self, project):
        inside, outside = project / "requirements.txt", project / "requirements-dev.txt"
        try:
            inside.symlink_to("shared/base.txt")
            outside.symlink_to("../outside/base.txt")
        except OSError:
            pytest.skip("this user may not create symbolic links")
        assert self._read(project, inside) == (b"inside", [])
        assert self._read(project, outside) == (None, [_LINK])


class TestFileThatIsNotRegular:
    @pytest.mark.parametrize("kind", [stat.S_IFIFO, stat.S_IFCHR, stat.S_IFSOCK, stat.S_IFDIR])
    def test_is_a_gap_and_is_not_opened(self, tmp_path, monkeypatch, kind):
        manifest = _write(tmp_path / "requirements.txt", "x")
        _patch_stat(monkeypatch, lambda path, _real: SimpleNamespace(st_mode=kind | 0o644))
        monkeypatch.setattr(Path, "open", _refused)
        with collect_read_diagnostics() as diags:
            assert read_bytes(manifest) is None
        assert [(d.path, d.reason, d.is_gap) for d in diags] == [(manifest, _NOT_REGULAR, True)]

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes in the filesystem")
    def test_real_pipe(self, tmp_path):
        os.mkfifo(tmp_path / "requirements.txt")
        with collect_read_diagnostics() as diags:
            assert discover_all_dependencies(tmp_path)[0] == []
        assert [d.reason for d in diags] == [_NOT_REGULAR]


class TestManifestSizeCap:
    """Reading a file stops past ``_MAX_MANIFEST_BYTES``, and the file is a gap: the
    size-cap sibling of the http-layer decompression-bomb guard. Patched to a
    few bytes so the test needs only a tiny file.
    """

    def test_read_bytes_over_cap_is_gap(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "big.lock"
        p.write_bytes(b"x" * 64)
        monkeypatch.setattr("licenseal.discovery._read._MAX_MANIFEST_BYTES", 16)
        with collect_read_diagnostics() as diags:
            assert read_bytes(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "size cap" in diags[0].reason

    def test_file_at_the_cap_is_read(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "big.lock"
        p.write_bytes(b"x" * 64)
        monkeypatch.setattr("licenseal.discovery._read._MAX_MANIFEST_BYTES", 64)
        assert read_bytes(p) == b"x" * 64

    def test_bytes_read_are_counted_not_the_reported_size(self, tmp_path: Path, monkeypatch):
        # A kernel file reports no size, and a file can grow while it is read.
        p = _write(tmp_path / "requirements.txt", "")
        chunks = itertools.count()

        class Endless(io.RawIOBase):
            def read(self, size: int = -1) -> bytes:
                next(chunks)
                return b"x" * size

        monkeypatch.setattr(Path, "open", lambda *a, **k: Endless())
        monkeypatch.setattr("licenseal.discovery._read._MAX_MANIFEST_BYTES", 64)
        monkeypatch.setattr("licenseal.discovery._read._CHUNK_BYTES", 16)
        with collect_read_diagnostics() as diags:
            assert read_bytes(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "size cap" in diags[0].reason
        assert next(chunks) == 5

    def test_load_toml_over_cap_is_gap(self, tmp_path: Path, monkeypatch):
        p = tmp_path / "big.toml"
        p.write_bytes(b'a = "b"\n' * 8)
        monkeypatch.setattr("licenseal.discovery._read._MAX_MANIFEST_BYTES", 4)
        with collect_read_diagnostics() as diags:
            assert load_toml(p) is None
        assert len(diags) == 1 and diags[0].is_gap and "size cap" in diags[0].reason


class TestRecordHelpers:
    def test_record_parse_failure(self, tmp_path: Path):
        with collect_read_diagnostics() as diags:
            record_parse_failure(tmp_path / "x.xml", "XML")
        assert len(diags) == 1
        assert diags[0].is_gap and "not valid XML" in diags[0].reason

    def test_record_walk_error(self, tmp_path: Path):
        with collect_read_diagnostics() as diags:
            record_walk_error(tmp_path / "data", PermissionError("denied"))
        assert [(d.path, d.is_gap) for d in diags] == [(tmp_path / "data", True)]
        assert "could not be traversed (PermissionError)" in diags[0].reason


class TestRejectedPathReference:
    """Paths written inside a manifest are followed only when relative. The
    verdict is lexical, so it is identical on every platform and involves no
    filesystem call.
    """

    @pytest.mark.parametrize("value", _NON_RELATIVE_PATH_VALUES)
    def test_non_relative_value_rejected_as_gap(self, tmp_path: Path, monkeypatch, value):
        manifest = tmp_path / "manifest"
        calls = _record_path_io(monkeypatch, "example.invalid")
        with collect_read_diagnostics() as diags:
            assert rejected_path_reference(manifest, value) is True
        assert calls == []
        assert len(diags) == 1
        # The gap names the manifest that carried the value, not the value's target.
        assert diags[0].path == manifest
        assert diags[0].is_gap
        assert "not a relative path" in diags[0].reason
        assert repr(value) in diags[0].reason

    @pytest.mark.parametrize(
        "value",
        [
            "Versions.props",
            "./sub",
            ".",
            "",
            "build/Common.props",
            r"build\Common.props",
            "../sibling",
            r"..\..\shared\Common.props",
            # A colon past the second character is not a drive qualifier.
            "sub/a:b",
        ],
    )
    def test_relative_value_accepted(self, tmp_path: Path, value):
        with collect_read_diagnostics() as diags:
            assert rejected_path_reference(tmp_path / "manifest", value) is False
        assert diags == []

    def test_any_character_before_a_colon_is_a_drive(self, tmp_path: Path):
        # Windows path parsing treats any single character followed by a
        # colon as a drive, not only ASCII letters.
        assert rejected_path_reference(tmp_path / "manifest", "1:/target") is True
