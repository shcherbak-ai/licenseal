"""Dependencies that do not come from a package registry.

A dependency declared from a git repository, a direct URL, or a path outside
the scanned directory is one UNKNOWN row that carries its origin. No registry
is asked about it under any name, and a review keyed on the origin clears it.
A path inside the scanned directory is the project's own code and is no row.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
import httpx
import pytest
import respx
from click.testing import CliRunner

from licenseal.cli import main
from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._origin import (
    UNRECORDED,
    git_origin,
    hosted_git_origin,
    path_origin,
    strip_credentials,
    url_origin,
)
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery._walk import scan_scope
from licenseal.discovery.npm._specs import npm_spec_origin, published_spec_origin
from licenseal.discovery.python import published_reference_origin
from licenseal.discovery.r._remotes import read_remotes
from licenseal.models import Dependency, Ecosystem, LicenseInfo
from licenseal.review import (
    REVIEW_FILE_NAME,
    FlaggedEntry,
    apply_reviewed_licenses,
    flagged_entries_from_json_report,
    info_review_keys,
    load_review_file,
    merge_review_template,
    render_review_template,
    review_key,
    source_review_key,
)
from licenseal.transitive import resolve_transitive
from tests._helpers import (
    _check_json,
    _dirs,
    _file_diagnostics,
    _link,
    _mock_cran,
    _mock_gem,
    _mock_hex,
    _no_registry,
    _record_path_io,
    _shown_keys,
    _write,
)

# What a manifest is recorded with when it declares an off-registry
# dependency and no lockfile holds a row for it.
_UNRECORDED_SOURCE = (
    "declares off-registry dependencies that no lockfile records; "
    "what they depend on is not in this report"
)


def _refuse_everything_else() -> None:
    """Answer 404 to any request no earlier route matched, so that it is on record."""
    respx.route(url__regex=r"https://.*").mock(return_value=httpx.Response(404))


def _requests_mentioning(*names: str) -> list[str]:
    """URL of every request made whose URL or body mentions one of ``names``."""
    hits: list[str] = []
    for call in respx.calls:
        request = call.request
        text = f"{request.url} {request.content.decode('utf-8', 'replace')}".lower()
        hits += [str(request.url) for name in names if name.lower() in text]
    return hits


def _rows(data: dict) -> dict[str, dict]:
    return {dep["name"]: dep for dep in data["dependencies"]}


# --------------------------------------------------------------- origin strings


class TestOriginStrings:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://example.org/a/b.git", "https://example.org/a/b.git"),
            ("https://token@example.org/a/b.git", "https://example.org/a/b.git"),
            ("https://user:p%40ss@example.org/a/b.git", "https://example.org/a/b.git"),
            ("ssh://git@example.org/a/b.git", "ssh://example.org/a/b.git"),
            ("git@example.org:a/b.git", "example.org:a/b.git"),
            ("git@user:pw@host:a/b.git", "host:a/b.git"),
            # A protocol that is not known, and the package it is given for.
            ("patch:leaf@npm:1.0.0", "patch:leaf@npm:1.0.0"),
            (
                "https://example.org/pkg.whl?token=s3cret#sha256=ab",
                "https://example.org/pkg.whl#sha256=ab",
            ),
            ("  https://example.org/x  ", "https://example.org/x"),
            ("../relative/path", "../relative/path"),
            # An ``@`` after the host is part of the path, not user-info.
            ("https://example.org/a/b@v1", "https://example.org/a/b@v1"),
            # A mirror that takes the URL it serves as its path.
            (
                "https://mirror.example/https://user:pw@example.org/p.tgz",
                "https://mirror.example/https://example.org/p.tgz",
            ),
        ],
    )
    def test_strip_credentials(self, url, expected):
        assert strip_credentials(url) == expected

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            # A password before a host that has no domain.
            ("git@user:pw@host:a/b.git", "git+host:a/b.git"),
            ("git+user:pw@host/a/b.git", "git+host/a/b.git"),
            (r"user:p@w@host\a\b.git", r"git+host\a\b.git"),
            # No password: a repository at the root of its host, and a drive.
            ("git@host:repo@v1", "git+host:repo@v1"),
            (r"C:\repos\a@b", r"git+C:\repos\a@b"),
        ],
    )
    def test_the_address_of_a_repository_loses_a_password(self, url, expected):
        assert git_origin(url) == expected

    def test_git_origin(self):
        assert git_origin("https://example.org/r.git") == "git+https://example.org/r.git"
        assert (
            git_origin("https://example.org/r.git", " abc ") == "git+https://example.org/r.git@abc"
        )
        # A prefix already on the URL is not doubled, and names the VCS.
        assert git_origin("git+https://t@example.org/r.git", "v1") == (
            "git+https://example.org/r.git@v1"
        )
        assert git_origin("hg+https://example.org/r", "tip") == "hg+https://example.org/r@tip"
        assert git_origin("https://example.org/r", vcs="svn") == "svn+https://example.org/r"

    def test_url_origin(self):
        assert url_origin("https://u:p@example.org/p.tgz") == "https://example.org/p.tgz"
        assert url_origin("https://example.org/p.tgz", "sha512-xyz") == (
            "https://example.org/p.tgz#sha512-xyz"
        )
        # A recorded hash replaces a fragment; without one the fragment stays.
        assert url_origin("https://example.org/p.tgz#sha1", "sha512-xyz") == (
            "https://example.org/p.tgz#sha512-xyz"
        )
        assert url_origin("https://example.org/p.tgz#sha256=ab") == (
            "https://example.org/p.tgz#sha256=ab"
        )

    def test_hosted_git_origin(self):
        assert hosted_git_origin("github.com", " /me/repo/ ", "v2") == (
            "git+https://github.com/me/repo@v2"
        )

    def test_path_to_a_directory_the_scan_walks_is_own_code(self, tmp_path):
        nested = tmp_path / "services" / "api"
        _dirs(tmp_path, "services/api/lib/x", "services/shared")
        for written in (".", "./lib", "lib/x", "..", "../shared", "file:../shared", "file:."):
            assert path_origin(written, nested, tmp_path) is None, written
        # An empty path is the directory of the file that holds it.
        assert path_origin("  ", nested, tmp_path) is None

    def test_path_inside_the_scanned_directory_that_the_scan_does_not_read(self, tmp_path):
        _dirs(tmp_path, "libs", "vendor/kept", "third_party/sub/crate", "tools/env/lib")
        (tmp_path / "libs" / "pkg-1.0.tar.gz").write_bytes(b"")
        (tmp_path / "third_party" / "sub" / ".git").write_text("gitdir: elsewhere\n")
        (tmp_path / "tools" / "env" / "pyvenv.cfg").write_text("")
        for written in (
            "libs/pkg-1.0.tar.gz",  # an archive: a file is not scanned
            "vendor",  # a name the walk skips, and what is under it
            "vendor/kept",
            "third_party/sub",  # a nested repository, and what is under it
            "third_party/sub/crate",
            "tools/env",  # a virtualenv
            "tools/env/lib",
            "libs/missing",  # not there
        ):
            assert path_origin(written, tmp_path, tmp_path) == written, written
        assert path_origin("third_party", tmp_path, tmp_path) is None
        assert path_origin("tools", tmp_path, tmp_path) is None

    def test_path_into_an_excluded_directory_is_not_own_code(self, tmp_path):
        _dirs(tmp_path, "generated/client", "kept")
        assert path_origin("generated/client", tmp_path, tmp_path) is None
        with scan_scope(tmp_path, frozenset({(tmp_path / "generated").resolve()})):
            assert path_origin("generated/client", tmp_path, tmp_path) == "generated/client"
            assert path_origin("generated", tmp_path, tmp_path) == "generated"
            assert path_origin("kept", tmp_path, tmp_path) is None
        # The exclusions end with the scan they belong to.
        assert path_origin("generated", tmp_path, tmp_path) is None
        with scan_scope(tmp_path, frozenset({tmp_path.resolve()})):
            assert path_origin("kept", tmp_path, tmp_path) == "kept"

    def test_path_through_a_link(self, tmp_path, monkeypatch):
        # A link is followed to a directory the scan reads. What one that
        # leads out of the scan names is not looked at: it can be a share.
        project = tmp_path / "project"
        _dirs(project, "libs/a")
        _dirs(tmp_path, "elsewhere/a")
        links = {
            project / "inside": "libs",
            project / "outside": "../elsewhere",
            project / "circle": "circle",
        }
        if sys.platform == "win32":
            # Anywhere else this is a file name, of the scanned directory.
            links[project / "share"] = r"\\example.invalid\share"
        _link(monkeypatch, links)
        looked_at = _record_path_io(monkeypatch, "elsewhere")
        assert path_origin("inside/a", project, project) is None
        for written in ("outside/a", "share/a", "circle/a", "../elsewhere/a"):
            assert path_origin(written, project, project) == written
        assert not [path for _, path in looked_at if "elsewhere" in path or "example" in path]

    def test_path_outside_the_scanned_directory_is_reported_as_written(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        for written in ("..", "../sibling", "../../elsewhere/pkg", r"..\sibling"):
            assert path_origin(written, project, project) == written, written
        assert path_origin("file:../sibling", project, project) == "../sibling"

    @pytest.mark.parametrize(
        ("written", "expected"),
        [
            ("/opt/pkgs/a", "/opt/pkgs/a"),
            ("~/pkgs/a", "~/pkgs/a"),
            (r"C:\pkgs\a", r"C:\pkgs\a"),
            ("C:pkgs", "C:pkgs"),
            (r"\\example.invalid\share\a", r"\\example.invalid\share\a"),
            ("//example.invalid/share/a", "//example.invalid/share/a"),
            ("file:///opt/pkgs/a.whl", "/opt/pkgs/a.whl"),
            ("file://localhost/opt/pkgs/a.whl", "/opt/pkgs/a.whl"),
        ],
    )
    def test_rooted_path_is_never_resolved(self, tmp_path, monkeypatch, written, expected):
        def _refuse(self, *args, **kwargs):
            raise AssertionError(f"resolve() called on {self}")

        monkeypatch.setattr(Path, "resolve", _refuse)
        assert path_origin(written, tmp_path, tmp_path) == expected

    def test_path_the_filesystem_cannot_resolve_is_not_own_code(self, tmp_path, monkeypatch):
        def _fail(self, *args, **kwargs):
            raise OSError("link loop")

        monkeypatch.setattr(Path, "resolve", _fail)
        assert path_origin("loop/pkg", tmp_path, tmp_path) == "loop/pkg"


class TestNpmSpecOrigin:
    @pytest.mark.parametrize(
        ("spec", "expected"),
        [
            ("^1.2.3", ""),
            ("latest", ""),
            ("1.x || >=2.5.0", ""),
            ("", ""),
            ("@scope/name", ""),
            ("./local", ""),
            ("../local#x", ""),
            ("git+https://tok@example.org/a/b.git", "git+https://example.org/a/b.git"),
            ("git+https://example.org/a/b.git#v1.0", "git+https://example.org/a/b.git@v1.0"),
            ("git+ssh://git@example.org:a/b.git#abc", "git+ssh://example.org:a/b.git@abc"),
            ("git://example.org/a/b.git#semver:^1", "git+git://example.org/a/b.git@semver:^1"),
            ("ssh://git@example.org/a/b.git#abc", "git+ssh://example.org/a/b.git@abc"),
            ("git@example.org:a/b.git#v2", "git+example.org:a/b.git@v2"),
            ("https://example.org/a/b.git#abc", "git+https://example.org/a/b.git@abc"),
            ("https://example.org/a/b-1.0.tgz", "https://example.org/a/b-1.0.tgz"),
            ("http://u:p@example.org/b.tgz?x=1", "http://example.org/b.tgz"),
            ("github:me/repo", "git+https://github.com/me/repo"),
            ("github:me/repo#main", "git+https://github.com/me/repo@main"),
            ("gitlab:me/repo#v1", "git+https://gitlab.com/me/repo@v1"),
            ("bitbucket:me/repo", "git+https://bitbucket.org/me/repo"),
            ("gist:0123abc", "git+https://gist.github.com/0123abc"),
            ("me/repo", "git+https://github.com/me/repo"),
            ("me/repo#feature/x", "git+https://github.com/me/repo@feature/x"),
        ],
    )
    def test_spec(self, spec, expected):
        assert npm_spec_origin(spec) == expected


class TestRemotesField:
    def _read(self, tmp_path, value: str, *declared: str):
        project = tmp_path / "project"
        _dirs(project, "pkgs/inside")
        return read_remotes(value, set(declared), project, project)

    @pytest.mark.parametrize(
        ("entry", "name", "origin"),
        [
            ("me/plain", "plain", "git+https://github.com/me/plain"),
            ("github::me/tagged@v1.0", "tagged", "git+https://github.com/me/tagged@v1.0"),
            ("GitHub::me/tagged@v1.0", "tagged", "git+https://github.com/me/tagged@v1.0"),
            ("me/pulled#12", "pulled", "git+https://github.com/me/pulled"),
            # The package is in a directory of the repository.
            ("me/mono/subdir@abc", "mono", "git+https://github.com/me/mono@abc"),
            ("me/mono/pkgs/subdir@abc", "subdir", "git+https://github.com/me/mono@abc"),
            ("me/mono/R-package", "mono", "git+https://github.com/me/mono"),
            # The address of a repository, or of one of its pages.
            ("https://github.com/me/page", "page", "git+https://github.com/me/page"),
            ("https://github.com/me/page/", "page", "git+https://github.com/me/page"),
            ("https://github.com/me/page.git", "page", "git+https://github.com/me/page"),
            ("https://github.com/me/page@v1", "page", "git+https://github.com/me/page@v1"),
            (
                "https://github.com/me/page/tree/feature/x",
                "page",
                "git+https://github.com/me/page@feature/x",
            ),
            (
                "https://github.com/me/page/releases/tag/v1",
                "page",
                "git+https://github.com/me/page@v1",
            ),
            ("github::https://github.com/me/page", "page", "git+https://github.com/me/page"),
            ("git@github.com:me/scp.git", "scp", "git+https://github.com/me/scp"),
            ("git@github.com:me/scp.git@v2", "scp", "git+https://github.com/me/scp@v2"),
            ("git@git.example.org:me/scp.git", "scp", "git+git.example.org:me/scp.git"),
            ("https://git.example.org/me/web", "web", "git+https://git.example.org/me/web"),
            # A type with the host of the site or of its API.
            (
                "github@github.example.org::me/own",
                "own",
                "git+https://github.example.org/me/own",
            ),
            (
                "github@https://api.github.example.org/api/v3::me/own@v1",
                "own",
                "git+https://github.example.org/me/own@v1",
            ),
            (
                "gitlab@git.example.org::team/own",
                "own",
                "git+https://git.example.org/team/own",
            ),
            ("gitlab::team/glpkg@main", "glpkg", "git+https://gitlab.com/team/glpkg@main"),
            # A project in nested groups, and a directory of one.
            ("gitlab::team/r/glpkg", "glpkg", "git+https://gitlab.com/team/r/glpkg"),
            ("gitlab::team/r/mono/-/sub", "sub", "git+https://gitlab.com/team/r/mono"),
            (
                "https://gitlab.com/team/r/glpkg/-/tree/main",
                "glpkg",
                "git+https://gitlab.com/team/r/glpkg@main",
            ),
            ("bitbucket::team/bbpkg", "bbpkg", "git+https://bitbucket.org/team/bbpkg"),
            (
                "git::https://tok@example.org/repos/gitpkg.git@v2",
                "gitpkg",
                "git+https://example.org/repos/gitpkg.git@v2",
            ),
            (
                "git::https://example.org/repos/gitpkg.git@feature/x",
                "gitpkg",
                "git+https://example.org/repos/gitpkg.git@feature/x",
            ),
            (
                "git::git@example.org:repos/gitpkg.git@v2",
                "gitpkg",
                "git+example.org:repos/gitpkg.git@v2",
            ),
            (
                "git::https://example.org/repos/bare.git",
                "bare",
                "git+https://example.org/repos/bare.git",
            ),
            ("git::../beside/gitpkg@v2", "gitpkg", "git+../beside/gitpkg@v2"),
            (
                "svn::https://example.org/svn/svnpkg",
                "svnpkg",
                "svn+https://example.org/svn/svnpkg",
            ),
            (
                "url::https://example.org/src/urlpkg_1.0.tar.gz?token=s3cret",
                "urlpkg",
                "https://example.org/src/urlpkg_1.0.tar.gz",
            ),
            (
                "https://example.org/src/urlpkg_1.0.tar.gz",
                "urlpkg",
                "https://example.org/src/urlpkg_1.0.tar.gz",
            ),
            (
                "url::https://github.com/me/urlpkg/archive/HEAD.zip",
                "urlpkg",
                "https://github.com/me/urlpkg/archive/HEAD.zip",
            ),
            ("local::../outside", "outside", "../outside"),
            ("../outside", "outside", "../outside"),
            (r"local::..\outside", "outside", r"..\outside"),
            ("local::pkgs/inside", "inside", None),
            ("bioc::release/BiocPkg", "biocpkg", "Bioconductor"),
            ("bioc::user:pw@3.18/Private#abc", "private", "Bioconductor"),
            ("renamed=me/other-repo", "renamed", "git+https://github.com/me/other-repo"),
            # Neither the user nor the query of a URL is part of an origin.
            (
                "https://me:s3@cret@github.com/me/page@v1",
                "page",
                "git+https://github.com/me/page@v1",
            ),
            (
                "git::https://me:s3@cret@example.org/repos/gitpkg@v1",
                "gitpkg",
                "git+https://example.org/repos/gitpkg@v1",
            ),
            ("git::https://s3cret@/gitpkg", "gitpkg", "git+https:///gitpkg"),
            (
                "git::https://example.org/repos/gitpkg.git@v1?token=s3cret",
                "gitpkg",
                "git+https://example.org/repos/gitpkg.git@v1",
            ),
            (
                "https://github.com/me/page/tree/main?token=s3cret",
                "page",
                "git+https://github.com/me/page@main",
            ),
            ("git::git@example.org:gitpkg.git", "gitpkg", "git+example.org:gitpkg.git"),
            ("github::https://s3cret@/me/page", "page", UNRECORDED),
            # Types that are not a known source, and a repository without its owner.
            ("odd::thing", "thing", UNRECORDED),
            ("github::thing", "thing", UNRECORDED),
        ],
    )
    def test_entry(self, tmp_path, entry, name, origin):
        remotes = self._read(tmp_path, entry, name, "other")
        assert remotes == ({name: origin}, [], True)

    @pytest.mark.parametrize(
        ("repository", "package"),
        [
            ("r-pkgname", "pkgname"),
            ("pkgname-r", "pkgname"),
            ("PkgName.R", "pkgname"),
            ("r-package-pkgname", "pkgname"),
            ("graph-tool", "graph.tool"),
            ("graph_tool", "graphtool"),
        ],
    )
    def test_repository_that_is_not_named_exactly_as_the_package(
        self, tmp_path, repository, package
    ):
        remotes = self._read(tmp_path, f"me/{repository}", package, "other")
        assert remotes.origins == {package: f"git+https://github.com/me/{repository}"}
        assert remotes.unmatched == []

    @pytest.mark.parametrize(
        ("entry", "name"),
        [
            ("cran::FromCran", "fromcran"),
            ("cran::fromcran@1.0.0", "fromcran"),
            ("standard::fromcran", "fromcran"),
            ("any::fromcran", "fromcran"),
            ("fromcran", "fromcran"),
            ("a=fromcran", "a"),
        ],
    )
    def test_entry_for_a_cran_package(self, tmp_path, entry, name):
        assert self._read(tmp_path, entry, "fromcran", "a") == ({name: ""}, [], True)

    @pytest.mark.parametrize(
        ("entry", "unmatched"),
        [
            ("me/analysis", ("analysis", "git+https://github.com/me/analysis")),
            ("me/pkgname-tools", ("pkgname-tools", "git+https://github.com/me/pkgname-tools")),
            ("me/mono/r", ("mono", "git+https://github.com/me/mono")),
            ("pkgname/analysis", ("analysis", "git+https://github.com/pkgname/analysis")),
            ("local::../elsewhere", ("elsewhere", "../elsewhere")),
            ("odd::thing", ("thing", UNRECORDED)),
            ("odd::s3cret@example.org:thing", ("thing", UNRECORDED)),
        ],
    )
    def test_entry_that_matches_no_dependency(self, tmp_path, entry, unmatched):
        assert self._read(tmp_path, entry, "pkgname") == ({}, [unmatched], True)

    def test_name_two_dependencies_share_is_not_guessed(self, tmp_path):
        remotes = self._read(tmp_path, "me/graph-tool", "graph.tool", "graphtool")
        assert remotes == ({}, [("graph-tool", "git+https://github.com/me/graph-tool")], True)

    def test_entry_for_no_dependency_when_each_one_has_its_own(self, tmp_path):
        value = "me/analysis, me/pkgname"
        origins = {"pkgname": "git+https://github.com/me/pkgname"}
        assert self._read(tmp_path, value, "pkgname") == (origins, [], True)

    @pytest.mark.parametrize(
        "entry", ["pkgother=me/analysis", "bioc::pkgother", "local::pkgs/inside", "local::."]
    )
    def test_entry_known_not_to_be_for_a_dependency(self, tmp_path, entry):
        assert self._read(tmp_path, entry, "pkgname") == ({}, [], True)

    def test_entries_without_a_comma_between_them(self, tmp_path):
        remotes = self._read(tmp_path, "me/one me/two@v1 # note", "one", "two")
        assert remotes == (
            {"one": "git+https://github.com/me/one", "two": "git+https://github.com/me/two@v1"},
            [],
            False,
        )

    @pytest.mark.parametrize(
        "entry", ["url::", "github::", "bioc::", "local::..", "git::https://s3cret@example.org"]
    )
    def test_entry_that_names_nothing(self, tmp_path, entry):
        assert self._read(tmp_path, entry, "pkgname") == ({}, [], False)

    @pytest.mark.parametrize("value", ["", " , ,", "\n"])
    def test_no_entries(self, tmp_path, value):
        assert self._read(tmp_path, value, "pkgname") == ({}, [], True)


class TestOffRegistryReason:
    def test_reason_names_the_origin(self):
        from licenseal.analysis.compatibility import check_compatibility

        result = check_compatibility("MIT", _info(origin="git+https://example.org/edge.git@abc"))
        assert result.reason == (
            "edge comes from an off-registry source (git+https://example.org/edge.git@abc); "
            "its license is not looked up — manual review required"
        )

    def test_very_long_origin_is_capped_in_the_reason(self):
        from licenseal.analysis.compatibility import check_compatibility

        origin = "https://example.org/" + "a" * 500 + "  spaced\nout"
        result = check_compatibility("MIT", _info(origin=origin))
        shown = result.reason.split("(", 1)[1].split(")", 1)[0]
        assert len(shown) == 200
        assert shown.endswith("…")
        assert shown.startswith("https://example.org/aaaa")
        # The row keeps the whole string.
        assert result.license_info.dependency.origin == origin


# ------------------------------------------------------------------ review keys


def _info(
    name: str = "edge", *, origin: str = "", version: str = "1.0.0", eco: Ecosystem = Ecosystem.RUBY
) -> LicenseInfo:
    return LicenseInfo(
        dependency=Dependency(name, f"=={version}" if version else "", eco, origin=origin),
        license_id="UNKNOWN",
        license_raw="",
        resolved_version=version,
    )


_ORIGIN = "git+https://example.org/edge.git@0123abc"


class TestSourceReviewKey:
    def test_key_holds_ecosystem_canonical_name_and_origin(self):
        key = source_review_key(Ecosystem.PYTHON, "My_Pkg", f"  {_ORIGIN} ")
        assert str(key) == f"off-registry python:my-pkg from {_ORIGIN}"
        # A gem name keeps its case; a NuGet id does not.
        ruby, dotnet = (source_review_key(eco, "Edge", _ORIGIN) for eco in ("ruby", "dotnet"))
        assert str(ruby) == f"off-registry ruby:Edge from {_ORIGIN}"
        assert str(dotnet) == f"off-registry dotnet:edge from {_ORIGIN}"

    def test_info_keys_by_kind_of_row(self):
        # An off-registry row has the key of its version, then the key of
        # every version from its source.
        every_version = f"off-registry ruby:edge from {_ORIGIN}"
        assert _shown_keys(info_review_keys(_info(origin=_ORIGIN))) == [
            f"off-registry ruby:edge@1.0.0 from {_ORIGIN}",
            every_version,
        ]
        assert _shown_keys(info_review_keys(_info(origin=_ORIGIN, version=""))) == [every_version]
        assert _shown_keys(info_review_keys(_info())) == ["ruby:edge@1.0.0"]
        assert info_review_keys(_info(version="")) == ()

    def test_no_package_or_version_text_makes_a_registry_key_equal_a_source_key(self):
        crafted = review_key("ruby", f"edge from {_ORIGIN.rsplit('@', 1)[0]}", "0123abc")
        assert crafted != source_review_key("ruby", "edge", _ORIGIN)
        # Not when nothing is left of the source either.
        assert review_key("ruby", "edge", "1.0") != source_review_key("ruby", "edge", " ", "1.0")

    @pytest.mark.parametrize(
        ("one", "other"),
        [
            (("npm", "edge", _ORIGIN, "3.0.0"), ("npm", "edge@3.0.0", _ORIGIN)),
            (("npm", "@s/x", _ORIGIN, "1.0.0"), ("npm", "", _ORIGIN, "s/x@1.0.0")),
            (("npm", "a", f"b from {_ORIGIN}"), ("npm", "a from b", _ORIGIN)),
        ],
    )
    def test_two_rows_with_one_text_have_two_keys(self, one, other):
        assert str(source_review_key(*one)) == str(source_review_key(*other))
        assert source_review_key(*one) != source_review_key(*other)


def _review_file(tmp_path: Path, body: str) -> Path:
    return _write(tmp_path / REVIEW_FILE_NAME, body)


class TestLoadReviewFileWithSource:
    def test_source_entry_needs_no_version(self, tmp_path):
        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "ruby"
            package = "Edge"
            source = "{_ORIGIN}"
            license = "MIT"
            note = "read LICENSE at that commit"
            """,
        )
        contents = load_review_file(tmp_path)
        key = f"off-registry ruby:Edge from {_ORIGIN}"
        assert _shown_keys(contents.licenses) == {key: "MIT"}
        assert _shown_keys(contents.notes) == {key: "read LICENSE at that commit"}

    def test_source_entry_can_also_name_a_version(self, tmp_path):
        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            version = " 1.0.0 "
            source = "{_ORIGIN}"
            license = ""
            """,
        )
        contents = load_review_file(tmp_path)
        assert _shown_keys(contents.incomplete) == [f"off-registry ruby:edge@1.0.0 from {_ORIGIN}"]

    @pytest.mark.parametrize("source", ['""', '"   "', "7", "[]"])
    def test_source_must_be_a_non_empty_string(self, tmp_path, source):
        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            version = "1.0.0"
            source = {source}
            license = "MIT"
            """,
        )
        with pytest.raises(click.ClickException, match="empty or non-string 'source'"):
            load_review_file(tmp_path)

    @pytest.mark.parametrize("version", ['""', "3"])
    def test_version_beside_a_source_must_still_be_a_version(self, tmp_path, version):
        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            version = {version}
            source = "{_ORIGIN}"
            license = "MIT"
            """,
        )
        with pytest.raises(click.ClickException, match="missing a string 'version'"):
            load_review_file(tmp_path)

    def test_entry_without_source_still_needs_a_version(self, tmp_path):
        _review_file(
            tmp_path,
            """\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            license = "MIT"
            """,
        )
        with pytest.raises(click.ClickException, match="missing a string 'version'"):
            load_review_file(tmp_path)

    @pytest.mark.parametrize("version", ["", "2.0"])
    def test_two_entries_for_one_source_and_version_are_a_duplicate(self, tmp_path, version):
        stanza = f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            source = "{_ORIGIN}"
            {f'version = "{version}"' if version else ""}
            """
        _review_file(tmp_path, stanza + 'license = "MIT"\n' + stanza)
        with pytest.raises(click.ClickException) as raised:
            load_review_file(tmp_path)
        # The entry is named as every other message about it names it.
        label = source_review_key("ruby", "edge", _ORIGIN, version)
        shown = "edge@2.0" if version else "edge"
        assert str(label) == f"off-registry ruby:{shown} from {_ORIGIN}"
        assert raised.value.message == (
            f"Invalid {REVIEW_FILE_NAME}: duplicate review entry for {label}."
        )

    def test_two_versions_of_one_source_are_two_entries(self, tmp_path):
        stanza = f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            source = "{_ORIGIN}"
            """
        _review_file(
            tmp_path,
            stanza
            + 'license = "MIT"\n'
            + stanza
            + 'version = "1.0"\nlicense = "Apache-2.0"\n'
            + stanza
            + 'version = "2.0"\n',
        )
        contents = load_review_file(tmp_path)
        assert _shown_keys(contents.licenses) == {
            f"off-registry ruby:edge from {_ORIGIN}": "MIT",
            f"off-registry ruby:edge@1.0 from {_ORIGIN}": "Apache-2.0",
        }
        assert _shown_keys(contents.incomplete) == [f"off-registry ruby:edge@2.0 from {_ORIGIN}"]

    def test_same_package_from_two_sources_and_from_the_registry(self, tmp_path):
        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            source = "{_ORIGIN}"
            license = "MIT"

            [[review]]
            ecosystem = "ruby"
            package = "edge"
            source = "git+https://example.org/edge.git@ffff999"
            license = "Apache-2.0"

            [[review]]
            ecosystem = "ruby"
            package = "edge"
            version = "1.0.0"
            license = "BSD-3-Clause"
            """,
        )
        assert _shown_keys(load_review_file(tmp_path).licenses) == {
            f"off-registry ruby:edge from {_ORIGIN}": "MIT",
            "off-registry ruby:edge from git+https://example.org/edge.git@ffff999": "Apache-2.0",
            "ruby:edge@1.0.0": "BSD-3-Clause",
        }


class TestApplyReviewsBySource:
    def _apply(self, tmp_path: Path, body: str, infos: list[LicenseInfo]) -> None:
        _review_file(tmp_path, body)
        contents = load_review_file(tmp_path)
        flagged = {key for info in infos for key in info_review_keys(info)}
        apply_reviewed_licenses(infos, contents, flagged)

    _BY_SOURCE = f"""\
        [[review]]
        ecosystem = "ruby"
        package = "edge"
        source = "{_ORIGIN}"
        license = "MIT"
        note = "read at that commit"
        """

    def test_source_entry_applies_to_the_row_with_that_origin(self, tmp_path):
        info = _info(origin=_ORIGIN)
        self._apply(tmp_path, self._BY_SOURCE, [info])
        assert info.reviewed_license_id == "MIT"
        assert info.review_note == "read at that commit"

    def test_source_entry_applies_whatever_version_the_row_has(self, tmp_path):
        info = _info(origin=_ORIGIN, version="")
        self._apply(tmp_path, self._BY_SOURCE, [info])
        assert info.reviewed

    def test_another_commit_declaring_the_same_version_is_not_covered(self, tmp_path):
        other = _info(origin="git+https://example.org/edge.git@ffff999")
        with pytest.raises(click.ClickException, match="did not match any resolved package"):
            self._apply(tmp_path, self._BY_SOURCE, [other])
        assert not other.reviewed

    def test_source_entry_never_applies_to_a_registry_row(self, tmp_path):
        registry = _info()
        with pytest.raises(click.ClickException) as raised:
            self._apply(tmp_path, self._BY_SOURCE, [registry])
        assert not registry.reviewed
        assert "An entry with a `source` key applies only to that exact source" in (
            raised.value.message
        )

    def test_version_entry_never_applies_to_an_off_registry_row(self, tmp_path):
        row = _info(origin=_ORIGIN)
        body = """\
            [[review]]
            ecosystem = "ruby"
            package = "edge"
            version = "1.0.0"
            license = "MIT"
            """
        with pytest.raises(click.ClickException, match="did not match any resolved package"):
            self._apply(tmp_path, body, [row])
        assert not row.reviewed

    def test_version_beside_the_source_must_match_the_row(self, tmp_path):
        body = self._BY_SOURCE + '        version = "1.0.0"\n'
        matching = _info(origin=_ORIGIN, version="1.0.0")
        self._apply(tmp_path, body, [matching])
        assert matching.reviewed

        moved = _info(origin=_ORIGIN, version="1.1.0")
        with pytest.raises(click.ClickException, match="did not match any resolved package"):
            self._apply(tmp_path, body, [moved])
        assert not moved.reviewed

    def test_entry_of_a_version_comes_before_the_entry_of_every_version(self, tmp_path):
        own = (
            self._BY_SOURCE.replace('license = "MIT"', 'license = "Apache-2.0"')
            + '        version = "1.0.0"\n'
        )
        first, second = _info(origin=_ORIGIN), _info(origin=_ORIGIN, version="2.0.0")
        self._apply(tmp_path, self._BY_SOURCE + own, [first, second])
        assert first.reviewed_license_id == "Apache-2.0"
        assert second.reviewed_license_id == "MIT"

        # The entry of every version is not stale where each version has its own.
        alone = _info(origin=_ORIGIN)
        self._apply(tmp_path, self._BY_SOURCE + own, [alone])
        assert alone.reviewed_license_id == "Apache-2.0"

    def test_entry_of_a_version_that_is_not_filled_in_keeps_the_row_flagged(self, tmp_path):
        own = (
            self._BY_SOURCE.replace('license = "MIT"', 'license = ""')
            + '        version = "1.0.0"\n'
        )
        first, second = _info(origin=_ORIGIN), _info(origin=_ORIGIN, version="2.0.0")
        self._apply(tmp_path, self._BY_SOURCE + own, [first, second])
        assert not first.reviewed
        assert second.reviewed


def _entry(**fields: str) -> FlaggedEntry:
    values = {
        "ecosystem": "ruby",
        "name": "edge",
        "version": "1.0.0",
        "detected_license": "UNKNOWN",
        "license_raw": "",
        "verdict": "unknown",
    }
    return FlaggedEntry(**(values | fields))


class TestScaffoldSourceEntries:
    def test_source_line_is_written_after_the_version(self):
        text = render_review_template([_entry(origin=_ORIGIN)], include_header=False)
        assert text == (
            "# detected: UNKNOWN\n"
            "# status: unknown\n"
            "[[review]]\n"
            'ecosystem = "ruby"\n'
            'package = "edge"\n'
            'version = "1.0.0"\n'
            f'source = "{_ORIGIN}"\n'
            'license = ""\n'
            'note = ""\n'
        )

    def test_no_version_line_when_the_row_has_no_version(self):
        text = render_review_template([_entry(origin=_ORIGIN, version="")], include_header=False)
        assert "version" not in text
        assert f'source = "{_ORIGIN}"\n' in text

    @pytest.mark.parametrize(
        "origin",
        [
            'path"with"quotes',
            "back\\slash",
            'x"\nlicense = "MIT',
            'x"\n\n[[review]]\necosystem = "ruby"\npackage = "evil"\nversion = "1"\nlicense = "MIT',
            "line\u2028separator",
            "tab\there",
        ],
    )
    def test_origin_is_written_as_one_escaped_string(self, tmp_path, origin):
        # The origin comes from a scanned file or a saved report: it must load
        # back as the same string and never add or fill in a stanza.
        _review_file(tmp_path, render_review_template([_entry(origin=origin, version="")]))
        contents = load_review_file(tmp_path)
        assert contents.licenses == {}
        assert contents.incomplete == [source_review_key("ruby", "edge", origin)]

    def test_merge_adds_the_version_that_no_entry_covers(self, tmp_path):
        rows = [_entry(origin=_ORIGIN), _entry(origin=_ORIGIN, version="2.0.0")]
        one_version = render_review_template(rows[:1])
        _review_file(tmp_path, one_version)
        merged, appended = merge_review_template(
            one_version, rows, load_review_file(tmp_path).all_keys
        )
        assert appended == 1
        assert merged.count('version = "2.0.0"') == 1

        every_version = render_review_template([_entry(origin=_ORIGIN, version="")])
        _review_file(tmp_path, every_version)
        keys = load_review_file(tmp_path).all_keys
        assert merge_review_template(every_version, rows, keys) == (every_version, 0)

    def test_merge_skips_a_source_entry_already_in_the_file(self, tmp_path):
        existing = render_review_template([_entry(origin=_ORIGIN)])
        _review_file(tmp_path, existing)
        keys = load_review_file(tmp_path).all_keys
        merged, appended = merge_review_template(
            existing,
            [
                _entry(origin=_ORIGIN),
                _entry(origin="git+https://example.org/edge.git@ffff999"),
                _entry(),
            ],
            keys,
        )
        assert appended == 2
        _review_file(tmp_path, merged)
        assert sorted(_shown_keys(load_review_file(tmp_path).incomplete)) == sorted(
            [
                f"off-registry ruby:edge@1.0.0 from {_ORIGIN}",
                "off-registry ruby:edge@1.0.0 from git+https://example.org/edge.git@ffff999",
                "ruby:edge@1.0.0",
            ]
        )

    def test_report_rows_are_read_with_their_origin(self, tmp_path):
        report = tmp_path / "report.json"
        row = {"ecosystem": "ruby", "verdict": "unknown", "license": "UNKNOWN"}
        report.write_text(
            json.dumps(
                {
                    "dependencies": [
                        row | {"name": "pinned", "resolved_version": "1.0.0", "origin": _ORIGIN},
                        row | {"name": "unpinned", "resolved_version": "", "origin": "../lib"},
                        row | {"name": "badver", "resolved_version": 7, "origin": "../lib"},
                        row | {"name": "registry", "resolved_version": "2.0.0", "origin": ""},
                        row | {"name": "older-report", "resolved_version": "3.0.0"},
                        row | {"name": "badorigin", "resolved_version": "", "origin": ["x"]},
                        row | {"name": "nothing", "resolved_version": ""},
                    ]
                }
            ),
            encoding="utf-8",
        )
        entries, unscaffoldable, _ = flagged_entries_from_json_report(report)
        assert [(e.name, e.version, e.origin) for e in entries] == [
            ("pinned", "1.0.0", _ORIGIN),
            ("unpinned", "", "../lib"),
            ("badver", "", "../lib"),
            ("registry", "2.0.0", ""),
            ("older-report", "3.0.0", ""),
        ]
        assert unscaffoldable == ["ruby:badorigin", "ruby:nothing"]


# ------------------------------------------------------------------------- Ruby

_EDGE_ORIGIN = "git+https://git.example.org/team/edge-fork.git@0123abcd"


def _ruby_project(root: Path) -> Path:
    """A git gem with a registry dependency of its own, beside a registry gem."""
    _write(
        root / "Gemfile",
        """\
        source "https://rubygems.org"
        gem "regular"
        gem "edge-fork", git: "https://tok3n@git.example.org/team/edge-fork.git", branch: "main"
        """,
    )
    _write(
        root / "Gemfile.lock",
        """\
        GIT
          remote: https://tok3n@git.example.org/team/edge-fork.git
          revision: 0123abcd
          branch: main
          specs:
            edge-fork (1.0.0)
              shared-child (~> 2.0)

        GEM
          remote: https://rubygems.org/
          specs:
            regular (1.0.0)
            shared-child (2.1.0)

        DEPENDENCIES
          edge-fork!
          regular
        """,
    )
    _mock_gem("regular", "1.0.0")
    _mock_gem("shared-child", "2.1.0")
    _refuse_everything_else()
    return root


class TestRubyGitGem:
    @respx.mock
    def test_git_gem_is_one_unknown_row_with_its_origin(self, tmp_path):
        result, data = _check_json(_ruby_project(tmp_path))
        assert result.exit_code == 1
        rows = _rows(data)
        assert set(rows) == {"regular", "edge-fork", "shared-child"}
        edge = rows["edge-fork"]
        assert edge["origin"] == _EDGE_ORIGIN
        assert (edge["license"], edge["verdict"]) == ("UNKNOWN", "unknown")
        assert edge["resolved_version"] == "1.0.0"
        assert edge["source"] == "Gemfile"
        # The registry page of that name describes another gem.
        assert edge["package_url"] == ""
        assert edge["reason"] == (
            f"edge-fork comes from an off-registry source ({_EDGE_ORIGIN}); "
            "its license is not looked up — manual review required"
        )
        assert edge["actionability"] == {
            "investigate_url": "",
            "next_steps": [
                f"Read the license of the code at {_EDGE_ORIGIN}; no registry is consulted for it",
                "Record it in licenseal.review.toml, in a stanza whose `source` is this "
                "dependency's `origin`",
            ],
        }
        # The registry gems are unaffected, and the one the git gem pulls in
        # names it as its ancestor.
        assert (rows["regular"]["origin"], rows["regular"]["license"]) == ("", "MIT")
        assert rows["shared-child"]["direct_ancestors"] == ["edge-fork"]
        assert rows["shared-child"]["license"] == "MIT"

    @respx.mock
    def test_nothing_is_requested_for_the_git_gem(self, tmp_path):
        _check_json(_ruby_project(tmp_path), "--dev")
        assert _requests_mentioning("edge-fork") == []
        # The registry gems were looked up, so the check is not vacuous.
        assert _requests_mentioning("shared-child")

    @respx.mock
    def test_credentials_in_the_remote_reach_no_output(self, tmp_path):
        project = _ruby_project(tmp_path)
        for fmt in ("table", "json", "markdown"):
            result = CliRunner().invoke(main, ["check", "--path", str(project), "-f", fmt])
            assert "tok3n" not in result.output, fmt
            assert "git.example.org/team/edge-fork.git@0123abcd" in result.output, fmt

    @respx.mock
    def test_table_and_markdown_say_the_row_is_off_registry(self, tmp_path):
        project = _ruby_project(tmp_path)
        for fmt in ("table", "markdown"):
            out = project / f"report.{fmt}"
            CliRunner().invoke(main, ["check", "--path", str(project), "-f", fmt, "-o", str(out)])
            text = " ".join(out.read_text(encoding="utf-8").split())
            # In Markdown the URL of the source is escaped, so that no link is made of it.
            shown = _EDGE_ORIGIN.replace("://", "\\://") if fmt == "markdown" else _EDGE_ORIGIN
            assert f"edge-fork comes from an off-registry source ({shown})" in text, fmt

    @respx.mock
    def test_review_keyed_on_the_origin_passes_strict(self, tmp_path):
        project = _ruby_project(tmp_path)
        _review_file(
            project,
            f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge-fork"
            source = "{_EDGE_ORIGIN}"
            license = "MIT"
            note = "LICENSE read at that commit"
            """,
        )
        result, data = _check_json(project)
        assert result.exit_code == 0
        edge = _rows(data)["edge-fork"]
        assert (edge["reviewed"], edge["license"], edge["verdict"]) == (True, "MIT", "compatible")
        assert edge["detected_license"] == "UNKNOWN"
        assert data["summary"]["reviewed"] == 1

        # The Reviewed section keeps the reviewed source in view.
        markdown = CliRunner().invoke(main, ["check", "--path", str(project), "-f", "markdown"])
        source = _EDGE_ORIGIN.replace("://", "\\://")
        assert f"UNKNOWN (source: {source})" in markdown.output

    @respx.mock
    def test_review_keyed_on_the_version_does_not_cover_the_git_gem(self, tmp_path):
        project = _ruby_project(tmp_path)
        _review_file(
            project,
            """\
            [[review]]
            ecosystem = "ruby"
            package = "edge-fork"
            version = "1.0.0"
            license = "MIT"
            """,
        )
        result = CliRunner().invoke(main, ["check", "--path", str(project)])
        assert result.exit_code == 1
        assert "Reviewed licenses did not match any resolved package versions" in result.output
        assert "ruby:edge-fork@1.0.0" in result.output

    @respx.mock
    def test_review_of_another_commit_does_not_cover_this_one(self, tmp_path):
        project = _ruby_project(tmp_path)
        _review_file(
            project,
            """\
            [[review]]
            ecosystem = "ruby"
            package = "edge-fork"
            version = "1.0.0"
            source = "git+https://git.example.org/team/edge-fork.git@ffff9999"
            license = "MIT"
            """,
        )
        result = CliRunner().invoke(main, ["check", "--path", str(project)])
        assert result.exit_code == 1
        assert "did not match any resolved package versions" in result.output

    @respx.mock
    def test_reviewed_as_copyleft_is_a_violation_with_no_registry_step(self, tmp_path):
        project = _ruby_project(tmp_path)
        _write(project / "edge.gemspec", 'Gem::Specification.new { |s| s.license = "MIT" }\n')
        _review_file(
            project,
            f"""\
            [[review]]
            ecosystem = "ruby"
            package = "edge-fork"
            source = "{_EDGE_ORIGIN}"
            license = "GPL-3.0-only"
            """,
        )
        _, data = _check_json(project)
        edge = _rows(data)["edge-fork"]
        assert edge["verdict"] == "incompatible"
        assert edge["actionability"] == {
            "investigate_url": "https://spdx.org/licenses/GPL-3.0-only.html",
            "next_steps": ["GPL-3.0-only is incompatible with the project license"],
        }

    @respx.mock
    def test_init_review_file_from_report_scaffolds_the_source(self, tmp_path):
        project = _ruby_project(tmp_path)
        _check_json(project)
        result = CliRunner().invoke(
            main,
            [
                "init-review-file",
                "--path",
                str(project),
                "--from-report",
                str(project / "report.json"),
            ],
        )
        assert result.exit_code == 0
        scaffold = (project / REVIEW_FILE_NAME).read_text(encoding="utf-8")
        assert 'package = "edge-fork"\n' in scaffold
        assert 'version = "1.0.0"\n' in scaffold
        assert f'source = "{_EDGE_ORIGIN}"\n' in scaffold
        assert "could not be scaffolded" not in result.output

        # Filled in, the scaffold is what makes the strict check pass.
        (project / REVIEW_FILE_NAME).write_text(
            scaffold.replace('license = ""', 'license = "MIT"'), encoding="utf-8", newline="\n"
        )
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == 1

    @respx.mock
    def test_init_review_file_live_scan_scaffolds_the_declared_source(self, tmp_path):
        # Without a lockfile the origin is what the Gemfile declares: the
        # repository and the branch.
        _write(
            tmp_path / "Gemfile",
            """\
            source "https://rubygems.org"
            gem "edge-fork", git: "https://git.example.org/team/edge-fork.git", branch: "main"
            """,
        )
        _refuse_everything_else()
        result = CliRunner().invoke(main, ["init-review-file", "--path", str(tmp_path)])
        assert result.exit_code == 0
        scaffold = (tmp_path / REVIEW_FILE_NAME).read_text(encoding="utf-8")
        declared = "git+https://git.example.org/team/edge-fork.git@main"
        assert f'source = "{declared}"\n' in scaffold
        assert "version" not in scaffold
        assert _requests_mentioning("edge-fork") == []

        (tmp_path / REVIEW_FILE_NAME).write_text(
            scaffold.replace('license = ""', 'license = "MIT"'), encoding="utf-8", newline="\n"
        )
        # The review clears the row; the lockfile that would say what the
        # repository requires is still missing.
        result, data = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 0
        assert _rows(data)["edge-fork"]["origin"] == declared
        assert _requests_mentioning("edge-fork") == []
        strict, _ = _check_json(tmp_path)
        assert strict.exit_code == 1


class TestRubyGemSources:
    @respx.mock
    def test_gemfile_source_options_without_a_lockfile(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "engines/inside")
        _write(
            project / "Gemfile",
            """\
            source "https://rubygems.org"
            gem "by-ref", git: "https://git.example.org/by-ref.git", ref: "abc123", tag: "v9"
            gem "by-tag", "~> 2.0", git: "https://git.example.org/by-tag.git", tag: "v2.0"
            gem "computed-git", git: REPO_URL
            gem "hub", github: "team/hub"
            gem "hub-short", github: "solo"
            gem "hub-url", github: "https://github.com/team/hub-url/pull/7"
            gem "computed-hub", github: HUB
            gem "snippet", gist: "0123abc"
            gem "bucket", bitbucket: "team/bucket", branch: "next"
            gem "outside", path: "../outside"
            gem "inside", path: "engines/inside"
            gem "computed-path", path: File.expand_path("x", ROOT)
            gem "outside-by-dir", path: File.expand_path("../outside", __dir__)
            gem "inside-by-dir", path: File.expand_path("engines/inside", __dir__)
            group :development do
              gem "dev-fork", git: "https://git.example.org/dev-fork.git"
            end
            """,
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        assert {name: row["origin"] for name, row in _rows(data).items()} == {
            "by-ref": "git+https://git.example.org/by-ref.git@abc123",
            "by-tag": "git+https://git.example.org/by-tag.git@v2.0",
            "computed-git": "unrecorded source",
            "hub": "git+https://github.com/team/hub.git",
            "hub-short": "git+https://github.com/solo/solo.git",
            "hub-url": "git+https://github.com/team/hub-url/pull/7",
            "computed-hub": "unrecorded source",
            "snippet": "git+https://gist.github.com/0123abc.git",
            "bucket": "git+https://bitbucket.org/team/bucket.git@next",
            "outside": "../outside",
            "computed-path": "unrecorded source",
            "outside-by-dir": "../outside",
            "dev-fork": "git+https://git.example.org/dev-fork.git",
        }
        rows = _rows(data)
        assert all(row["license"] == "UNKNOWN" for row in rows.values())
        # A version constraint beside the source is not a recorded version.
        assert rows["by-tag"]["resolved_version"] == ""
        assert rows["dev-fork"]["group"] == "dev"
        assert respx.calls.call_count == 0

    @respx.mock
    def test_lockfile_source_sections(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "engines/inside")
        _write(project / "Gemfile", 'source "https://rubygems.org"\ngem "regular"\n')
        _write(
            project / "Gemfile.lock",
            """\
            GIT
              remote: https://git.example.org/pinned.git
              revision: 0123abc
              specs:
                pinned (1.0.0)

            GIT
              specs:
                gitless (0.1.0)

            PATH
              remote: ../outside
              specs:
                outside (0.2.0)

            PATH
              remote: engines/inside
              specs:
                inside (0.3.0)
                  regular

            PATH
              specs:
                pathless (0.4.0)

            PLUGIN SOURCE
              remote: https://plugins.example.org/source
              type: custom
              specs:
                plugged (0.5.0)

            PLUGIN SOURCE
              remote: vendor-dir/../../plugin-outside
              type: local
              specs:
                plugged-path (0.6.0)

            PLUGIN SOURCE
              remote: https://git.example.org/plugin.git
              revision: beef
              specs:
                plugged-git (0.7.0)

            GEM
              remote: https://rubygems.org/
              specs:
                regular (1.0.0)

            DEPENDENCIES
              regular
            """,
        )
        _mock_gem("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert {name: row["origin"] for name, row in _rows(data).items()} == {
            "pinned": "git+https://git.example.org/pinned.git@0123abc",
            "gitless": "unrecorded source",
            "outside": "../outside",
            "pathless": "unrecorded source",
            "plugged": "https://plugins.example.org/source",
            "plugged-path": "vendor-dir/../../plugin-outside",
            "plugged-git": "git+https://git.example.org/plugin.git@beef",
            "regular": "",
        }
        assert (
            _requests_mentioning("pinned", "gitless", "outside", "inside", "pathless", "plugged")
            == []
        )

    @respx.mock
    def test_path_from_the_place_of_the_gemfile_is_the_path_of_the_lockfile(self, tmp_path):
        # The walk does not enter ``fixtures``, so the gem in it is a row, as
        # one with a literal path is.
        _dirs(tmp_path, "test/fixtures/theme", "engines/inside")
        _write(
            tmp_path / "Gemfile",
            """\
            source "https://rubygems.org"
            gem "theme", :path => File.expand_path("test/fixtures/theme", __dir__)
            gem "inside", path: File.join(__dir__, "engines", "inside")
            """,
        )
        _write(
            tmp_path / "Gemfile.lock",
            """\
            PATH
              remote: engines/inside
              specs:
                inside (0.1.0)

            PATH
              remote: test/fixtures/theme
              specs:
                theme (0.2.0)

            DEPENDENCIES
              inside!
              theme!
            """,
        )
        _refuse_everything_else()
        _, data = _check_json(tmp_path)
        assert [(r["name"], r["resolved_version"], r["origin"]) for r in data["dependencies"]] == [
            ("theme", "0.2.0", "test/fixtures/theme")
        ]
        assert data["diagnostics"] == []
        assert respx.calls.call_count == 0

    @respx.mock
    def test_path_gem_that_is_a_workspace_gem_still_counts_as_filtered(self, tmp_path):
        _write(
            tmp_path / "Gemfile", 'gem "own-engine", path: "engines/own-engine"\ngem "regular"\n'
        )
        _write(
            tmp_path / "engines" / "own-engine" / "own-engine.gemspec",
            'Gem::Specification.new do |s|\n  s.name = "own-engine"\nend\n',
        )
        _mock_gem("regular", "1.0.0")
        respx.get("https://rubygems.org/api/v1/gems/regular.json").mock(
            return_value=httpx.Response(
                200, json={"name": "regular", "version": "1.0.0", "licenses": ["MIT"]}
            )
        )
        _refuse_everything_else()
        result = CliRunner().invoke(main, ["check", "--path", str(tmp_path), "-f", "json"])
        assert "Excluded 1 local Ruby workspace package reference(s)" in result.output
        assert _requests_mentioning("own-engine") == []


# -------------------------------------------------------------------------- Hex


class TestHexOffRegistry:
    @respx.mock
    def test_mix_lock_git_dep(self, tmp_path):
        _write(
            tmp_path / "mix.exs",
            """\
            defmodule M.MixProject do
              def project, do: [app: :m, deps: deps()]
              defp deps do
                [{:regular, "~> 1.0"}, {:edge_fork, github: "team/edge_fork", branch: "main"}]
              end
            end
            """,
        )
        _write(
            tmp_path / "mix.lock",
            """\
            %{
              "regular": {:hex, :regular, "1.0.0", "h", [:mix], [], "hexpm", "h2"},
              "edge_fork": {:git, "https://github.com/team/edge_fork.git", "0123abcd", []},
            }
            """,
        )
        _mock_hex("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        edge = _rows(data)["edge_fork"]
        origin = "git+https://github.com/team/edge_fork.git@0123abcd"
        assert (edge["origin"], edge["license"], edge["source"]) == (origin, "UNKNOWN", "mix.exs")
        assert edge["package_url"] == ""
        assert _requests_mentioning("edge_fork") == []

        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "hex"
            package = "edge_fork"
            source = "{origin}"
            license = "Apache-2.0"
            """,
        )
        result, data = _check_json(tmp_path)
        assert result.exit_code == 0
        assert _rows(data)["edge_fork"]["reviewed"] is True

    @respx.mock
    def test_mix_exs_without_a_lockfile(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "apps/inside")
        _write(
            project / "mix.exs",
            """\
            defmodule M.MixProject do
              def project, do: [app: :m, deps: deps()]
              defp deps do
                [
                  {:regular, "~> 1.0"},
                  {:edge_fork, git: "https://git.example.org/edge_fork.git", tag: "v1.2"},
                  {:outside, path: "../outside"},
                  {:inside, path: "apps/inside"}
                ]
              end
            end
            """,
        )
        _mock_hex("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert {name: row["origin"] for name, row in _rows(data).items()} == {
            "regular": "",
            "edge_fork": "git+https://git.example.org/edge_fork.git@v1.2",
            "outside": "../outside",
        }
        assert _requests_mentioning("edge_fork", "outside", "inside") == []

    @respx.mock
    def test_rebar_git_dep_with_and_without_a_lockfile(self, tmp_path):
        _write(
            tmp_path / "rebar.config",
            """\
            {deps, [
                {regular, "1.0.0"},
                {edge_fork, {git, "https://git.example.org/edge_fork.git", {tag, "v1.2"}}}
            ]}.
            """,
        )
        _mock_hex("regular", "1.0.0")
        _refuse_everything_else()
        _, data = _check_json(tmp_path, "--no-strict")
        assert (
            _rows(data)["edge_fork"]["origin"] == "git+https://git.example.org/edge_fork.git@v1.2"
        )

        _write(
            tmp_path / "rebar.lock",
            """\
            {"1.2.0",
            [{<<"regular">>,{pkg,<<"regular">>,<<"1.0.0">>},0},
             {<<"edge_fork">>,{git,"https://git.example.org/edge_fork.git",{ref,"0123abcd"}},0}]}.
            """,
        )
        _, data = _check_json(tmp_path, "--no-strict")
        rows = _rows(data)
        # The lockfile records the commit the tag resolved to.
        assert rows["edge_fork"]["origin"] == "git+https://git.example.org/edge_fork.git@0123abcd"
        assert rows["edge_fork"]["license"] == "UNKNOWN"
        assert rows["regular"]["license"] == "MIT"
        assert _requests_mentioning("edge_fork") == []

    @respx.mock
    def test_mix_exs_source_option_with_a_quoted_or_paired_key(self, tmp_path):
        project = tmp_path / "project"
        _write(
            project / "mix.exs",
            """\
            defmodule M.MixProject do
              def project, do: [app: :m, deps: deps()]
              defp deps do
                [
                  {:regular, "~> 1.0"},
                  {:paired_fork, [{:git, "https://git.example.org/paired_fork.git"}]},
                  {:quoted_fork, "github": "team/quoted_fork", "tag": "v3"},
                  {:paired_outside, "~> 1.0", [{:path, "../paired_outside"}]},
                  {:atom_fork, [{:"git", "https://git.example.org/atom_fork.git"}]},
                  {:atom_hub, "~> 1.0", [{:"github", "team/atom_hub"}, {:"branch", "main"}]},
                  {:atom_outside, [{:'path', "../atom_outside"}]}
                ]
              end
            end
            """,
        )
        _mock_hex("regular", "1.0.0")
        # hex.pm has a package under each of those names.
        forks = ("paired_fork", "quoted_fork", "paired_outside", "atom_fork", "atom_hub")
        for name in (*forks, "atom_outside"):
            _mock_hex(name, "1.0.0", "GPL-3.0-only")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert {name: (row["origin"], row["license"]) for name, row in _rows(data).items()} == {
            "regular": ("", "MIT"),
            "paired_fork": ("git+https://git.example.org/paired_fork.git", "UNKNOWN"),
            "quoted_fork": ("git+https://github.com/team/quoted_fork.git@v3", "UNKNOWN"),
            "paired_outside": ("../paired_outside", "UNKNOWN"),
            "atom_fork": ("git+https://git.example.org/atom_fork.git", "UNKNOWN"),
            "atom_hub": ("git+https://github.com/team/atom_hub.git@main", "UNKNOWN"),
            "atom_outside": ("../atom_outside", "UNKNOWN"),
        }
        assert _requests_mentioning(*forks, "atom_outside") == []

    @respx.mock
    def test_rebar_sources_other_than_git_with_and_without_a_lockfile(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "apps/own_app")
        _write(
            project / "rebar.config",
            """\
            {deps, [
                {regular, "1.0.0"},
                {near_copy, {path, "../near_copy"}},
                {svn_fork, {svn, "https://svn.example.org/svn_fork/trunk"}},
                {odd_source, {custom_resource, some_atom}},
                {own_app, {path, "apps/own_app"}}
            ]}.
            """,
        )
        _mock_hex("regular", "1.0.0")
        _refuse_everything_else()
        expected = {
            "regular": ("", "MIT", "rebar.config"),
            "near_copy": ("../near_copy", "UNKNOWN", "rebar.config"),
            "svn_fork": ("svn+https://svn.example.org/svn_fork/trunk", "UNKNOWN", "rebar.config"),
            "odd_source": ("unrecorded source", "UNKNOWN", "rebar.config"),
        }
        off_registry = ("near_copy", "svn_fork", "odd_source", "own_app")

        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {n: (r["origin"], r["license"], r["source"]) for n, r in rows.items()} == expected
        assert _requests_mentioning(*off_registry) == []

        # The lockfile records the same sources; the path the scan reads is
        # no row there either.
        _write(
            project / "rebar.lock",
            """\
            {"1.2.0",
            [{<<"regular">>,{pkg,<<"regular">>,<<"1.0.0">>},0},
             {<<"near_copy">>,{path,"../near_copy",{mtime,<<"2024-01-01T00:00:00Z">>}},0},
             {<<"own_app">>,{path,"apps/own_app",{mtime,<<"2024-01-01T00:00:00Z">>}},0},
             {<<"odd_source">>,{custom_resource,some_atom},0},
             {<<"svn_fork">>,{svn,"https://svn.example.org/svn_fork/trunk"},0}]}.
            """,
        )
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {n: (r["origin"], r["license"], r["source"]) for n, r in rows.items()} == expected
        assert _requests_mentioning(*off_registry) == []

        strict, _ = _check_json(project)
        assert strict.exit_code == 1
        _review_file(
            project,
            """\
            [[review]]
            ecosystem = "hex"
            package = "near_copy"
            source = "../near_copy"
            license = "MIT"

            [[review]]
            ecosystem = "hex"
            package = "svn_fork"
            source = "svn+https://svn.example.org/svn_fork/trunk"
            license = "Apache-2.0"

            [[review]]
            ecosystem = "hex"
            package = "odd_source"
            source = "unrecorded source"
            license = "MIT"
            """,
        )
        reviewed, _ = _check_json(project)
        assert reviewed.exit_code == 0

    @respx.mock
    def test_erlang_mk_git_dep(self, tmp_path):
        _write(
            tmp_path / "Makefile",
            """\
            PROJECT = app
            DEPS = regular edge_fork
            dep_regular = hex 1.0.0
            dep_edge_fork = git https://git.example.org/edge_fork 1.8.1
            include erlang.mk
            """,
        )
        _mock_hex("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert rows["edge_fork"]["origin"] == "git+https://git.example.org/edge_fork@1.8.1"
        assert (rows["edge_fork"]["license"], rows["edge_fork"]["source"]) == (
            "UNKNOWN",
            "Makefile",
        )
        assert _requests_mentioning("edge_fork") == []


# ---------------------------------------------------------------------------- R


class TestROffRegistry:
    @respx.mock
    def test_renv_lock_github_package(self, tmp_path):
        _write(
            tmp_path / "DESCRIPTION",
            "Package: proj\nLicense: MIT\nImports: regular, edgefork\n",
        )
        (tmp_path / "renv.lock").write_text(
            json.dumps(
                {
                    "Packages": {
                        "regular": {
                            "Package": "regular",
                            "Version": "1.0.0",
                            "Source": "Repository",
                            "Repository": "CRAN",
                        },
                        "edgefork": {
                            "Package": "edgefork",
                            "Version": "0.9.0",
                            "Source": "GitHub",
                            "RemoteHost": "api.github.com",
                            "RemoteUsername": "team",
                            "RemoteRepo": "edgefork",
                            "RemoteRef": "main",
                            "RemoteSha": "0123abcd",
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        # CRAN has a package of the same name under another license.
        _mock_cran(("regular", "1.0.0", "MIT + file LICENSE"), ("edgefork", "0.9.0", "GPL-3"))
        _refuse_everything_else()
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        edge = _rows(data)["edgefork"]
        origin = "git+https://github.com/team/edgefork@0123abcd"
        assert (edge["origin"], edge["license"], edge["resolved_version"]) == (
            origin,
            "UNKNOWN",
            "0.9.0",
        )
        assert edge["source"] == "DESCRIPTION"
        assert _rows(data)["regular"]["license"] == "MIT"

        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "r"
            package = "edgefork"
            version = "0.9.0"
            source = "{origin}"
            license = "MIT"
            """,
        )
        result, _ = _check_json(tmp_path)
        assert result.exit_code == 0

    @respx.mock
    def test_only_off_registry_packages_fetch_no_index(self, tmp_path):
        (tmp_path / "renv.lock").write_text(
            json.dumps(
                {"Packages": {"edgefork": {"Package": "edgefork", "Source": "Bioconductor"}}}
            ),
            encoding="utf-8",
        )
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert _rows(data)["edgefork"]["origin"] == "Bioconductor"
        assert respx.calls.call_count == 0

    @respx.mock
    def test_description_remotes_without_a_lockfile(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "pkgs/ownpkg")
        _write(
            project / "DESCRIPTION",
            """\
            Package: proj
            License: MIT
            Imports: regular, edgefork (>= 0.9), localpkg, ownpkg
            Suggests: devfork
            Remotes: team/edgefork@v0.9, local::../localpkg, local::pkgs/ownpkg,
                gitlab::team/devfork
            """,
        )
        # CRAN has same-named packages for the two forks; neither is used.
        _mock_cran(
            ("regular", "1.0.0", "MIT + file LICENSE"),
            ("edgefork", "0.9.0", "GPL-3"),
            ("devfork", "2.0.0", "GPL-3"),
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {name: (row["origin"], row["license"]) for name, row in rows.items()} == {
            "regular": ("", "MIT"),
            "edgefork": ("git+https://github.com/team/edgefork@v0.9", "UNKNOWN"),
            "localpkg": ("../localpkg", "UNKNOWN"),
            "devfork": ("git+https://gitlab.com/team/devfork", "UNKNOWN"),
        }
        # No version comes from the index for a package that is not CRAN's.
        assert rows["edgefork"]["resolved_version"] == ""
        assert rows["devfork"]["group"] == "dev"

    @staticmethod
    def _locked(name: str, *requires: str, repository: str = "", packrat: bool = False):
        """An entry of an R lockfile: from CRAN, or from a GitHub repository."""
        owner, _, repo = repository.partition("/")
        if packrat:
            source = f"github\nGithubUsername: {owner}\nGithubRepo: {repo}" if repo else "CRAN"
            required = f"Requires: {', '.join(requires)}\n" if requires else ""
            return f"Package: {name}\nSource: {source}\nVersion: 1.0.0\n{required}"
        source = {"Source": "Repository", "Repository": "CRAN"}
        if repo:
            source = {"Source": "GitHub", "RemoteUsername": owner, "RemoteRepo": repo}
        return {"Package": name, "Version": "1.0.0", "Requirements": list(requires), **source}

    def _write_lock(self, project: Path, packrat: bool, *entries: tuple[str, tuple, str]) -> None:
        locked = [
            self._locked(name, *requires, repository=repository, packrat=packrat)
            for name, requires, repository in entries
        ]
        if packrat:
            text = "\n".join(["PackratFormat: 1.4\n", *locked])
            _write(project / "packrat" / "packrat.lock", text)
        else:
            packages = {entry["Package"]: entry for entry in locked}
            _write(project / "renv.lock", json.dumps({"Packages": packages}))

    @pytest.mark.parametrize("packrat", [False, True])
    @pytest.mark.parametrize(
        ("remote", "repository", "origin"),
        [
            ("team/inner", "team/inner", "git+https://github.com/team/inner"),
            ("team/inner@v1", "", ""),
            # The lockfile alone says which package the repository holds.
            ("team/r-tools", "team/r-tools", "git+https://github.com/team/r-tools"),
        ],
    )
    @respx.mock
    def test_remote_of_a_transitive_package_that_a_lockfile_holds(
        self, tmp_path, packrat, remote, repository, origin
    ):
        _write(
            tmp_path / "DESCRIPTION",
            f"Package: proj\nLicense: MIT\nImports: outer\nRemotes: {remote}\n",
        )
        self._write_lock(tmp_path, packrat, ("outer", ("inner",), ""), ("inner", (), repository))
        _mock_cran(("outer", "1.0.0", "MIT"), ("inner", "1.0.0", "MIT"))
        _, data = _check_json(tmp_path)
        rows = {name: (row["origin"], row["direct_ancestors"]) for name, row in _rows(data).items()}
        assert rows == {"outer": ("", []), "inner": (origin, ["outer"])}
        assert data["diagnostics"] == []
        # A scan that reads no lockfile cannot tell what the remote is for.
        _, data = _check_json(tmp_path, "--no-transitive")
        assert ["cannot be matched" in diag["reason"] for diag in data["diagnostics"]] == [True]

    @respx.mock
    def test_remote_of_a_declared_package_that_only_a_lockfile_names(self, tmp_path):
        _write(
            tmp_path / "DESCRIPTION",
            "Package: proj\nLicense: MIT\nImports: outer, other\nRemotes: team/analysis\n",
        )
        self._write_lock(tmp_path, False, ("outer", (), "team/analysis"), ("other", (), ""))
        _mock_cran(("outer", "1.0.0", "MIT"), ("other", "1.0.0", "MIT"))
        _, data = _check_json(tmp_path)
        assert {name: row["origin"] for name, row in _rows(data).items()} == {
            "outer": "git+https://github.com/team/analysis",
            "other": "",
        }
        assert data["diagnostics"] == []

    @respx.mock
    def test_remote_that_the_lockfile_does_not_hold_is_a_gap(self, tmp_path):
        _write(
            tmp_path / "DESCRIPTION",
            "Package: proj\nLicense: MIT\nImports: outer\nRemotes: team/inner\n",
        )
        self._write_lock(tmp_path, False, ("outer", (), ""))
        _mock_cran(("outer", "1.0.0", "MIT"))
        _, data = _check_json(tmp_path)
        assert {name: row["origin"] for name, row in _rows(data).items()} == {
            "outer": "",
            "inner": "git+https://github.com/team/inner",
        }
        assert any("cannot be matched" in diag["reason"] for diag in data["diagnostics"])

    @respx.mock
    def test_remote_that_is_a_workspace_package_still_counts_as_filtered(self, tmp_path):
        _write(
            tmp_path / "DESCRIPTION",
            "Package: proj\nImports: regular, ownpkg\nRemotes: local::pkgs/ownpkg\n",
        )
        _write(tmp_path / "pkgs" / "ownpkg" / "DESCRIPTION", "Package: ownpkg\nType: Package\n")
        _mock_cran(("regular", "1.0.0", "MIT + file LICENSE"))
        _refuse_everything_else()
        result = CliRunner().invoke(main, ["check", "--path", str(tmp_path), "-f", "json"])
        assert "Excluded 1 local R workspace package reference(s)" in result.output


# -------------------------------------------------------------------------- npm


def _npm_manifest(root: Path, dependencies: dict[str, str], **extra: object) -> None:
    (root / "package.json").parent.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps({"name": "app", "license": "MIT", "dependencies": dependencies} | extra),
        encoding="utf-8",
    )


def _mock_npm_package(name: str, version: str, license_id: str = "MIT") -> None:
    meta = {"name": name, "version": version, "license": license_id}
    respx.get(f"https://registry.npmjs.org/{name}").mock(
        return_value=httpx.Response(200, json={"versions": {version: meta}})
    )
    for suffix in ("latest", version):
        respx.get(f"https://registry.npmjs.org/{name}/{suffix}").mock(
            return_value=httpx.Response(200, json=meta)
        )


class TestNpmManifestSpecs:
    _SPECS = {
        "git-fork": "git+https://tok3n@git.example.org/team/git-fork.git#v1.2.0",
        "hub-fork": "team/hub-fork#main",
        "tarball-fork": "https://dl.example.org/tarball-fork-1.0.0.tgz",
        "aliased-fork": "npm:real-name@github:team/aliased",
        "regular": "^1.0.0",
    }
    _ORIGINS = {
        "git-fork": "git+https://git.example.org/team/git-fork.git@v1.2.0",
        "hub-fork": "git+https://github.com/team/hub-fork@main",
        "tarball-fork": "https://dl.example.org/tarball-fork-1.0.0.tgz",
        "real-name": "git+https://github.com/team/aliased",
        "regular": "",
    }

    @respx.mock
    @pytest.mark.parametrize("flags", [(), ("--no-transitive",)])
    def test_git_shorthand_and_tarball_specs_are_unknown_without_a_lookup(self, tmp_path, flags):
        _npm_manifest(tmp_path, self._SPECS)
        # The public registry owns every one of these names.
        for name in ("git-fork", "hub-fork", "tarball-fork", "aliased-fork", "real-name"):
            _mock_npm_package(name, "9.9.9", "MIT")
        _mock_npm_package("regular", "1.0.0", "MIT")
        result, data = _check_json(tmp_path, *flags)
        assert result.exit_code == 1
        rows = _rows(data)
        assert {name: row["origin"] for name, row in rows.items()} == self._ORIGINS
        for name, row in rows.items():
            expected = ("MIT", "1.0.0") if name == "regular" else ("UNKNOWN", "")
            assert (row["license"], row["resolved_version"]) == expected, name
        assert rows["git-fork"]["source"] == "package.json"
        assert (
            _requests_mentioning("git-fork", "hub-fork", "tarball-fork", "aliased", "real-name")
            == []
        )
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_registry_and_git_declarations_of_one_name_are_two_rows(self, tmp_path):
        _npm_manifest(tmp_path / "a", {"shared": "^1.0.0"}, name="a")
        _npm_manifest(tmp_path / "b", {"shared": "github:team/shared#abc"}, name="b")
        _mock_npm_package("shared", "1.0.0", "MIT")
        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert sorted(
            (d["name"], d["origin"], d["license"], d["source"]) for d in data["dependencies"]
        ) == [
            ("shared", "", "MIT", "a/package.json"),
            ("shared", "git+https://github.com/team/shared@abc", "UNKNOWN", "b/package.json"),
        ]


# A scheme is the same one in any case, and ``git:host/path`` is npm's short
# form of a ``git://`` URL. Each spec with the name and the origin of its row.
_NPM_SCHEMES_IN_ANY_CASE = {
    "git-fork": ("GIT://git.example.org/team/a", "git-fork", "git+git://git.example.org/team/a"),
    "ssh-fork": (
        "Git+SSH://git@git.example.org/team/b.git#v1",
        "ssh-fork",
        "git+ssh://git.example.org/team/b.git@v1",
    ),
    "short-fork": ("git:git.example.org/team/c", "short-fork", "git+git://git.example.org/team/c"),
    "hub-fork": ("GITHUB:Team/D#Main", "hub-fork", "git+https://github.com/Team/D@Main"),
    "tarball-fork": (
        "HTTPS://dl.example.org/E-1.0.0.tgz",
        "tarball-fork",
        "https://dl.example.org/E-1.0.0.tgz",
    ),
    "bundled": ("File:../../Bundled", "bundled", "../../Bundled"),
    "aliased-fork": ("NPM:real-name@GitHub:team/f", "real-name", "git+https://github.com/team/f"),
}


def _assert_off_registry_rows(rows: dict[str, dict]) -> None:
    """The rows for ``_NPM_SCHEMES_IN_ANY_CASE``, for none of which a request was sent."""
    assert {
        name: (row["license"], row["resolved_version"], row["origin"]) for name, row in rows.items()
    } == {name: ("UNKNOWN", "", origin) for _, name, origin in _NPM_SCHEMES_IN_ANY_CASE.values()}
    names = {name for _, name, _ in _NPM_SCHEMES_IN_ANY_CASE.values()}
    assert _requests_mentioning(*names, *_NPM_SCHEMES_IN_ANY_CASE) == []


class TestNpmSchemesInAnyCase:
    @pytest.fixture(autouse=True)
    def _names_the_registry_has(self):
        with respx.mock:
            for name in (*_NPM_SCHEMES_IN_ANY_CASE, "real-name"):
                _mock_npm_package(name, "9.9.9", "MIT")
            yield

    @pytest.mark.parametrize("flags", [(), ("--no-transitive",)])
    def test_in_a_manifest(self, tmp_path, flags):
        specs = {name: spec for name, (spec, _, _) in _NPM_SCHEMES_IN_ANY_CASE.items()}
        _npm_manifest(tmp_path / "app", specs)
        _, data = _check_json(tmp_path / "app", *flags)
        _assert_off_registry_rows(_rows(data))

    @pytest.mark.parametrize("field", ["dependencies", "optionalDependencies", "peerDependencies"])
    def test_in_a_published_package(self, tmp_path, field):
        specs = {name: spec for name, (spec, _, _) in _NPM_SCHEMES_IN_ANY_CASE.items()}
        _npm_manifest(tmp_path, {"parent": "1.0.0"})
        TestNpmPublishedSpecs._mock_parent({field: specs})
        _, data = _check_json(tmp_path)
        rows = _rows(data)
        assert rows.pop("parent")["license"] == "MIT"
        _assert_off_registry_rows(rows)

    def test_alias_and_range_are_read_as_ever(self, tmp_path):
        _npm_manifest(tmp_path, {"local-name": "NPM:real-name@^9.0.0"})
        _, data = _check_json(tmp_path)
        row = _rows(data)["real-name"]
        assert (row["license"], row["resolved_version"], row["origin"]) == ("MIT", "9.9.9", "")


class TestNpmPublishedSpecs:
    """What a package on the registry declares from outside it."""

    @staticmethod
    def _mock_parent(document: dict[str, object]) -> None:
        meta = {"name": "parent", "version": "1.0.0", "license": "MIT"} | document
        for path, body in (("parent", {"versions": {"1.0.0": meta}}), ("parent/1.0.0", meta)):
            respx.get(f"https://registry.npmjs.org/{path}").mock(
                return_value=httpx.Response(200, json=body)
            )

    @respx.mock
    @pytest.mark.parametrize("field", ["dependencies", "optionalDependencies", "peerDependencies"])
    def test_requirement_from_outside_the_registry_is_unknown_without_a_lookup(
        self, tmp_path, field
    ):
        _npm_manifest(tmp_path, {"parent": "^1.0.0"})
        self._mock_parent(
            {
                field: {
                    "git-fork": "git+https://tok3n@git.example.org/team/git-fork.git#v1.2.0",
                    "hub-fork": "team/hub-fork",
                    "tarball-fork": "https://dl.example.org/tarball-fork-1.0.0.tgz",
                    "bundled": "file:./vendor/bundled",
                }
            }
        )
        # The public registry owns every one of these names.
        for name in ("git-fork", "hub-fork", "tarball-fork", "bundled"):
            _mock_npm_package(name, "9.9.9", "MIT")
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        rows = _rows(data)
        assert {
            name: (row["license"], row["resolved_version"], row["origin"])
            for name, row in rows.items()
        } == {
            "parent": ("MIT", "1.0.0", ""),
            "git-fork": (
                "UNKNOWN",
                "",
                "git+https://git.example.org/team/git-fork.git@v1.2.0",
            ),
            "hub-fork": ("UNKNOWN", "", "git+https://github.com/team/hub-fork"),
            "tarball-fork": ("UNKNOWN", "", "https://dl.example.org/tarball-fork-1.0.0.tgz"),
            "bundled": ("UNKNOWN", "", "./vendor/bundled"),
        }
        assert rows["git-fork"]["direct_ancestors"] == ["parent"]
        assert _requests_mentioning("git-fork", "hub-fork", "tarball-fork", "bundled") == []
        assert "tok3n" not in result.output

    @respx.mock
    def test_registry_package_of_the_same_name_is_another_row(self, tmp_path):
        _npm_manifest(tmp_path, {"parent": "^1.0.0", "shared": "^1.0.0"})
        self._mock_parent({"dependencies": {"shared": "github:team/shared#abc"}})
        _mock_npm_package("shared", "1.0.0", "MIT")
        _, data = _check_json(tmp_path)
        assert sorted(
            (d["name"], d["origin"], d["license"], d["direct_ancestors"])
            for d in data["dependencies"]
        ) == [
            ("parent", "", "MIT", []),
            ("shared", "", "MIT", []),
            ("shared", "git+https://github.com/team/shared@abc", "UNKNOWN", ["parent"]),
        ]

    def test_no_path_on_this_machine_is_looked_at(self, monkeypatch):
        touched = _record_path_io(monkeypatch, "lib")
        paths = ["../lib", "./lib", "//example.invalid/lib", r"\\example.invalid\lib", "~/lib"]
        assert [published_spec_origin(path) for path in paths] == paths
        assert [published_spec_origin(f"file:{path}") for path in paths] == paths
        assert touched == []


class TestPnpmLockOffRegistry:
    @respx.mock
    def test_packages_from_git_a_tarball_and_a_directory(self, tmp_path):
        project = tmp_path / "project"
        _npm_manifest(
            project,
            {
                "regular": "^1.0.0",
                "git-fork": "git+https://git.example.org/team/git-fork.git#main",
                "hub-fork": "github:team/hub-fork",
                "tarball-fork": "https://dl.example.org/tarball-fork-1.0.0.tgz",
            },
        )
        _write(
            project / "pnpm-lock.yaml",
            """\
            lockfileVersion: '9.0'
            packages:
              regular@1.0.0:
                resolution: {integrity: sha512-reg}
              via-git@2.0.0:
                resolution: {integrity: sha512-via}
              git-fork@git+https://git.example.org/team/git-fork.git#0123abcd:
                resolution:
                  commit: 0123abcd
                  repo: https://tok3n@git.example.org/team/git-fork.git
                  type: git
                version: 1.2.0
              hub-fork@https://codeload.github.com/team/hub-fork/tar.gz/4567cdef:
                resolution: {tarball: https://codeload.github.com/team/hub-fork/tar.gz/4567cdef}
                version: 0.4.0
              tarball-fork@https://dl.example.org/tarball-fork-1.0.0.tgz:
                resolution: {integrity: sha512-tar, tarball: https://dl.example.org/tarball-fork-1.0.0.tgz}
                version: 1.0.0
              dir-outside@file:../dir-outside:
                resolution: {directory: ../dir-outside, type: directory}
              tgz-outside@file:../tgz-outside.tgz:
                resolution: {integrity: sha512-tgz, tarball: file:../tgz-outside.tgz}
                version: 3.0.0
              dir-inside@file:packages/dir-inside:
                resolution: {directory: packages/dir-inside, type: directory}
              spec-only@file:../spec-only:
                version: 0.0.1
              odd-git@git+ssh://git@git.example.org/team/odd-git.git#beef:
                version: 0.0.2
              odd-tarball@tarball:something:
                version: 0.0.3
              member@workspace:packages/member: {}
              linked@link:../linked: {}
            snapshots:
              regular@1.0.0: {}
              via-git@2.0.0: {}
              git-fork@git+https://git.example.org/team/git-fork.git#0123abcd:
                dependencies:
                  via-git: 2.0.0
            """,
        )
        _mock_npm_package("regular", "1.0.0")
        _mock_npm_package("via-git", "2.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {name: (row["origin"], row["resolved_version"]) for name, row in rows.items()} == {
            "regular": ("", "1.0.0"),
            "via-git": ("", "2.0.0"),
            # The lockfile records the commit, the tarball, and the integrity.
            "git-fork": ("git+https://git.example.org/team/git-fork.git@0123abcd", "1.2.0"),
            "hub-fork": ("https://codeload.github.com/team/hub-fork/tar.gz/4567cdef", "0.4.0"),
            "tarball-fork": ("https://dl.example.org/tarball-fork-1.0.0.tgz#sha512-tar", "1.0.0"),
        }
        assert rows["git-fork"]["source"] == "package.json"
        # The registry package only the git dependency pulls in is still reported.
        assert rows["via-git"]["direct_ancestors"] == ["git-fork"]
        assert all(
            row["license"] == ("UNKNOWN" if row["origin"] else "MIT") for row in rows.values()
        )
        assert (
            _requests_mentioning(
                "git-fork",
                "hub-fork",
                "tarball-fork",
                "dir-",
                "tgz-",
                "spec-only",
                "odd-",
                "member",
            )
            == []
        )
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_packages_no_manifest_declares_keep_their_origin(self, tmp_path):
        # A lockfile with no manifest beside it: nothing is dropped, and the
        # path, git, and unreadable forms each say what the lockfile records.
        project = tmp_path / "project"
        _dirs(project, "packages/dir-inside")
        _write(
            project / "pnpm-lock.yaml",
            """\
            lockfileVersion: '9.0'
            packages:
              dir-outside@file:../dir-outside:
                resolution: {directory: ../dir-outside, type: directory}
              tgz-outside@file:../tgz-outside.tgz:
                resolution: {integrity: sha512-tgz, tarball: file:../tgz-outside.tgz}
                version: 3.0.0
              dir-inside@file:packages/dir-inside:
                resolution: {directory: packages/dir-inside, type: directory}
              spec-only@file:../spec-only:
                version: 0.0.1
              odd-git@git+ssh://git@git.example.org/team/odd-git.git#beef:
                version: 0.0.2
              odd-tarball@tarball:something:
                version: 0.0.3
              no-commit@git+https://git.example.org/team/no-commit.git:
                resolution: {repo: https://git.example.org/team/no-commit.git, type: git}
                version: [1]
              dup@file:../dup:
                resolution: {directory: ../dup, type: directory}
              /dup@file:../dup:
                resolution: {directory: ../dup, type: directory}
              member@workspace:packages/member: {}
              linked@link:../linked: {}
            """,
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert {
            name: (row["origin"], row["resolved_version"]) for name, row in _rows(data).items()
        } == {
            "dir-outside": ("../dir-outside", ""),
            "tgz-outside": ("../tgz-outside.tgz", "3.0.0"),
            "spec-only": ("../spec-only", "0.0.1"),
            "odd-git": ("git+ssh://git.example.org/team/odd-git.git@beef", "0.0.2"),
            "odd-tarball": ("tarball:something", "0.0.3"),
            "no-commit": ("git+https://git.example.org/team/no-commit.git", ""),
            "dup": ("../dup", ""),
            "member": ("packages/member", ""),
            "linked": ("../linked", ""),
        }
        assert len(data["dependencies"]) == 9
        assert respx.calls.call_count == 0

    @respx.mock
    def test_version_6_git_entry_keyed_by_repository_path(self, tmp_path):
        _npm_manifest(tmp_path, {"regular": "^1.0.0", "old-fork": "github:team/old-fork"})
        _write(
            tmp_path / "pnpm-lock.yaml",
            """\
            lockfileVersion: '6.0'
            packages:
              /regular@1.0.0:
                resolution: {integrity: sha512-reg}
              /@scope/scoped@2.0.0:
                resolution: {integrity: sha512-sc}
              github.com/team/old-fork/0123abcd:
                resolution: {tarball: https://codeload.github.com/team/old-fork/tar.gz/0123abcd}
                name: old-fork
                version: 0.3.0
                dependencies:
                  '@scope/scoped': 2.0.0
              git.example.org/team/typed/89ab:
                resolution: {commit: 89ab, repo: https://git.example.org/team/typed.git, type: git}
                name: typed
                version: 0.1.0
              github.com/team/nameless/ffff:
                resolution: {tarball: https://codeload.github.com/team/nameless/tar.gz/ffff}
              github.com/team/unlocated/eeee:
                name: unlocated
              '@broken':
                resolution: {integrity: sha512-x}
            """,
        )
        _mock_npm_package("regular", "1.0.0")
        _mock_npm_package("@scope/scoped", "2.0.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {name: row["origin"] for name, row in rows.items()} == {
            "regular": "",
            "@scope/scoped": "",
            "old-fork": "https://codeload.github.com/team/old-fork/tar.gz/0123abcd",
            # Not declared by the manifest, so not reached from a direct
            # dependency: dropped with the other orphans.
        }
        assert rows["old-fork"]["resolved_version"] == "0.3.0"
        assert rows["@scope/scoped"]["direct_ancestors"] == ["old-fork"]
        assert _requests_mentioning("old-fork", "typed", "nameless", "unlocated") == []


# ----------------------------------------------------------------------- Python


def _mock_pypi_release(name: str, version: str, license_id: str = "MIT") -> None:
    """Answer PyPI's project and version endpoints for ``name`` at ``version``."""
    payload = {
        "info": {"license": license_id, "version": version, "classifiers": [], "requires_dist": []},
        "releases": {version: [{}]},
    }
    for url in (
        f"https://pypi.org/pypi/{name}/json",
        f"https://pypi.org/pypi/{name}/{version}/json",
    ):
        respx.get(url).mock(return_value=httpx.Response(200, json=payload))


def _origins(data: dict) -> dict[str, str]:
    return {dep["name"]: dep["origin"] for dep in data["dependencies"]}


_PY_FORKS = ("wheel-fork", "git-fork", "localonly", "dev-fork", "grp-fork", "rel-fork")


class TestPythonDirectReferences:
    """PEP 508 direct references: one UNKNOWN row each, and no PyPI request."""

    @respx.mock
    @pytest.mark.parametrize("flags", [(), ("--no-transitive",)])
    def test_pyproject_pep621_references(self, tmp_path, flags):
        project = tmp_path / "project"
        _dirs(project, "libs/own-lib")
        _write(
            project / "pyproject.toml",
            """\
            [project]
            name = "app"
            license = "MIT"
            dependencies = [
                "regular",
                "wheel-fork @ https://dl.example.org/w/wheel_fork-2.0-py3-none-any.whl#sha256=0123abcd",
                "git-fork[extra] @ git+https://tok3n@git.example.org/team/git-fork.git@v1.2#egg=x",
                "localonly @ file:///opt/pkgs/localonly",
                "rel-fork @ file:../rel-fork",
                "own-lib @ file:./libs/own-lib",
            ]

            [project.optional-dependencies]
            dev = ["dev-fork @ git+https://git.example.org/team/dev-fork.git"]

            [dependency-groups]
            test = ["grp-fork @ git+ssh://git@git.example.org/team/grp-fork.git@abc123"]
            """,
        )
        # PyPI owns every one of these names, under another license.
        for name in (*_PY_FORKS, "own-lib"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        _mock_pypi_release("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", *flags)
        assert result.exit_code == 1
        assert _origins(data) == {
            "regular": "",
            "wheel-fork": "https://dl.example.org/w/wheel_fork-2.0-py3-none-any.whl#sha256=0123abcd",
            "git-fork": "git+https://git.example.org/team/git-fork.git@v1.2",
            "localonly": "/opt/pkgs/localonly",
            "rel-fork": "../rel-fork",
            "dev-fork": "git+https://git.example.org/team/dev-fork.git",
            "grp-fork": "git+ssh://git.example.org/team/grp-fork.git@abc123",
        }
        rows = _rows(data)
        for name in _PY_FORKS:
            assert (rows[name]["license"], rows[name]["resolved_version"]) == ("UNKNOWN", ""), name
            assert rows[name]["source"] == "pyproject.toml"
        assert (rows["regular"]["license"], rows["regular"]["resolved_version"]) == ("MIT", "1.0.0")
        assert rows["dev-fork"]["group"] == "dev"
        assert _requests_mentioning(*_PY_FORKS, "own-lib") == []
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_setup_cfg_and_setup_py_references(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "vendor-src/cfg-own")
        _write(
            project / "setup.cfg",
            """\
            [metadata]
            name = app
            license = MIT

            [options]
            install_requires =
                regular
                cfg-fork @ https://dl.example.org/cfg_fork-1.0.tar.gz
                cfg-own @ file:./vendor-src/cfg-own

            [options.extras_require]
            dev =
                cfg-dev-fork @ git+https://git.example.org/team/cfg-dev-fork.git@main
            """,
        )
        _write(
            project / "sub" / "setup.py",
            """\
            from setuptools import setup

            setup(
                name="sub",
                install_requires=[
                    "py-fork @ git+https://git.example.org/team/py-fork.git@v3",
                    "py-own @ file:.",
                ],
                extras_require={"test": ["py-test-fork @ https://dl.example.org/py_test_fork.zip"]},
            )
            """,
        )
        forks = ("cfg-fork", "cfg-dev-fork", "py-fork", "py-test-fork")
        for name in (*forks, "cfg-own", "py-own"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        _mock_pypi_release("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            "cfg-fork": "https://dl.example.org/cfg_fork-1.0.tar.gz",
            "cfg-dev-fork": "git+https://git.example.org/team/cfg-dev-fork.git@main",
            "py-fork": "git+https://git.example.org/team/py-fork.git@v3",
            "py-test-fork": "https://dl.example.org/py_test_fork.zip",
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert rows["py-fork"]["source"] == "sub/setup.py"
        assert _requests_mentioning(*forks, "cfg-own", "py-own") == []

    @respx.mock
    def test_review_keyed_on_the_reference_clears_the_row(self, tmp_path):
        _write(
            tmp_path / "pyproject.toml",
            """\
            [project]
            name = "app"
            license = "MIT"
            dependencies = ["Git_Fork @ git+https://git.example.org/team/git-fork.git@v1.2"]
            """,
        )
        _refuse_everything_else()
        result = CliRunner().invoke(main, ["init-review-file", "--path", str(tmp_path)])
        assert result.exit_code == 0
        scaffold = (tmp_path / REVIEW_FILE_NAME).read_text(encoding="utf-8")
        assert 'source = "git+https://git.example.org/team/git-fork.git@v1.2"\n' in scaffold
        (tmp_path / REVIEW_FILE_NAME).write_text(
            scaffold.replace('license = ""', 'license = "BSD-3-Clause"'),
            encoding="utf-8",
            newline="\n",
        )
        # No lockfile records the reference: that is accepted here, so the
        # row alone decides the exit code.
        result, data = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 0
        assert _rows(data)["Git_Fork"]["license"] == "BSD-3-Clause"
        assert respx.calls.call_count == 0


class TestPythonPublishedReferences:
    """Direct references in the metadata of a package on PyPI."""

    @staticmethod
    def _project(root: Path, *requires_dist: str) -> None:
        _write(root / "requirements.txt", "parent>=1\nshared>=1\n")
        _mock_pypi_release("shared", "1.0.0")
        info = {
            "version": "1.0.0",
            "license_expression": "MIT",
            "requires_dist": list(requires_dist),
        }
        for suffix in ("", "/1.0.0"):
            respx.get(f"https://pypi.org/pypi/parent{suffix}/json").mock(
                return_value=httpx.Response(200, json={"info": info, "releases": {"1.0.0": [{}]}})
            )

    @respx.mock
    def test_requirement_from_outside_pypi_is_unknown_without_a_lookup(self, tmp_path):
        self._project(
            tmp_path,
            "git-fork[extra] @ git+https://tok3n@git.example.org/team/git-fork.git@v1.2",
            "wheel-fork @ https://dl.example.org/w/wheel_fork-2.0-py3-none-any.whl",
            "local-fork @ file:///srv/build/local-fork",
            "shared @ git+https://git.example.org/team/shared.git@abc",
        )
        # PyPI owns every one of these names.
        for name in ("git-fork", "wheel-fork", "local-fork"):
            _mock_pypi_release(name, "9.9.9")
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        assert sorted(
            (d["name"], d["origin"], d["license"], d["resolved_version"], d["direct_ancestors"])
            for d in data["dependencies"]
        ) == [
            (
                "git-fork",
                "git+https://git.example.org/team/git-fork.git@v1.2",
                "UNKNOWN",
                "",
                ["parent"],
            ),
            ("local-fork", "/srv/build/local-fork", "UNKNOWN", "", ["parent"]),
            ("parent", "", "MIT", "1.0.0", []),
            ("shared", "", "MIT", "1.0.0", []),
            (
                "shared",
                "git+https://git.example.org/team/shared.git@abc",
                "UNKNOWN",
                "",
                ["parent"],
            ),
            (
                "wheel-fork",
                "https://dl.example.org/w/wheel_fork-2.0-py3-none-any.whl",
                "UNKNOWN",
                "",
                ["parent"],
            ),
        ]
        assert _requests_mentioning("git-fork", "wheel-fork", "wheel_fork", "local-fork") == []
        assert "tok3n" not in result.output

    def test_no_path_on_this_machine_is_looked_at(self, monkeypatch):
        touched = _record_path_io(monkeypatch, "lib")
        paths = ["../lib", "./lib", "//example.invalid/lib", r"\\example.invalid\lib", "~/lib"]
        assert [published_reference_origin(path) for path in paths] == paths
        assert published_reference_origin("file:../lib") == "../lib"
        assert touched == []


class TestPythonSourceTables:
    """Poetry, uv, and Pipfile source tables."""

    @respx.mock
    def test_poetry_git_path_and_url_tables(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "libs/path-inside", "tools/dev-inside")
        _write(
            project / "pyproject.toml",
            """\
            [tool.poetry]
            name = "app"
            license = "MIT"

            [[tool.poetry.source]]
            name = "internal"
            url = "https://pypi.internal.example.org/simple"

            [tool.poetry.dependencies]
            python = "^3.11"
            regular = ">=1.0"
            mirrored = { version = ">=2.0", source = "internal" }
            git-rev = { git = "https://tok3n@git.example.org/team/git-rev.git", rev = "0123abc" }
            git-tag = { git = "https://git.example.org/team/git-tag.git", tag = "v1.0" }
            git-branch = { git = "https://git.example.org/team/git-branch.git", branch = "main" }
            git-bare = { git = "https://git.example.org/team/git-bare.git" }
            url-dep = { url = "https://dl.example.org/url_dep-1.0.tar.gz" }
            path-outside = { path = "../path-outside", develop = true }
            path-inside = { path = "libs/path-inside" }
            multi = [
                { version = "^1.0", python = "<3.12" },
                { git = "https://git.example.org/team/multi.git", python = ">=3.12" },
            ]
            bad-git = { git = 7 }

            [tool.poetry.group.dev.dependencies]
            dev-git = { git = "https://git.example.org/team/dev-git.git" }
            dev-inside = { path = "tools/dev-inside" }
            """,
        )
        forks = (
            "git-rev",
            "git-tag",
            "git-branch",
            "git-bare",
            "url-dep",
            "path-outside",
            "multi",
            "bad-git",
            "dev-git",
        )
        for name in (*forks, "path-inside", "dev-inside"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        _mock_pypi_release("regular", "1.0.0")
        # An alternate index is not an off-registry source: the name is
        # looked up on PyPI.
        _mock_pypi_release("mirrored", "2.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict", "--no-require-lockfile")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            "mirrored": "",
            "git-rev": "git+https://git.example.org/team/git-rev.git@0123abc",
            "git-tag": "git+https://git.example.org/team/git-tag.git@v1.0",
            "git-branch": "git+https://git.example.org/team/git-branch.git@main",
            "git-bare": "git+https://git.example.org/team/git-bare.git",
            "url-dep": "https://dl.example.org/url_dep-1.0.tar.gz",
            "path-outside": "../path-outside",
            "multi": "git+https://git.example.org/team/multi.git",
            "bad-git": "unrecorded source",
            "dev-git": "git+https://git.example.org/team/dev-git.git",
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert rows["mirrored"]["license"] == "MIT"
        assert rows["dev-git"]["group"] == "dev"
        assert _requests_mentioning(*forks, "path-inside", "dev-inside") == []
        assert _requests_mentioning("mirrored")
        # The value that is not a string is on record. The other entry says
        # that the two registry requirements were resolved without a lockfile.
        assert _file_diagnostics(data) == [
            {
                "path": "pyproject.toml",
                "reason": "an entry of tool.poetry.dependencies has an unexpected type; ignored",
                "severity": "gap",
            }
        ]

    @respx.mock
    def test_uv_sources(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "libs/path-inside")
        _write(
            project / "pyproject.toml",
            """\
            [project]
            name = "app"
            license = "MIT"
            dependencies = [
                "regular",
                "indexed",
                "Git.Fork>=1.0",
                "url-fork",
                "path-outside",
                "path-inside",
                "member",
                "per-os",
                "already @ git+https://git.example.org/team/already.git@v1",
            ]

            [dependency-groups]
            dev = ["dev-fork"]

            [tool.uv.workspace]
            members = ["packages/*"]

            [[tool.uv.index]]
            name = "internal"
            url = "https://pypi.internal.example.org/simple"

            [tool.uv.sources]
            indexed = { index = "internal" }
            git-fork = { git = "https://git.example.org/team/git-fork.git", tag = "v1.0" }
            url-fork = { url = "https://dl.example.org/url_fork-1.0-py3-none-any.whl" }
            path-outside = { path = "../path-outside", editable = true }
            path-inside = { path = "libs/path-inside" }
            member = { workspace = true }
            per-os = [
                { index = "internal", marker = "os_name != 'nt'" },
                { git = "https://git.example.org/team/per-os.git", marker = "os_name == 'nt'" },
                "not a table",
            ]
            already = { git = "https://git.example.org/team/other.git" }
            dev-fork = { git = "https://git.example.org/team/dev-fork.git", branch = "main" }
            shared-fork = { git = "https://git.example.org/team/shared-fork.git", rev = "abc" }
            overridden = { git = "https://git.example.org/team/overridden.git" }
            """,
        )
        # A workspace member inherits the root's sources; its own win.
        _write(
            project / "packages" / "member" / "pyproject.toml",
            """\
            [project]
            name = "member"
            dependencies = ["shared-fork", "overridden", "regular"]

            [tool.uv.sources]
            overridden = { index = "internal" }
            """,
        )
        forks = ("git-fork", "url-fork", "path-outside", "per-os", "already", "dev-fork")
        for name in (*forks, "shared-fork", "path-inside", "member"):
            _mock_pypi_release(name.replace("git-fork", "Git.Fork"), "9.9.9", "GPL-3.0-only")
        for name in ("regular", "indexed", "overridden"):
            _mock_pypi_release(name, "1.0.0")
        _refuse_everything_else()
        result = CliRunner().invoke(
            main,
            ["check", "--path", str(project), "--dev", "--no-strict", "-f", "json"],
        )
        assert result.exit_code == 0
        assert "Excluded 1 local Python workspace package reference(s)" in result.output
        data = json.loads(result.output[result.output.index("{") :])
        assert _origins(data) == {
            "regular": "",
            "indexed": "",
            "overridden": "",
            "Git.Fork": "git+https://git.example.org/team/git-fork.git@v1.0",
            "url-fork": "https://dl.example.org/url_fork-1.0-py3-none-any.whl",
            "path-outside": "../path-outside",
            "per-os": "git+https://git.example.org/team/per-os.git",
            # The requirement's own direct reference wins over the table.
            "already": "git+https://git.example.org/team/already.git@v1",
            "dev-fork": "git+https://git.example.org/team/dev-fork.git@main",
            "shared-fork": "git+https://git.example.org/team/shared-fork.git@abc",
        }
        rows = _rows(data)
        assert rows["shared-fork"]["source"] == "packages/member/pyproject.toml"
        assert rows["Git.Fork"]["resolved_version"] == ""
        assert rows["dev-fork"]["group"] == "dev"
        assert _requests_mentioning(*forks, "git.fork", "shared-fork", "path-inside") == []
        assert _requests_mentioning("indexed") and _requests_mentioning("overridden")

    @respx.mock
    def test_uv_workspace_sources_reach_the_workspace_members_only(self, tmp_path):
        project = tmp_path / "project"
        fork = "https://git.example.org/team"
        _write(
            project / "pyproject.toml",
            f"""\
            [project]
            name = "root"
            license = "MIT"
            dependencies = ["root-fork"]

            [tool.uv.workspace]
            members = ["packages/*", "services/**"]
            exclude = ["packages/left-out", "services/**/draft-*"]

            [tool.uv.sources]
            root-fork = {{ git = "{fork}/root-fork.git" }}
            member-fork = {{ git = "{fork}/member-fork.git" }}
            deep-fork = {{ git = "{fork}/deep-fork.git" }}
            left-out-dep = {{ git = "{fork}/left-out-dep.git" }}
            draft-dep = {{ git = "{fork}/draft-dep.git" }}
            nested-dep = {{ git = "{fork}/nested-dep.git" }}
            outsider-dep = {{ git = "{fork}/outsider-dep.git" }}
            """,
        )
        # Where each project lies below the root, and what it depends on.
        projects = {
            "packages/member": "member-fork",
            "services/billing/api": "deep-fork",
            "packages/left-out": "left-out-dep",
            "services/billing/draft-v2": "draft-dep",
            "packages/member/nested": "nested-dep",
            "tools/outsider": "outsider-dep",
        }
        for directory, dependency in projects.items():
            name = directory.rsplit("/", 1)[-1]
            _write(
                project / directory / "pyproject.toml",
                f'[project]\nname = "{name}"\ndependencies = ["{dependency}"]\n',
            )
        forks = ("root-fork", "member-fork", "deep-fork")
        registry = ("left-out-dep", "draft-dep", "nested-dep", "outsider-dep")
        # PyPI owns the fork names too, under another license.
        for name in forks:
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        for name in registry:
            _mock_pypi_release(name, "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        # The root and the projects its ``members`` globs match take the
        # root's sources. A project a glob leaves out, one ``exclude`` names,
        # one nested in a member, and one elsewhere below the root do not:
        # their requirements are registry requirements.
        assert {name: (row["origin"], row["license"]) for name, row in rows.items()} == {
            **{name: (f"git+{fork}/{name}.git", "UNKNOWN") for name in forks},
            **{name: ("", "MIT") for name in registry},
        }
        assert rows["deep-fork"]["source"] == "services/billing/api/pyproject.toml"
        assert rows["outsider-dep"]["source"] == "tools/outsider/pyproject.toml"
        assert _requests_mentioning(*forks) == []
        assert all(_requests_mentioning(name) for name in registry)

    @respx.mock
    def test_pipfile_git_path_and_file_entries(self, tmp_path):
        project = tmp_path / "project"
        _write(
            project / "Pipfile",
            """\
            [packages]
            regular = "*"
            git-fork = { git = "https://tok3n@git.example.org/team/git-fork.git", ref = "v1.2" }
            hg-fork = { hg = "https://hg.example.org/team/hg-fork" }
            file-url = { file = "https://dl.example.org/file_url-1.0.tar.gz" }
            file-path = { file = "../wheels/file_path-1.0-py3-none-any.whl" }
            file-uri = { file = "file:///opt/wheels/file_uri-1.0-py3-none-any.whl" }
            path-outside = { path = "../path-outside", editable = true }
            itself = { path = ".", editable = true }

            [dev-packages]
            dev-fork = { git = "https://git.example.org/team/dev-fork.git" }
            """,
        )
        forks = (
            "git-fork",
            "hg-fork",
            "file-url",
            "file-path",
            "file-uri",
            "path-outside",
            "dev-fork",
        )
        for name in (*forks, "itself"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        _mock_pypi_release("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            "git-fork": "git+https://git.example.org/team/git-fork.git@v1.2",
            "hg-fork": "hg+https://hg.example.org/team/hg-fork",
            "file-url": "https://dl.example.org/file_url-1.0.tar.gz",
            "file-path": "../wheels/file_path-1.0-py3-none-any.whl",
            "file-uri": "/opt/wheels/file_uri-1.0-py3-none-any.whl",
            "path-outside": "../path-outside",
            "dev-fork": "git+https://git.example.org/team/dev-fork.git",
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert rows["git-fork"]["source"] == "Pipfile"
        assert _requests_mentioning(*forks, "itself") == []


class TestPythonRequirementsFiles:
    @respx.mock
    def test_url_vcs_and_path_lines(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "plugins/own-plugin", "vendor-src/own-vendored")
        # An archive inside the project is not something the scan reads.
        (project / "local_archive-1.0.tar.gz").write_bytes(b"")
        _write(
            project / "requirements.txt",
            """\
            --index-url https://pypi.internal.example.org/simple
            regular==1.0.0 --hash=sha256:aaaa
            named-fork @ https://dl.example.org/named_fork-2.0-py3-none-any.whl
            rel-named @ ../rel-named
            spaced-ref @ ../dir with space/spaced-ref ; python_version >= "3.9"
            git+https://tok3n@git.example.org/team/egg-fork.git@v1.2#egg=egg-fork&subdirectory=pkg
            git+https://git.example.org/team/vcs-fork.git@main
            hg+https://hg.example.org/team/hg-fork
            https://dl.example.org/wheels/wheel_fork-3.1-py3-none-any.whl --hash=sha256:bbbb
            https://dl.example.org/src/sdist-fork-0.9.tar.gz#sha256=cccc
            https://dl.example.org/src/snapshot.zip
            -e git+https://git.example.org/team/editable-fork.git#egg=editable-fork
            --editable=../editable-outside
            -e ../extras-outside[test,docs]
            -e .
            -e ./plugins/own-plugin
            ./vendor-src/own-vendored
            ../wheels/outside_wheel-1.0-py3-none-any.whl
            ..
            local_archive-1.0.tar.gz
            C:\\wheelhouse\\win_wheel-1.0-py3-none-any.whl
            """,
        )
        forks = (
            "named-fork",
            "rel-named",
            "spaced-ref",
            "egg-fork",
            "vcs-fork",
            "hg-fork",
            "wheel_fork",
            "sdist-fork",
            "snapshot",
            "editable-fork",
            "editable-outside",
            "extras-outside",
            "outside_wheel",
            "win_wheel",
        )
        for name in (*forks, "own-plugin", "own-vendored", "local_archive", "git", "https"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        _mock_pypi_release("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            "named-fork": "https://dl.example.org/named_fork-2.0-py3-none-any.whl",
            "rel-named": "../rel-named",
            "spaced-ref": "../dir with space/spaced-ref",
            # Named by ``#egg=``, by the archive's file name, or by the last
            # path segment.
            "egg-fork": "git+https://git.example.org/team/egg-fork.git@v1.2",
            "vcs-fork": "git+https://git.example.org/team/vcs-fork.git@main",
            "hg-fork": "hg+https://hg.example.org/team/hg-fork",
            "wheel_fork": "https://dl.example.org/wheels/wheel_fork-3.1-py3-none-any.whl#sha256:bbbb",
            "sdist-fork": "https://dl.example.org/src/sdist-fork-0.9.tar.gz#sha256=cccc",
            "snapshot": "https://dl.example.org/src/snapshot.zip",
            "editable-fork": "git+https://git.example.org/team/editable-fork.git",
            "editable-outside": "../editable-outside",
            "extras-outside": "../extras-outside",
            "outside_wheel": "../wheels/outside_wheel-1.0-py3-none-any.whl",
            "..": "..",
            "local_archive": "local_archive-1.0.tar.gz",
            "win_wheel": "C:\\wheelhouse\\win_wheel-1.0-py3-none-any.whl",
        }
        rows = _rows(data)
        assert (rows["regular"]["license"], rows["regular"]["resolved_version"]) == ("MIT", "1.0.0")
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert rows["egg-fork"]["source"] == "requirements.txt"
        assert _requests_mentioning(*forks, "own-", "local_archive") == []
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_editable_install_of_the_project_itself_is_not_a_dependency(self, tmp_path):
        _write(tmp_path / "requirements-dev.txt", "-e .\n-e .[test]\n--editable .\n.\n")
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--dev")
        assert result.exit_code == 0
        assert data["dependencies"] == []
        assert respx.calls.call_count == 0

    @respx.mock
    def test_relative_path_is_taken_from_the_file_that_names_it(self, tmp_path):
        project = tmp_path / "project"
        _write(project / "requirements.txt", "-r reqs/more.txt\n")
        # ``../libs/inside`` is inside the project from ``reqs/``; two levels
        # up is not.
        _write(project / "reqs" / "more.txt", "../libs/inside\n../../outside\n")
        _dirs(project, "libs/inside")
        _refuse_everything_else()
        _, data = _check_json(project, "--no-strict")
        assert [(d["name"], d["origin"], d["source"]) for d in data["dependencies"]] == [
            ("outside", "../../outside", "reqs/more.txt")
        ]


class TestPythonLockfiles:
    @respx.mock
    def test_uv_lock_git_url_path_and_directory_entries(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "libs/dir-inside", "libs/editable-inside")
        names = (
            "regular",
            "mirrored",
            "git-fork",
            "url-fork",
            "sdist-fork",
            "bare-url",
            "dir-outside",
            "path-outside",
            "dir-inside",
            "editable-outside",
            "editable-inside",
            "bad-source",
        )
        _write(
            project / "pyproject.toml",
            '[project]\nname = "app"\nlicense = "MIT"\ndependencies = '
            + json.dumps(list(names))
            + "\n\n[tool.uv.sources]\n"
            + 'dir-inside = { path = "libs/dir-inside" }\n'
            + 'editable-inside = { path = "libs/editable-inside", editable = true }\n',
        )
        _write(
            project / "uv.lock",
            """\
            version = 1

            [[package]]
            name = "app"
            version = "0.1.0"
            source = { virtual = "." }

            [[package]]
            name = "regular"
            version = "1.0.0"
            source = { registry = "https://pypi.org/simple" }

            [[package]]
            name = "mirrored"
            version = "2.0.0"
            source = { registry = "https://pypi.internal.example.org/simple" }

            [[package]]
            name = "git-fork"
            version = "1.2.0"
            source = { git = "https://tok3n@git.example.org/team/git-fork.git?rev=v1.2#0123abcd" }
            dependencies = [{ name = "via-git" }]

            [[package]]
            name = "via-git"
            version = "3.0.0"
            source = { registry = "https://pypi.org/simple" }

            [[package]]
            name = "url-fork"
            version = "2.0"
            source = { url = "https://dl.example.org/w/url_fork-2.0-py3-none-any.whl" }

            [[package.wheels]]
            url = "https://dl.example.org/w/url_fork-2.0-py3-none-any.whl"
            hash = "sha256:89ab"

            [[package]]
            name = "sdist-fork"
            version = "0.9"
            source = { url = "https://dl.example.org/s/sdist_fork-0.9.tar.gz" }
            sdist = { url = "https://dl.example.org/s/sdist_fork-0.9.tar.gz", hash = "sha256:cdef" }

            [[package]]
            name = "bare-url"
            version = "0.1"
            source = { url = "https://dl.example.org/s/bare_url-0.1.zip" }
            wheels = ["not a table", { url = "x" }]

            [[package]]
            name = "dir-outside"
            version = "0.1.0"
            source = { directory = "../dir-outside" }

            [[package]]
            name = "path-outside"
            version = "0.2.0"
            source = { path = "../wheels/path_outside-0.2.0-py3-none-any.whl" }

            [[package]]
            name = "dir-inside"
            version = "0.3.0"
            source = { directory = "libs/dir-inside" }

            [[package]]
            name = "editable-outside"
            source = { editable = "../editable-outside" }

            [[package]]
            name = "editable-inside"
            version = "0.4.0"
            source = { editable = "libs/editable-inside" }

            [[package]]
            name = "bad-source"
            version = "0.5.0"
            source = { git = 7 }
            """,
        )
        forks = (
            "git-fork",
            "url-fork",
            "sdist-fork",
            "bare-url",
            "dir-outside",
            "path-outside",
            "editable-outside",
            "bad-source",
        )
        for name in (*forks, "dir-inside", "editable-inside"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        for name, version in (("regular", "1.0.0"), ("mirrored", "2.0.0"), ("via-git", "3.0.0")):
            _mock_pypi_release(name, version)
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {name: (row["origin"], row["resolved_version"]) for name, row in rows.items()} == {
            "regular": ("", "1.0.0"),
            "mirrored": ("", "2.0.0"),
            "via-git": ("", "3.0.0"),
            "git-fork": ("git+https://git.example.org/team/git-fork.git@0123abcd", "1.2.0"),
            "url-fork": (
                "https://dl.example.org/w/url_fork-2.0-py3-none-any.whl#sha256:89ab",
                "2.0",
            ),
            "sdist-fork": ("https://dl.example.org/s/sdist_fork-0.9.tar.gz#sha256:cdef", "0.9"),
            "bare-url": ("https://dl.example.org/s/bare_url-0.1.zip", "0.1"),
            "dir-outside": ("../dir-outside", "0.1.0"),
            "path-outside": ("../wheels/path_outside-0.2.0-py3-none-any.whl", "0.2.0"),
            "editable-outside": ("../editable-outside", ""),
            "bad-source": ("unrecorded source", "0.5.0"),
        }
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert all(rows[name]["license"] == "MIT" for name in ("regular", "mirrored", "via-git"))
        # The registry package only the git dependency pulls in names it.
        assert rows["via-git"]["direct_ancestors"] == ["git-fork"]
        assert rows["git-fork"]["source"] == "pyproject.toml"
        assert _requests_mentioning(*forks, "dir-inside", "editable-inside") == []
        assert _requests_mentioning("mirrored")
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_poetry_lock_git_url_directory_and_file_sources(self, tmp_path):
        project = tmp_path / "project"
        names = (
            "regular",
            "mirrored",
            "git-fork",
            "git-unresolved",
            "url-fork",
            "url-two-files",
            "dir-outside",
            "file-outside",
            "dir-inside",
            "odd-source",
            "no-url",
        )
        _write(
            project / "pyproject.toml",
            '[tool.poetry]\nname = "app"\nlicense = "MIT"\n\n[tool.poetry.dependencies]\n'
            + "".join(f'{name} = "*"\n' for name in names if name != "dir-inside")
            + 'dir-inside = { path = "libs/dir-inside" }\n',
        )
        _write(
            project / "libs" / "dir-inside" / "pyproject.toml",
            '[tool.poetry]\nname = "dir-inside"\n\n[tool.poetry.dependencies]\nvia-inside = "*"\n',
        )
        _write(
            project / "poetry.lock",
            """\
            [[package]]
            name = "regular"
            version = "1.0.0"

            [[package]]
            name = "mirrored"
            version = "2.0.0"

            [package.source]
            type = "legacy"
            url = "https://pypi.internal.example.org/simple"
            reference = "internal"

            [[package]]
            name = "git-fork"
            version = "1.2.0"

            [package.dependencies]
            via-git = ">=3"

            [package.source]
            type = "git"
            url = "https://tok3n@git.example.org/team/git-fork.git"
            reference = "main"
            resolved_reference = "0123abcd"

            [[package]]
            name = "via-git"
            version = "3.0.0"

            [[package]]
            name = "git-unresolved"
            version = "0.1.0"

            [package.source]
            type = "git"
            url = "https://git.example.org/team/git-unresolved.git"
            reference = "v0.1"

            [[package]]
            name = "url-fork"
            version = "2.0"
            files = [{ file = "url_fork-2.0-py3-none-any.whl", hash = "sha256:89ab" }]

            [package.source]
            type = "url"
            url = "https://dl.example.org/w/url_fork-2.0-py3-none-any.whl"

            [[package]]
            name = "url-two-files"
            version = "2.1"
            files = [{ file = "a.whl", hash = "sha256:1" }, { file = "b.whl", hash = "sha256:2" }]

            [package.source]
            type = "url"
            url = "https://dl.example.org/w/url_two_files-2.1.zip"

            [[package]]
            name = "dir-outside"
            version = "0.1.0"

            [package.source]
            type = "directory"
            url = "../dir-outside"

            [[package]]
            name = "file-outside"
            version = "0.2.0"

            [package.source]
            type = "file"
            url = "../wheels/file_outside-0.2.0-py3-none-any.whl"

            [[package]]
            name = "dir-inside"
            version = "0.3.0"

            [package.dependencies]
            via-inside = "*"

            [package.source]
            type = "directory"
            url = "libs/dir-inside"

            [[package]]
            name = "via-inside"
            version = "4.0.0"

            [[package]]
            name = "odd-source"
            version = "0.4.0"

            [package.source]
            type = "hg"
            url = "https://hg.example.org/team/odd-source"

            [[package]]
            name = "no-url"
            version = "0.5.0"

            [package.source]
            type = "git"

            [metadata]
            lock-version = "2.0"
            """,
        )
        forks = (
            "git-fork",
            "git-unresolved",
            "url-fork",
            "url-two-files",
            "dir-outside",
            "file-outside",
            "odd-source",
            "no-url",
        )
        for name in (*forks, "dir-inside"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        for name, version in (
            ("regular", "1.0.0"),
            ("mirrored", "2.0.0"),
            ("via-git", "3.0.0"),
            ("via-inside", "4.0.0"),
        ):
            _mock_pypi_release(name, version)
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {name: (row["origin"], row["resolved_version"]) for name, row in rows.items()} == {
            "regular": ("", "1.0.0"),
            "mirrored": ("", "2.0.0"),
            "via-git": ("", "3.0.0"),
            "via-inside": ("", "4.0.0"),
            "git-fork": ("git+https://git.example.org/team/git-fork.git@0123abcd", "1.2.0"),
            "git-unresolved": ("git+https://git.example.org/team/git-unresolved.git@v0.1", "0.1.0"),
            "url-fork": (
                "https://dl.example.org/w/url_fork-2.0-py3-none-any.whl#sha256:89ab",
                "2.0",
            ),
            "url-two-files": ("https://dl.example.org/w/url_two_files-2.1.zip", "2.1"),
            "dir-outside": ("../dir-outside", "0.1.0"),
            "file-outside": ("../wheels/file_outside-0.2.0-py3-none-any.whl", "0.2.0"),
            "odd-source": ("https://hg.example.org/team/odd-source", "0.4.0"),
            "no-url": ("unrecorded source", "0.5.0"),
        }
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert rows["via-git"]["direct_ancestors"] == ["git-fork"]
        # ``dir-inside`` is the project's own code: no row. The registry
        # package it needs is a dependency its own manifest declares.
        assert rows["via-inside"]["source"] == "libs/dir-inside/pyproject.toml"
        assert rows["via-inside"]["direct_ancestors"] == []
        assert _requests_mentioning(*forks, "dir-inside") == []
        assert _requests_mentioning("mirrored")
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_pipfile_lock_git_path_and_file_entries(self, tmp_path):
        project = tmp_path / "project"
        _write(project / "Pipfile", '[packages]\nregular = "*"\n')
        (project / "Pipfile.lock").write_text(
            json.dumps(
                {
                    "_meta": {"pipfile-spec": 6},
                    "default": {
                        "regular": {"version": "==1.0.0", "hashes": ["sha256:aa"]},
                        "git-fork": {
                            "git": "https://tok3n@git.example.org/team/git-fork.git",
                            "ref": "0123abcd",
                            "version": "==1.2.0",
                        },
                        "file-fork": {"file": "https://dl.example.org/file_fork-1.0.tar.gz"},
                        "path-outside": {"path": "../path-outside", "editable": True},
                        "itself": {"path": ".", "editable": True},
                    },
                    "develop": {
                        "dev-fork": {
                            "git": "https://git.example.org/team/dev-fork.git",
                            "ref": "beef",
                        },
                        "noversion": {"hashes": []},
                    },
                }
            ),
            encoding="utf-8",
        )
        forks = ("git-fork", "file-fork", "path-outside", "dev-fork")
        for name in (*forks, "itself"):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
        _mock_pypi_release("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        rows = _rows(data)
        assert {name: (row["origin"], row["resolved_version"]) for name, row in rows.items()} == {
            "regular": ("", "1.0.0"),
            "git-fork": ("git+https://git.example.org/team/git-fork.git@0123abcd", "1.2.0"),
            "file-fork": ("https://dl.example.org/file_fork-1.0.tar.gz", ""),
            "path-outside": ("../path-outside", ""),
            "dev-fork": ("git+https://git.example.org/team/dev-fork.git@beef", ""),
        }
        assert rows["dev-fork"]["group"] == "dev"
        assert _requests_mentioning(*forks, "itself") == []

        without_dev, data = _check_json(project, "--no-strict")
        assert without_dev.exit_code == 0
        assert "dev-fork" not in _rows(data)


class TestPythonAlternateIndex:
    @respx.mock
    def test_local_version_from_a_mirror_is_looked_up_on_pypi(self, tmp_path):
        # A ``+local`` build pinned from an internal mirror is not an
        # off-registry source: PyPI is asked for the name, and its license
        # is what is reported.
        _write(
            tmp_path / "requirements.txt",
            "--extra-index-url https://m.example.org/simple\nmirrored==2.1.0+cu124\n",
        )
        respx.get("https://pypi.org/pypi/mirrored/2.1.0+cu124/json").mock(
            return_value=httpx.Response(404)
        )
        respx.get("https://pypi.org/pypi/mirrored/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"license": "BSD-3-Clause", "version": "2.1.0", "requires_dist": []},
                    "releases": {"2.1.0": [{}]},
                },
            )
        )
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--no-transitive")
        assert result.exit_code == 0
        row = _rows(data)["mirrored"]
        assert (row["origin"], row["license"]) == ("", "BSD-3-Clause")
        # The row is the pinned build, with the public package's license as
        # an estimate for it.
        assert (row["resolved_version"], row["estimated"]) == ("2.1.0+cu124", ["license"])
        assert _requests_mentioning("mirrored")


class TestLockfileCannotClearADeclaredSource:
    """A registry row of a lockfile never stands for a dependency declared off-registry."""

    _LOCK = """\
        version = 1

        [[package]]
        name = "app"
        version = "0.1.0"
        source = { virtual = "." }

        [[package]]
        name = "git-fork"
        version = "1.2.0"
        source = { registry = "https://pypi.org/simple" }
        """

    @respx.mock
    def test_stale_lockfile_entry_is_a_row_beside_the_declared_one(self, tmp_path):
        _write(
            tmp_path / "pyproject.toml",
            """\
            [project]
            name = "app"
            license = "MIT"
            dependencies = ["git-fork @ git+https://git.example.org/team/git-fork.git@v1.2"]
            """,
        )
        _write(tmp_path / "uv.lock", self._LOCK)
        # PyPI has a release of that name and version.
        _mock_pypi_release("git-fork", "1.2.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        # The lockfile states the registry as its source. It says nothing of
        # the version of the declared repository, and nothing of what that
        # one requires.
        assert sorted(
            (d["origin"], d["license"], d["resolved_version"], d["source"])
            for d in data["dependencies"]
        ) == [
            ("", "MIT", "1.2.0", ""),
            (
                "git+https://git.example.org/team/git-fork.git@v1.2",
                "UNKNOWN",
                "",
                "pyproject.toml",
            ),
        ]
        assert _file_diagnostics(data) == [
            {"path": "pyproject.toml", "reason": _UNRECORDED_SOURCE, "severity": "gap"}
        ]

    @respx.mock
    def test_name_also_declared_as_a_registry_requirement_is_two_rows(self, tmp_path):
        _write(
            tmp_path / "pyproject.toml",
            '[project]\nname = "app"\nlicense = "MIT"\ndependencies = ["git-fork>=1.0"]\n',
        )
        _write(
            tmp_path / "tools" / "requirements.txt",
            "git-fork @ git+https://git.example.org/team/git-fork.git@v1.2\n",
        )
        _write(tmp_path / "uv.lock", self._LOCK)
        _mock_pypi_release("git-fork", "1.2.0")
        _refuse_everything_else()
        origin = "git+https://git.example.org/team/git-fork.git@v1.2"
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        # The lockfile's row is the registry requirement's. The reference in
        # the other file is a row of its own, as it is without a lockfile.
        assert sorted(
            (d["origin"], d["license"], d["resolved_version"], d["source"])
            for d in data["dependencies"]
        ) == [
            ("", "MIT", "1.2.0", "pyproject.toml"),
            (origin, "UNKNOWN", "", "tools/requirements.txt"),
        ]
        # The lockfile holds no row for the reference: what it requires is
        # not in the report.
        assert _file_diagnostics(data) == [
            {"path": "tools/requirements.txt", "reason": _UNRECORDED_SOURCE, "severity": "gap"}
        ]

        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "python"
            package = "git-fork"
            source = "{origin}"
            license = "MIT"
            """,
        )
        reviewed, _ = _check_json(tmp_path, "--no-require-lockfile")
        assert reviewed.exit_code == 0


# ------------------ one package, declared from a registry and from elsewhere


def _declared_rows(project: Path) -> set[tuple[str, str, str]]:
    """Scan ``project`` from its files alone: the ``(version, origin, source)`` of each row.

    No registry answers, so a row a lockfile does not pin keeps its declared
    constraint as its version.
    """
    with collect_read_diagnostics():
        direct, _ = discover_all_dependencies(project)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct,
                project,
                include_dev=True,
                max_depth=50,
                client=client,
                fetcher=_no_registry,
                pom_fetcher=_no_registry,
            )
    return {(d.version_constraint, d.origin, d.source) for d in deps}


# Per ecosystem: the files of a tree whose ``a`` project requires a package
# from the registry, with a lockfile that holds it, and whose ``b`` project
# takes the same name from elsewhere; the lockfile; and the rows expected with
# the lockfile and without it.
_TWO_DECLARATIONS: dict[str, tuple[dict[str, str], str, set, set]] = {
    "rust": (
        {
            "a/Cargo.toml": (
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nshared = "1"\n'
            ),
            "b/Cargo.toml": (
                '[package]\nname = "b"\nversion = "0.1.0"\n\n[dependencies]\n'
                'shared = { git = "https://git.example.org/team/shared.git", tag = "v1" }\n'
            ),
            "a/Cargo.lock": (
                'version = 3\n\n[[package]]\nname = "a"\nversion = "0.1.0"\n'
                'dependencies = ["shared"]\n\n[[package]]\nname = "shared"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            ),
        },
        "a/Cargo.lock",
        {
            ("==1.0.0", "", "a/Cargo.toml"),
            ("", "git+https://git.example.org/team/shared.git@v1", "b/Cargo.toml"),
        },
        {
            ("1", "", "a/Cargo.toml"),
            ("", "git+https://git.example.org/team/shared.git@v1", "b/Cargo.toml"),
        },
    ),
    "php": (
        {
            "a/composer.json": json.dumps({"name": "x/a", "require": {"acme/shared": "^1.0"}}),
            "b/composer.json": json.dumps(
                {
                    "name": "x/b",
                    "require": {"acme/shared": "1.0.0"},
                    "repositories": [
                        {
                            "type": "package",
                            "package": {
                                "name": "acme/shared",
                                "version": "1.0.0",
                                "source": {
                                    "type": "git",
                                    "url": "https://git.example.org/acme/shared.git",
                                    "reference": "0123abcd",
                                },
                            },
                        }
                    ],
                }
            ),
            "a/composer.lock": json.dumps(
                {
                    "packages": [{"name": "acme/shared", "version": "1.0.0", "license": ["MIT"]}],
                    "packages-dev": [],
                }
            ),
        },
        "a/composer.lock",
        {
            ("==1.0.0", "", "a/composer.json"),
            ("", "git+https://git.example.org/acme/shared.git@0123abcd", "b/composer.json"),
        },
        {
            ("^1.0", "", "a/composer.json"),
            ("", "git+https://git.example.org/acme/shared.git@0123abcd", "b/composer.json"),
        },
    ),
    "ruby": (
        {
            "a/Gemfile": 'source "https://rubygems.org"\ngem "shared", "~> 1.0"\n',
            "b/Gemfile": (
                'source "https://rubygems.org"\n'
                'gem "shared", git: "https://git.example.org/team/shared.git"\n'
            ),
            "a/Gemfile.lock": (
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    shared (1.0.0)\n\n"
                "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  shared (~> 1.0)\n"
            ),
        },
        "a/Gemfile.lock",
        {
            ("==1.0.0", "", "a/Gemfile"),
            ("", "git+https://git.example.org/team/shared.git", "b/Gemfile"),
        },
        {
            ("~> 1.0", "", "a/Gemfile"),
            ("", "git+https://git.example.org/team/shared.git", "b/Gemfile"),
        },
    ),
    "hex": (
        {
            "a/mix.exs": (
                "defmodule A.MixProject do\n  def project, do: [app: :a, deps: deps()]\n"
                '  defp deps do\n    [{:shared, "~> 1.0"}]\n  end\nend\n'
            ),
            "b/mix.exs": (
                "defmodule B.MixProject do\n  def project, do: [app: :b, deps: deps()]\n"
                '  defp deps do\n    [{:shared, git: "https://git.example.org/team/shared.git"}]\n'
                "  end\nend\n"
            ),
            "a/mix.lock": (
                '%{\n  "shared": {:hex, :shared, "1.0.0", "h", [:mix], [], "hexpm", "h2"},\n}\n'
            ),
        },
        "a/mix.lock",
        {
            ("==1.0.0", "", "a/mix.exs"),
            ("", "git+https://git.example.org/team/shared.git", "b/mix.exs"),
        },
        {
            ("~> 1.0", "", "a/mix.exs"),
            ("", "git+https://git.example.org/team/shared.git", "b/mix.exs"),
        },
    ),
    "dotnet": (
        {
            "a/a.csproj": (
                '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
                '    <PackageReference Include="Shared" Version="1.0.0" />\n'
                "  </ItemGroup>\n</Project>\n"
            ),
            "b/b.csproj": (
                '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
                '    <ProjectReference Include="..\\..\\outside\\Shared\\Shared.csproj" />\n'
                "  </ItemGroup>\n</Project>\n"
            ),
            "a/packages.lock.json": json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "Shared": {
                                "type": "Direct",
                                "requested": "[1.0.0, )",
                                "resolved": "1.0.0",
                            }
                        }
                    },
                }
            ),
        },
        "a/packages.lock.json",
        {
            ("==1.0.0", "", "a/a.csproj"),
            ("", "..\\..\\outside\\Shared\\Shared.csproj", "b/b.csproj"),
        },
        {
            ("==1.0.0", "", "a/a.csproj"),
            ("", "..\\..\\outside\\Shared\\Shared.csproj", "b/b.csproj"),
        },
    ),
    "java": (
        {
            "a/build.gradle": "dependencies {\n    implementation 'com.vendor:shared:1.0'\n}\n",
            "a/gradle.lockfile": (
                "# This is a Gradle generated file for dependency locking.\n"
                "com.vendor:shared:1.0=compileClasspath,runtimeClasspath\nempty=\n"
            ),
            "b/pom.xml": (
                '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
                "  <modelVersion>4.0.0</modelVersion>\n"
                "  <groupId>org.example</groupId><artifactId>b</artifactId>"
                "<version>1.0.0</version>\n"
                "  <dependencies><dependency>\n"
                "    <groupId>com.vendor</groupId><artifactId>shared</artifactId>"
                "<version>1.0</version>\n"
                "    <scope>system</scope><systemPath>${basedir}/lib/shared.jar</systemPath>\n"
                "  </dependency></dependencies>\n</project>\n"
            ),
        },
        "a/gradle.lockfile",
        {
            ("==1.0", "", "a/build.gradle"),
            ("", "${basedir}/lib/shared.jar", "b/pom.xml"),
        },
        {
            ("==1.0", "", "a/build.gradle"),
            ("", "${basedir}/lib/shared.jar", "b/pom.xml"),
        },
    ),
    "go": (
        {
            "a/go.mod": "module example.com/a\n\ngo 1.22\n\nrequire example.org/shared v1.0.0\n",
            "a/go.sum": "example.org/shared v1.0.0 h1:h\nexample.org/shared v1.0.0/go.mod h1:h\n",
            "b/go.mod": (
                "module example.com/b\n\ngo 1.22\n\nrequire example.org/shared v1.0.0\n\n"
                "replace example.org/shared => ../../outside/shared\n"
            ),
        },
        "a/go.sum",
        {("v1.0.0", "", "a/go.mod"), ("", "../../outside/shared", "b/go.mod")},
        {("v1.0.0", "", "a/go.mod"), ("", "../../outside/shared", "b/go.mod")},
    ),
}


class TestRegistryAndOffRegistryDeclarationsOfOnePackage:
    """One manifest requires a package from the registry, another takes it from elsewhere.

    Both are reported: the registry row at the version a lockfile holds, and
    the off-registry row with its origin. A lockfile that lists only the
    registry package does not stand for the other declaration.
    """

    @respx.mock
    def test_npm_lockfile_with_only_the_registry_package(self, tmp_path):
        _npm_manifest(tmp_path / "a", {"shared": "^1.0.0"}, name="a")
        _npm_manifest(tmp_path / "b", {"shared": "github:team/shared#abc"}, name="b")
        (tmp_path / "a" / "package-lock.json").write_text(
            json.dumps(
                {
                    "name": "a",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "a", "dependencies": {"shared": "^1.0.0"}},
                        "node_modules/shared": {
                            "version": "1.0.0",
                            "resolved": f"{_NPMJS}/shared/-/shared-1.0.0.tgz",
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        _mock_npm_package("shared", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        # The registry row is the lockfile's: its version is not an estimate.
        assert sorted(
            (d["origin"], d["license"], d["resolved_version"], d["estimated"], d["source"])
            for d in data["dependencies"]
        ) == [
            ("", "MIT", "1.0.0", [], "a/package.json"),
            ("git+https://github.com/team/shared@abc", "UNKNOWN", "", [], "b/package.json"),
        ]
        # The lockfile covers the one registry requirement there is. Nothing
        # records the repository the other manifest declares.
        assert data["diagnostics"] == [
            {"path": "b/package.json", "reason": _UNRECORDED_SOURCE, "severity": "gap"}
        ]

        _review_file(
            tmp_path,
            """\
            [[review]]
            ecosystem = "npm"
            package = "shared"
            source = "git+https://github.com/team/shared@abc"
            license = "MIT"
            """,
        )
        reviewed, _ = _check_json(tmp_path, "--no-require-lockfile")
        assert reviewed.exit_code == 0

    @respx.mock
    def test_npm_lockfile_that_records_the_other_source_too(self, tmp_path):
        _npm_manifest(tmp_path / "a", {"shared": "^1.0.0"}, name="a")
        _npm_manifest(tmp_path / "b", {"shared": "github:team/shared#abc"}, name="b")
        for project, resolved in (
            ("a", f"{_NPMJS}/shared/-/shared-1.0.0.tgz"),
            ("b", "git+ssh://git@github.com/team/shared.git#0123abcd"),
        ):
            (tmp_path / project / "package-lock.json").write_text(
                json.dumps(
                    {
                        "name": project,
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": project},
                            "node_modules/shared": {"version": "1.0.0", "resolved": resolved},
                        },
                    }
                ),
                encoding="utf-8",
            )
        _mock_npm_package("shared", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert sorted((d["origin"], d["license"], d["source"]) for d in data["dependencies"]) == [
            ("", "MIT", "a/package.json"),
            ("git+ssh://github.com/team/shared.git@0123abcd", "UNKNOWN", "b/package.json"),
        ]

    @respx.mock
    @pytest.mark.parametrize("ecosystem", sorted(_TWO_DECLARATIONS))
    def test_lockfile_with_only_the_registry_package(self, tmp_path, ecosystem):
        files, lockfile, locked, unlocked = _TWO_DECLARATIONS[ecosystem]
        for relative, content in files.items():
            _write(tmp_path / relative, content)
        _refuse_everything_else()
        assert _declared_rows(tmp_path) == locked
        (tmp_path / lockfile).unlink()
        assert _declared_rows(tmp_path) == unlocked

    @respx.mock
    @pytest.mark.parametrize("remote_first", [True, False], ids=["remote-first", "cran-first"])
    def test_r_packages_with_and_without_a_lockfile(self, tmp_path, remote_first):
        # Discovery reads ``a`` before ``b``, whichever of the two holds the remote.
        remote, cran = ("a", "b") if remote_first else ("b", "a")
        _write(
            tmp_path / remote / "DESCRIPTION",
            f"Package: {remote}pkg\nImports: shared\nRemotes: team/shared@v2\n",
        )
        _write(tmp_path / cran / "DESCRIPTION", f"Package: {cran}pkg\nImports: shared\n")
        _mock_cran(("shared", "1.4.0", "MIT + file LICENSE"))
        _refuse_everything_else()
        origin = "git+https://github.com/team/shared@v2"

        def rows(data: dict) -> list[tuple[str, str, str, str]]:
            return sorted(
                (d["origin"], d["license"], d["resolved_version"], d["source"])
                for d in data["dependencies"]
            )

        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert rows(data) == [
            ("", "MIT", "1.4.0", f"{cran}/DESCRIPTION"),
            (origin, "UNKNOWN", "", f"{remote}/DESCRIPTION"),
        ]

        (tmp_path / cran / "renv.lock").write_text(
            json.dumps(
                {
                    "Packages": {
                        "shared": {
                            "Package": "shared",
                            "Version": "1.4.0",
                            "Source": "Repository",
                            "Repository": "CRAN",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert rows(data) == [
            ("", "MIT", "1.4.0", f"{cran}/DESCRIPTION"),
            (origin, "UNKNOWN", "", f"{remote}/DESCRIPTION"),
        ]


# ------------------------------------------------- Ruby: Gemfile blocks, rockets


def _mock_gem_latest(name: str, version: str = "1.0.0", license_id: str = "MIT") -> None:
    """Answer rubygems.org for an unpinned ``name``: latest version, then that version."""
    respx.get(f"https://rubygems.org/api/v1/gems/{name}.json").mock(
        return_value=httpx.Response(
            200, json={"name": name, "version": version, "licenses": [license_id]}
        )
    )
    _mock_gem(name, version, license_id)


class TestRubyGemfileSourceBlocks:
    """``git … do`` / ``github … do`` / ``path … do`` without a lockfile."""

    _GEMFILE = """\
        source "https://rubygems.org"
        gem "regular"

        git "https://tok3n@git.example.org/team/mono.git", branch: "stable" do
          gem "git-a"
          gem "git-b", "~> 2.0"
          group :development do
            gem "git-dev"
          end
          gem "own-option", path: "../own-option"
        end

        git("https://git.example.org/team/paren.git", :tag => "v3") do |repo|
          gem "git-paren"
        end

        github "team/hub" do
          gem "hub-a"
        end

        github "team/hub-ref", ref: "abc123" do
          gem "hub-ref"
        end

        path "../components" do
          gem "path-outside"
        end

        path "engines" do
          gem "path-inside"
        end

        git REPO_URL do
          gem "git-computed"
        end

        source "https://gems.internal.example.org" do
          gem "mirrored"
        end

        platforms :ruby do
          gem "platform-gem"
        end

        gem "after-blocks"
        """

    _FORKS = (
        "git-a",
        "git-b",
        "git-dev",
        "own-option",
        "git-paren",
        "hub-a",
        "hub-ref",
        "path-outside",
        "git-computed",
    )

    @respx.mock
    def test_gems_in_a_source_block_are_unknown_without_a_lookup(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "engines")
        _write(project / "Gemfile", self._GEMFILE)
        # rubygems.org owns every one of these names, under another license.
        for name in (*self._FORKS, "path-inside"):
            _mock_gem_latest(name, "9.9.9", "GPL-3.0-only")
        for name in ("regular", "mirrored", "platform-gem", "after-blocks"):
            _mock_gem_latest(name)
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        mono = "git+https://git.example.org/team/mono.git@stable"
        assert _origins(data) == {
            "regular": "",
            "git-a": mono,
            "git-b": mono,
            "git-dev": mono,
            # The line's own source option wins over the block.
            "own-option": "../own-option",
            "git-paren": "git+https://git.example.org/team/paren.git@v3",
            "hub-a": "git+https://github.com/team/hub.git",
            "hub-ref": "git+https://github.com/team/hub-ref.git@abc123",
            "path-outside": "../components",
            "git-computed": "unrecorded source",
            # Another gem server is not a repository or a path: its gems, and
            # the ones after the blocks close, are registry gems.
            "mirrored": "",
            "platform-gem": "",
            "after-blocks": "",
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in self._FORKS)
        assert all(
            rows[name]["license"] == "MIT"
            for name in ("regular", "mirrored", "platform-gem", "after-blocks")
        )
        assert rows["git-dev"]["group"] == "dev"
        assert rows["git-a"]["source"] == "Gemfile"
        assert _requests_mentioning(*self._FORKS, "path-inside") == []
        assert _requests_mentioning("mirrored")
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_strict_check_fails_until_the_block_gem_is_reviewed(self, tmp_path):
        _write(
            tmp_path / "Gemfile",
            """\
            github "team/hub", tag: "v1.4.0" do
              gem "hub-a"
            end
            """,
        )
        _mock_gem_latest("hub-a", "9.9.9", "MIT")
        _refuse_everything_else()
        # There is no Gemfile.lock: that is accepted here, so the row alone
        # decides the exit code.
        result, _ = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 1

        _review_file(
            tmp_path,
            """\
            [[review]]
            ecosystem = "ruby"
            package = "hub-a"
            source = "git+https://github.com/team/hub.git@v1.4.0"
            license = "MIT"
            """,
        )
        result, data = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 0
        assert _rows(data)["hub-a"]["reviewed"] is True
        assert respx.calls.call_count == 0

    @respx.mock
    def test_lockfile_supplies_the_commit_for_a_block_gem(self, tmp_path):
        _write(
            tmp_path / "Gemfile",
            """\
            source "https://rubygems.org"
            git "https://git.example.org/team/mono.git", branch: "stable" do
              group :test do
                gem "git-test"
              end
            end
            """,
        )
        _write(
            tmp_path / "Gemfile.lock",
            """\
            GIT
              remote: https://git.example.org/team/mono.git
              revision: 0123abcd
              branch: stable
              specs:
                git-test (0.3.0)

            DEPENDENCIES
              git-test!
            """,
        )
        _refuse_everything_else()
        _, data = _check_json(tmp_path, "--dev", "--no-strict")
        row = _rows(data)["git-test"]
        assert row["origin"] == "git+https://git.example.org/team/mono.git@0123abcd"
        assert (row["group"], row["resolved_version"], row["source"]) == ("dev", "0.3.0", "Gemfile")

        _, data = _check_json(tmp_path, "--no-strict")
        assert data["dependencies"] == []

    @respx.mock
    def test_stale_lockfile_cannot_make_a_block_gem_a_registry_gem(self, tmp_path):
        _write(
            tmp_path / "Gemfile",
            """\
            source "https://rubygems.org"
            path "../components" do
              gem "path-outside"
            end
            """,
        )
        _write(
            tmp_path / "Gemfile.lock",
            """\
            GEM
              remote: https://rubygems.org/
              specs:
                path-outside (1.0.0)

            DEPENDENCIES
              path-outside
            """,
        )
        _mock_gem("path-outside", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        assert sorted(
            (d["origin"], d["license"], d["resolved_version"]) for d in data["dependencies"]
        ) == [("", "MIT", "1.0.0"), ("../components", "UNKNOWN", "")]


class TestRubyHashRocketSources:
    @respx.mock
    def test_hash_rocket_and_keyword_options_are_read_alike(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "engines/rocket-own")
        _write(
            project / "Gemfile",
            """\
            source "https://rubygems.org"
            gem "regular", :require => false
            gem "rocket-git", :git => "https://tok3n@git.example.org/team/rocket-git.git",
                              :branch => "main"
            gem "rocket-hub", ">= 1.0", :github => "team/rocket-hub", :ref => "abc"
            gem "rocket-path", :path => "../rocket-path"
            gem "rocket-own", :path => "./engines/rocket-own"
            gem "rocket-computed", :git => REPO, :tag => "v1"
            gem "rocket-sym-rev", :git => "https://git.example.org/team/sym.git", :branch => :main
            gem "keyword-git", git: "https://git.example.org/team/keyword-git.git", tag: "v2"
            gem "mixed", :github => "team/mixed", tag: "v5"
            gem "rocket-dev", :git => "https://git.example.org/team/rocket-dev.git", :group => :test
            """,
        )
        forks = (
            "rocket-git",
            "rocket-hub",
            "rocket-path",
            "rocket-computed",
            "rocket-sym-rev",
            "keyword-git",
            "mixed",
            "rocket-dev",
        )
        for name in (*forks, "rocket-own"):
            _mock_gem_latest(name, "9.9.9", "GPL-3.0-only")
        _mock_gem_latest("regular")
        _refuse_everything_else()
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            "rocket-git": "git+https://git.example.org/team/rocket-git.git@main",
            "rocket-hub": "git+https://github.com/team/rocket-hub.git@abc",
            "rocket-path": "../rocket-path",
            "rocket-computed": "unrecorded source",
            "rocket-sym-rev": "git+https://git.example.org/team/sym.git",
            "keyword-git": "git+https://git.example.org/team/keyword-git.git@v2",
            "mixed": "git+https://github.com/team/mixed.git@v5",
            "rocket-dev": "git+https://git.example.org/team/rocket-dev.git",
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert rows["regular"]["license"] == "MIT"
        assert rows["rocket-dev"]["group"] == "dev"
        assert _requests_mentioning(*forks, "rocket-own") == []
        assert "tok3n" not in json.dumps(data)


# --------------------------------------------------- npm: lockfiles, path specs

_NPMJS = "https://registry.npmjs.org"
_GIT_FORK = "git+ssh://git.example.org/team/git-fork.git@0123abcd"


def _versions(data: dict) -> dict[str, tuple[str, str]]:
    return {d["name"]: (d["origin"], d["resolved_version"]) for d in data["dependencies"]}


class TestNpmPathSpecs:
    @respx.mock
    def test_file_link_and_bare_path_specs_without_a_lockfile(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "packages/dir-inside", "packages/bare-inside")
        _write(project / "packages" / "member" / "package.json", '{"name": "member"}')
        _npm_manifest(
            project,
            {
                "regular": "^1.0.0",
                "dir-outside": "file:../dir-outside",
                "link-outside": "link:../link-outside",
                "portal-outside": "portal:../portal-outside",
                "bare-outside": "../bare-outside",
                "rooted": "/opt/pkgs/rooted",
                "dir-inside": "file:./packages/dir-inside",
                "bare-inside": "./packages/bare-inside",
                "member": "workspace:^",
                "stranger": "workspace:^",
                "scp-fork": "git@git.example.org:team/scp-fork.git#v1",
            },
        )
        paths = ("dir-outside", "link-outside", "portal-outside", "bare-outside", "rooted")
        forks = (*paths, "stranger")
        for name in (*forks, "dir-inside", "bare-inside", "member", "scp-fork"):
            _mock_npm_package(name, "9.9.9", "GPL-3.0-only")
        _mock_npm_package("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            "dir-outside": "../dir-outside",
            "link-outside": "../link-outside",
            "portal-outside": "../portal-outside",
            "bare-outside": "../bare-outside",
            "rooted": "/opt/pkgs/rooted",
            "stranger": "unrecorded source",
            "scp-fork": "git+git.example.org:team/scp-fork.git@v1",
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in (*forks, "scp-fork"))
        assert _requests_mentioning(*forks, "inside", "member", "scp-fork") == []


class TestNpmLockfilesOffRegistry:
    """A lockfile entry that was not fetched from a registry is an UNKNOWN row."""

    _SPECS = {
        "regular": "^1.0.0",
        "mirrored": "^2.0.0",
        "git-fork": "git+ssh://git@git.example.org/team/git-fork.git#semver:^1.2.0",
        "hub-fork": "github:team/hub-fork#main",
        "tarball-fork": "https://dl.example.org/tarball-fork-1.0.0.tgz",
        "dir-outside": "file:../dir-outside",
        "dir-inside": "file:packages/dir-inside",
    }
    _FORKS = ("git-fork", "hub-fork", "tarball-fork", "dir-outside")

    def _project(self, tmp_path: Path, **specs: str) -> Path:
        project = tmp_path / "project"
        _dirs(project, "packages/dir-inside", "packages/portal-inside", "vendor-tgz")
        (project / "vendor-tgz" / "tgz-inside-0.4.0.tgz").write_bytes(b"")
        _npm_manifest(project, self._SPECS | specs)
        # The public registry owns every one of the fork names.
        for name in (*self._FORKS, "dir-inside", *specs):
            _mock_npm_package(name, "9.9.9", "GPL-3.0-only")
        _mock_npm_package("regular", "1.0.0")
        _mock_npm_package("mirrored", "2.0.0")
        _mock_npm_package("via-git", "3.0.0")
        return project

    def _assert_forks_unknown_and_unrequested(self, data: dict, *more: str) -> None:
        rows = _rows(data)
        forks = (*self._FORKS, *more)
        assert all(rows[name]["license"] == "UNKNOWN" for name in forks)
        assert all(rows[name]["license"] == "MIT" for name in ("regular", "mirrored", "via-git"))
        # The registry package only the git dependency needs is still reported.
        assert rows["via-git"]["direct_ancestors"] == ["git-fork"]
        assert rows["git-fork"]["source"] == "package.json"
        assert _requests_mentioning(*forks, "dir-inside") == []
        # Another registry is not an off-registry source: the public one is asked.
        assert _requests_mentioning("mirrored")

    @respx.mock
    def test_package_lock_v3(self, tmp_path):
        project = self._project(
            tmp_path,
            **{
                "tgz-outside": "file:../tgz-outside-0.3.0.tgz",
                "tgz-inside": "file:vendor-tgz/tgz-inside-0.4.0.tgz",
                "@team/ghp": "^3.0.0",
                "bundled": "^5.0.0",
            },
        )
        _mock_npm_package("@team/ghp", "3.0.0")
        _mock_npm_package("bundled", "5.0.0")
        registry = f"{_NPMJS}/{{0}}/-/{{0}}-{{1}}.tgz"
        packages = {
            "": {"name": "app"},
            "node_modules/regular": {
                "version": "1.0.0",
                "resolved": registry.format("regular", "1.0.0"),
            },
            "node_modules/mirrored": {
                "version": "2.0.0",
                "resolved": "https://npm.internal.example.org/repo/npm/mirrored/-/mirrored-2.0.0.tgz",
            },
            "node_modules/@team/ghp": {
                "version": "3.0.0",
                "resolved": "https://npm.pkg.github.com/download/@team/ghp/3.0.0/0a1b2c",
            },
            "node_modules/bundled": {"version": "5.0.0", "inBundle": True},
            "node_modules/git-fork": {
                "version": "1.2.3",
                "resolved": "git+ssh://git@git.example.org/team/git-fork.git#0123abcd",
                "dependencies": {"via-git": "^3.0.0"},
            },
            "node_modules/via-git": {
                "version": "3.0.0",
                "resolved": registry.format("via-git", "3.0.0"),
            },
            "node_modules/hub-fork": {
                "version": "0.4.0",
                "resolved": "git+ssh://git@github.com/team/hub-fork.git#4567cdef",
            },
            "node_modules/tarball-fork": {
                "version": "1.0.0",
                "resolved": "https://dl.example.org/tarball-fork-1.0.0.tgz",
                "integrity": "sha512-tar",
            },
            "node_modules/dir-outside": {"resolved": "../dir-outside", "link": True},
            "../dir-outside": {"name": "dir-outside", "version": "0.1.0"},
            "node_modules/dir-inside": {"resolved": "packages/dir-inside", "link": True},
            "packages/dir-inside": {"name": "dir-inside", "version": "0.2.0"},
            "node_modules/tgz-outside": {
                "version": "0.3.0",
                "resolved": "file:../tgz-outside-0.3.0.tgz",
                "integrity": "sha512-tgz",
            },
            "node_modules/tgz-inside": {
                "version": "0.4.0",
                "resolved": "file:vendor-tgz/tgz-inside-0.4.0.tgz",
            },
            "node_modules/unresolved-link": {"link": True},
            "node_modules/untargeted-link": {"resolved": "../untargeted", "link": True},
        }
        (project / "package-lock.json").write_text(
            json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8"
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "regular": ("", "1.0.0"),
            "mirrored": ("", "2.0.0"),
            "@team/ghp": ("", "3.0.0"),
            "bundled": ("", "5.0.0"),
            "via-git": ("", "3.0.0"),
            "git-fork": (_GIT_FORK, "1.2.3"),
            "hub-fork": ("git+ssh://github.com/team/hub-fork.git@4567cdef", "0.4.0"),
            "tarball-fork": ("https://dl.example.org/tarball-fork-1.0.0.tgz#sha512-tar", "1.0.0"),
            # A linked directory outside the project takes its version from
            # the directory's own entry.
            "dir-outside": ("../dir-outside", "0.1.0"),
            "tgz-outside": ("../tgz-outside-0.3.0.tgz", "0.3.0"),
            # An archive is not scanned, wherever it lies.
            "tgz-inside": ("vendor-tgz/tgz-inside-0.4.0.tgz", "0.4.0"),
        }
        self._assert_forks_unknown_and_unrequested(data, "tgz-outside", "tgz-inside")
        assert _requests_mentioning("tgz-inside", "untargeted") == []

    @respx.mock
    def test_package_lock_v1(self, tmp_path):
        project = self._project(tmp_path, **{"url-resolved": "^2.0.0"})
        registry = f"{_NPMJS}/{{0}}/-/{{0}}-{{1}}.tgz"
        tree = {
            "regular": {"version": "1.0.0", "resolved": registry.format("regular", "1.0.0")},
            "mirrored": {
                "version": "2.0.0",
                "resolved": "https://npm.internal.example.org/mirrored/-/mirrored-2.0.0.tgz",
            },
            "git-fork": {
                "version": "git+ssh://git@git.example.org/team/git-fork.git#0123abcd",
                "from": "git-fork@git+ssh://git@git.example.org/team/git-fork.git#semver:^1.2.0",
                "requires": {"via-git": "^3.0.0"},
            },
            "via-git": {"version": "3.0.0", "resolved": registry.format("via-git", "3.0.0")},
            "hub-fork": {
                "version": "github:team/hub-fork#4567cdef",
                "from": "github:team/hub-fork",
            },
            "tarball-fork": {
                "version": "https://dl.example.org/tarball-fork-1.0.0.tgz",
                "integrity": "sha512-tar",
            },
            "dir-outside": {"version": "file:../dir-outside"},
            "dir-inside": {"version": "file:packages/dir-inside"},
            "url-resolved": {
                "version": "2.0.0",
                "resolved": "https://dl.example.org/url-resolved-2.0.0.tar.gz",
                "integrity": "sha512-url",
            },
        }
        (project / "package-lock.json").write_text(
            json.dumps({"lockfileVersion": 1, "dependencies": tree}), encoding="utf-8"
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "regular": ("", "1.0.0"),
            "mirrored": ("", "2.0.0"),
            "via-git": ("", "3.0.0"),
            # In this format the spec stands where the version would.
            "git-fork": (_GIT_FORK, ""),
            "hub-fork": ("git+https://github.com/team/hub-fork@4567cdef", ""),
            "tarball-fork": ("https://dl.example.org/tarball-fork-1.0.0.tgz", ""),
            "dir-outside": ("../dir-outside", ""),
            "url-resolved": (
                "https://dl.example.org/url-resolved-2.0.0.tar.gz#sha512-url",
                "2.0.0",
            ),
        }
        self._assert_forks_unknown_and_unrequested(data, "url-resolved")

    @respx.mock
    def test_package_lock_v1_with_only_the_projects_own_code_is_not_a_gap(self, tmp_path):
        _dirs(tmp_path, "packages/dir-inside")
        _npm_manifest(tmp_path, {"dir-inside": "file:packages/dir-inside"})
        (tmp_path / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 1,
                    "dependencies": {"dir-inside": {"version": "file:packages/dir-inside"}},
                }
            ),
            encoding="utf-8",
        )
        _refuse_everything_else()
        result, data = _check_json(tmp_path)
        assert result.exit_code == 0
        assert (data["dependencies"], data["diagnostics"]) == ([], [])

    @respx.mock
    def test_yarn_classic(self, tmp_path):
        project = self._project(tmp_path)
        _write(
            project / "yarn.lock",
            """\
            # yarn lockfile v1


            regular@^1.0.0:
              version "1.0.0"
              resolved "https://registry.yarnpkg.com/regular/-/regular-1.0.0.tgz#aaaa"
              integrity sha512-reg

            mirrored@^2.0.0:
              version "2.0.0"
              resolved "https://npm.internal.example.org/mirrored/-/mirrored-2.0.0.tgz#bbbb"

            "git-fork@git+ssh://git@git.example.org/team/git-fork.git#semver:^1.2.0":
              version "1.2.3"
              resolved "git+ssh://git@git.example.org/team/git-fork.git#0123abcd"
              dependencies:
                via-git "^3.0.0"

            via-git@^3.0.0:
              version "3.0.0"
              resolved "https://registry.yarnpkg.com/via-git/-/via-git-3.0.0.tgz#cccc"

            "hub-fork@github:team/hub-fork#main":
              version "0.4.0"
              resolved "https://codeload.github.com/team/hub-fork/tar.gz/4567cdef"

            "tarball-fork@https://dl.example.org/tarball-fork-1.0.0.tgz":
              version "1.0.0"
              resolved "https://dl.example.org/tarball-fork-1.0.0.tgz#dddd"
              integrity sha512-tar
              dependencies:
                regular "^1.0.0"
              peerDependenciesMeta:
                regular "^1.0.0"

            "dir-outside@file:../dir-outside":
              version "0.1.0"

            "dir-inside@file:packages/dir-inside":
              version "0.2.0"
            """,
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "regular": ("", "1.0.0"),
            "mirrored": ("", "2.0.0"),
            "via-git": ("", "3.0.0"),
            "git-fork": (_GIT_FORK, "1.2.3"),
            # The tarball of the commit the shorthand resolved to.
            "hub-fork": ("https://codeload.github.com/team/hub-fork/tar.gz/4567cdef", "0.4.0"),
            "tarball-fork": ("https://dl.example.org/tarball-fork-1.0.0.tgz#sha512-tar", "1.0.0"),
            # No ``resolved`` line: the spec in the entry's header says where.
            "dir-outside": ("../dir-outside", "0.1.0"),
        }
        self._assert_forks_unknown_and_unrequested(data)

    @respx.mock
    def test_yarn_berry(self, tmp_path):
        project = self._project(
            tmp_path,
            **{
                "portal-inside": "portal:packages/portal-inside",
                "patched": "^4.0.0",
                "patched-fork": "https://git.example.org/team/patched-fork.git#commit=beef",
                "scp-fork": "git@git.example.org:team/scp-fork.git",
                "exec-thing": "exec:./gen.js",
                "plain": "^6.0.0",
            },
        )
        _mock_npm_package("patched", "4.0.0")
        _mock_npm_package("plain", "6.0.0")
        locator = "::locator=app%40workspace%3A."
        fork_patch = (
            "patched-fork@patch:patched-fork@https%3A//git.example.org/team/patched-fork.git"
            "%23commit=beef#./p.patch" + locator
        )
        _write(
            project / "yarn.lock",
            f"""\
            __metadata:
              version: 8

            "regular@npm:^1.0.0":
              version: 1.0.0
              resolution: "regular@npm:1.0.0"

            "mirrored@npm:^2.0.0":
              version: 2.0.0
              resolution: "mirrored@npm:2.0.0"

            "git-fork@git+ssh://git@git.example.org/team/git-fork.git#semver:^1.2.0":
              version: 1.2.3
              resolution: "git-fork@ssh://git@git.example.org/team/git-fork.git#commit=0123abcd"
              dependencies:
                via-git: "npm:^3.0.0"

            "via-git@npm:^3.0.0":
              version: 3.0.0
              resolution: "via-git@npm:3.0.0"

            "hub-fork@github:team/hub-fork#main":
              version: 0.4.0
              resolution: "hub-fork@https://github.com/team/hub-fork.git#commit=4567cdef"

            "tarball-fork@https://dl.example.org/tarball-fork-1.0.0.tgz":
              version: 1.0.0
              resolution: "tarball-fork@https://dl.example.org/tarball-fork-1.0.0.tgz"
              checksum: 10c0/abcdef

            "dir-outside@file:../dir-outside{locator}":
              version: 0.1.0
              resolution: "dir-outside@file:../dir-outside#../dir-outside::hash=ab&locator=x"

            "dir-inside@file:packages/dir-inside{locator}":
              version: 0.2.0
              resolution: "dir-inside@file:packages/dir-inside#packages/dir-inside::hash=cd"

            "portal-inside@portal:packages/portal-inside{locator}":
              version: 0.0.0-use.local
              resolution: "portal-inside@portal:packages/portal-inside{locator}"

            "patched@patch:patched@npm%3A4.0.0#./patches/patched.patch::version=4.0.0":
              version: 4.0.0
              resolution: "patched@patch:patched@npm%3A4.0.0#./patches/patched.patch::version=4.0.0"

            "{fork_patch}":
              version: 0.5.0
              resolution: "{fork_patch}"

            "scp-fork@git@git.example.org:team/scp-fork.git":
              version: 0.6.0
              resolution: "scp-fork@git@git.example.org:team/scp-fork.git#commit=89ab"

            "exec-thing@exec:./gen.js":
              version: 0.7.0
              resolution: "exec-thing@exec:./gen.js"

            "plain@^6.0.0":
              version: 6.0.0

            "app@workspace:.":
              version: 0.0.0-use.local
              resolution: "app@workspace:."
            """,
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "regular": ("", "1.0.0"),
            "mirrored": ("", "2.0.0"),
            "via-git": ("", "3.0.0"),
            "patched": ("", "4.0.0"),
            "plain": ("", "6.0.0"),
            "git-fork": (_GIT_FORK, "1.2.3"),
            "hub-fork": ("git+https://github.com/team/hub-fork.git@4567cdef", "0.4.0"),
            "tarball-fork": ("https://dl.example.org/tarball-fork-1.0.0.tgz#10c0/abcdef", "1.0.0"),
            "dir-outside": ("../dir-outside", "0.1.0"),
            # A patch of a git dependency is that git dependency.
            "patched-fork": ("git+https://git.example.org/team/patched-fork.git@beef", "0.5.0"),
            "scp-fork": ("git+git.example.org:team/scp-fork.git@89ab", "0.6.0"),
            # A protocol the parser does not know is an origin as written.
            "exec-thing": ("exec:./gen.js", "0.7.0"),
        }
        self._assert_forks_unknown_and_unrequested(data, "patched-fork", "scp-fork", "exec-thing")
        assert _requests_mentioning("portal-inside") == []
        assert _requests_mentioning("patched") and _requests_mentioning("plain")

    @respx.mock
    def test_bun_lock(self, tmp_path):
        project = self._project(
            tmp_path,
            **{"@scope/git-scoped": "git+ssh://git@git.example.org/team/git-scoped.git"},
        )
        packages = {
            "regular": ["regular@1.0.0", "", {}, "sha512-reg"],
            "mirrored": ["mirrored@2.0.0", "https://npm.internal.example.org/", {}, "sha512-mir"],
            "git-fork": [
                "git-fork@git+ssh://git@git.example.org/team/git-fork.git#0123abcd",
                {"dependencies": {"via-git": "^3.0.0"}},
                "0123abcd",
            ],
            "via-git": ["via-git@3.0.0", "", {}, "sha512-via"],
            "hub-fork": ["hub-fork@github:team/hub-fork#4567cde", {}, "team-hub-fork-4567cde"],
            "tarball-fork": ["tarball-fork@https://dl.example.org/tarball-fork-1.0.0.tgz", {}],
            "dir-outside": ["dir-outside@file:../dir-outside", {}],
            "dir-inside": ["dir-inside@file:packages/dir-inside", {}],
            "@scope/git-scoped": [
                "@scope/git-scoped@git+ssh://git@git.example.org/team/git-scoped.git#beef",
                {},
                "beef",
            ],
            "member": ["member@workspace:packages/member"],
        }
        (project / "bun.lock").write_text(
            json.dumps({"lockfileVersion": 1, "packages": packages}), encoding="utf-8"
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "regular": ("", "1.0.0"),
            "mirrored": ("", "2.0.0"),
            "via-git": ("", "3.0.0"),
            "git-fork": (_GIT_FORK, ""),
            "hub-fork": ("git+https://github.com/team/hub-fork@4567cde", ""),
            "tarball-fork": ("https://dl.example.org/tarball-fork-1.0.0.tgz", ""),
            "dir-outside": ("../dir-outside", ""),
            # The ``@`` of the git user is not the end of a scoped name.
            "@scope/git-scoped": ("git+ssh://git.example.org/team/git-scoped.git@beef", ""),
        }
        self._assert_forks_unknown_and_unrequested(data, "@scope/git-scoped")
        assert _requests_mentioning("member") == []

    @respx.mock
    @pytest.mark.parametrize("lockfile", ["package-lock.json", "yarn.lock"])
    def test_lockfile_does_not_turn_an_unknown_manifest_row_into_a_clean_one(
        self, tmp_path, lockfile
    ):
        # The manifest says git; the lockfile lists the same name as a plain
        # registry tarball. The declared source stays a row, and UNKNOWN.
        _npm_manifest(tmp_path, {"git-fork": "github:team/git-fork#v1.2.0"})
        tarball = f"{_NPMJS}/git-fork/-/git-fork-1.2.0.tgz"
        if lockfile == "package-lock.json":
            packages = {"node_modules/git-fork": {"version": "1.2.0", "resolved": tarball}}
            content = json.dumps({"lockfileVersion": 3, "packages": packages})
        else:
            content = (
                "# yarn lockfile v1\n\n\ngit-fork@^1.2.0:\n"
                f'  version "1.2.0"\n  resolved "{tarball}#aa"\n'
            )
        (tmp_path / lockfile).write_text(content, encoding="utf-8")
        _mock_npm_package("git-fork", "1.2.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        assert sorted(
            (d["origin"], d["license"], d["resolved_version"]) for d in data["dependencies"]
        ) == [
            ("", "MIT", "1.2.0"),
            ("git+https://github.com/team/git-fork@v1.2.0", "UNKNOWN", ""),
        ]


# ------------------------------------------------------------------ Rust: Cargo

_CRATES_IO_INDEX = "registry+https://github.com/rust-lang/crates.io-index"
_TEAM = "https://git.example.org/team"


def _mock_crate(
    name: str, version: str, license_id: str = "MIT", requires: tuple[str, ...] = ()
) -> None:
    """Answer crates.io for ``name``: its newest version, license, and dependencies."""
    base = f"https://crates.io/api/v1/crates/{name}"
    respx.get(base).mock(
        return_value=httpx.Response(200, json={"crate": {"max_stable_version": version}})
    )
    respx.get(f"{base}/{version}").mock(
        return_value=httpx.Response(200, json={"version": {"num": version, "license": license_id}})
    )
    respx.get(f"{base}/{version}/dependencies").mock(
        return_value=httpx.Response(
            200,
            json={
                "dependencies": [
                    {"crate_id": child, "kind": "normal", "req": "^1.0", "optional": False}
                    for child in requires
                ]
            },
        )
    )


def _cargo_lock(*packages: tuple[str, str, str, tuple[str, ...]]) -> str:
    """Cargo.lock text from ``(name, version, source, dependencies)`` packages.

    An empty ``source`` writes no ``source`` line: a crate built from a path.
    """
    blocks = []
    for name, version, source, dependencies in packages:
        lines = ["[[package]]", f'name = "{name}"', f'version = "{version}"']
        if source:
            lines.append(f'source = "{source}"')
        if dependencies:
            lines.append(f"dependencies = {json.dumps(list(dependencies))}")
        blocks.append("\n".join(lines))
    return "version = 3\n\n" + "\n\n".join(blocks) + "\n"


class TestCargoManifestSources:
    """Cargo.toml without a Cargo.lock."""

    _FORKS = {
        "git-fork": f"git+{_TEAM}/git-fork.git@0123abcd",
        "tag-fork": f"git+{_TEAM}/tag-fork@v2.0.0",
        "branch-fork": f"git+{_TEAM}/branch-fork@next",
        "bare-fork": f"git+{_TEAM}/bare-fork",
        "real-fork": f"git+{_TEAM}/real-fork",
        "build-fork": f"git+{_TEAM}/build-fork",
        "unix-fork": f"git+{_TEAM}/unix-fork",
        "dir-outside": "../dir-outside",
        "versioned-outside": "../versioned-outside",
    }

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = tmp_path / "project"
        _dirs(project, "crates/dir-inside")
        _write(
            project / "Cargo.toml",
            """\
            [package]
            name = "app"
            version = "0.1.0"
            license = "MIT"

            [dependencies]
            regular = "1.0"
            mirrored = { version = "2.0", registry = "internal" }
            tag-fork = { git = "https://git.example.org/team/tag-fork", tag = "v2.0.0" }
            branch-fork = { git = "https://git.example.org/team/branch-fork", branch = "next" }
            bare-fork = { git = "https://git.example.org/team/bare-fork" }
            renamed = { package = "real-fork", git = "https://git.example.org/team/real-fork" }
            dir-outside = { path = "../dir-outside" }
            versioned-outside = { path = "../versioned-outside", version = "0.4" }
            dir-inside = { path = "crates/dir-inside" }

            [dependencies.git-fork]
            git = "https://user:tok3n@git.example.org/team/git-fork.git"
            rev = "0123abcd"
            branch = "ignored-beside-rev"

            [build-dependencies]
            build-fork = { git = "https://git.example.org/team/build-fork" }

            [dev-dependencies]
            dev-fork = { git = "https://git.example.org/team/dev-fork" }

            [target.'cfg(unix)'.dependencies]
            unix-fork = { git = "https://git.example.org/team/unix-fork" }
            """,
        )
        return project

    def _mock_registry(self) -> None:
        # crates.io owns every one of the fork names, under another license.
        for name in (*self._FORKS, "renamed", "dev-fork", "dir-inside"):
            _mock_crate(name, "9.9.9", "GPL-3.0-only")
        _mock_crate("regular", "1.0.0")
        _mock_crate("mirrored", "2.0.0")
        _refuse_everything_else()

    @respx.mock
    def test_git_and_path_dependencies_are_unknown_rows(self, tmp_path):
        project = self._project(tmp_path)
        self._mock_registry()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {"regular": "", "mirrored": "", **self._FORKS}
        rows = _rows(data)
        for name in self._FORKS:
            assert (rows[name]["license"], rows[name]["resolved_version"]) == ("UNKNOWN", "")
            assert rows[name]["source"] == "Cargo.toml"
        # A ``registry`` key names another registry, which is not an
        # off-registry source: crates.io is asked.
        assert rows["mirrored"]["license"] == "MIT"
        assert _requests_mentioning("mirrored")
        assert _requests_mentioning(*self._FORKS, "renamed", "dev-fork", "dir-inside") == []
        assert "tok3n" not in json.dumps(data)

    @respx.mock
    def test_unknown_rows_fail_a_strict_scan(self, tmp_path):
        project = self._project(tmp_path)
        self._mock_registry()
        result, data = _check_json(project)
        assert result.exit_code == 1
        assert data["summary"]["unknown"] == len(self._FORKS)

    @respx.mock
    def test_dev_git_dependency_is_a_dev_row(self, tmp_path):
        project = self._project(tmp_path)
        self._mock_registry()
        result, data = _check_json(project, "--no-strict", "--dev")
        assert result.exit_code == 0
        row = _rows(data)["dev-fork"]
        assert (row["origin"], row["group"]) == (f"git+{_TEAM}/dev-fork", "dev")
        assert _requests_mentioning("dev-fork") == []

    @respx.mock
    def test_patch_and_replace_redirect_registry_crates(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "crates/local-patch", "crates/own-deep")
        _write(
            project / "Cargo.toml",
            """\
            [package]
            name = "app"
            version = "0.1.0"
            license = "MIT"

            [dependencies]
            regular = "1.0"
            patched = "1.0"
            replaced = "2.0"
            local-patch = "3.0"
            repinned = "1.0"

            [patch.crates-io]
            patched = { git = "https://git.example.org/team/patched", branch = "fix" }
            local-patch = { path = "crates/local-patch" }
            deep-patch = { git = "https://git.example.org/team/deep-patch" }
            own-deep = { path = "crates/own-deep" }
            repinned = { version = "1.0.5", registry = "internal" }

            [replace]
            "replaced:2.0.0" = { path = "../replaced" }
            """,
        )
        # ``regular`` needs two crates the manifest redirects, and a plain one.
        _mock_crate("regular", "1.0.0", requires=("deep-patch", "own-deep", "plain-child"))
        _mock_crate("plain-child", "1.0.0")
        _mock_crate("repinned", "1.0.0")
        redirected = ("patched", "replaced", "local-patch", "deep-patch", "own-deep")
        for name in redirected:
            _mock_crate(name, "9.9.9", "GPL-3.0-only")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            "plain-child": "",
            # An entry that only names another registry is not a redirect.
            "repinned": "",
            "patched": f"git+{_TEAM}/patched@fix",
            "replaced": "../replaced",
            # Redirected wherever it appears in the graph, not only where it
            # is declared. A redirect to a directory the scan walks is the
            # project's own code: no row.
            "deep-patch": f"git+{_TEAM}/deep-patch",
        }
        rows = _rows(data)
        assert rows["deep-patch"]["direct_ancestors"] == ["regular"]
        assert all(
            rows[name]["license"] == "UNKNOWN" for name in ("patched", "replaced", "deep-patch")
        )
        assert _requests_mentioning(*redirected) == []


class TestCargoLockSources:
    """What a Cargo.lock records, read beside the Cargo.toml that declares it."""

    _OFF_REGISTRY = {
        "git-fork": (f"git+{_TEAM}/git-fork.git@0123abcd", "0.5.0"),
        "dir-outside": ("../dir-outside", "0.2.0"),
        "patched": (f"git+{_TEAM}/patched@89abcdef", "1.0.9"),
        "deep-patch": ("../deep-patch", "0.7.0"),
    }
    _REGISTRY = {
        "regular": "1.0.3",
        "mirrored": "2.0.1",
        "sparse-mirrored": "2.1.0",
        "via-git": "3.0.0",
        "via-path": "1.1.0",
        "via-own": "1.2.0",
    }

    def _project(self, tmp_path: Path) -> Path:
        project = tmp_path / "project"
        _dirs(project, "crates/dir-inside")
        _write(
            project / "Cargo.toml",
            """\
            [package]
            name = "app"
            version = "0.1.0"
            license = "MIT"

            [dependencies]
            regular = "1.0"
            mirrored = { version = "2.0", registry = "internal" }
            sparse-mirrored = { version = "2.1", registry = "sparse-internal" }
            git-fork = { git = "https://git.example.org/team/git-fork.git", branch = "main" }
            dir-outside = { path = "../dir-outside" }
            dir-inside = { path = "crates/dir-inside" }
            patched = "1.0"

            [patch.crates-io]
            patched = { git = "https://git.example.org/team/patched" }
            deep-patch = { path = "../deep-patch" }
            """,
        )
        internal = "https://cargo.internal.example.org/index"
        roots = ("regular", "mirrored", "sparse-mirrored", "git-fork", "dir-outside")
        (project / "Cargo.lock").write_text(
            _cargo_lock(
                ("app", "0.1.0", "", (*roots, "dir-inside", "patched")),
                ("regular", "1.0.3", _CRATES_IO_INDEX, ("deep-patch",)),
                ("mirrored", "2.0.1", f"registry+{internal}", ()),
                ("sparse-mirrored", "2.1.0", f"sparse+{internal}/", ()),
                (
                    "git-fork",
                    "0.5.0",
                    f"git+{_TEAM}/git-fork.git?branch=main#0123abcd",
                    ("via-git",),
                ),
                ("via-git", "3.0.0", _CRATES_IO_INDEX, ()),
                ("dir-outside", "0.2.0", "", ("via-path",)),
                ("via-path", "1.1.0", _CRATES_IO_INDEX, ()),
                ("dir-inside", "0.1.0", "", ("via-own",)),
                ("via-own", "1.2.0", _CRATES_IO_INDEX, ()),
                ("patched", "1.0.9", f"git+{_TEAM}/patched#89abcdef", ()),
                ("deep-patch", "0.7.0", "", ()),
            ),
            encoding="utf-8",
        )
        for name, version in self._REGISTRY.items():
            _mock_crate(name, version)
        # crates.io owns the other names too, at the locked versions.
        for name, (_origin, version) in self._OFF_REGISTRY.items():
            _mock_crate(name, version, "GPL-3.0-only")
        _mock_crate("dir-inside", "0.1.0", "GPL-3.0-only")
        _refuse_everything_else()
        return project

    @respx.mock
    def test_git_and_path_crates_are_rows_at_the_locked_version(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            **{name: ("", version) for name, version in self._REGISTRY.items()},
            **self._OFF_REGISTRY,
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in self._OFF_REGISTRY)
        assert all(rows[name]["license"] == "MIT" for name in self._REGISTRY)
        # What a git or path crate pulls in from the registry names it. The
        # project's own path crate has no row to name.
        assert rows["via-git"]["direct_ancestors"] == ["git-fork"]
        assert rows["via-path"]["direct_ancestors"] == ["dir-outside"]
        assert rows["via-own"]["direct_ancestors"] == []
        assert rows["deep-patch"]["direct_ancestors"] == ["regular"]
        assert rows["git-fork"]["source"] == "Cargo.toml"
        assert _requests_mentioning(*self._OFF_REGISTRY, "dir-inside") == []
        # A crate locked from another registry is looked up on crates.io.
        assert _requests_mentioning("sparse-mirrored")

    @respx.mock
    def test_review_keyed_on_the_origin_clears_each_row(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project)
        assert result.exit_code == 1
        stanzas = "".join(
            f'[[review]]\necosystem = "rust"\npackage = "{dep["name"]}"\n'
            f'source = "{dep["origin"]}"\nlicense = "MIT"\nnote = "read at that source"\n\n'
            for dep in data["dependencies"]
            if dep["origin"]
        )
        (project / REVIEW_FILE_NAME).write_text(stanzas, encoding="utf-8", newline="\n")
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == len(self._OFF_REGISTRY)
        assert _requests_mentioning(*self._OFF_REGISTRY) == []


class TestCargoLockCrateWithNoSource:
    """A crate declared by version only that the Cargo.lock builds from a path.

    The lockfile records no path for it. When its name is a crate of the
    scanned tree it is the project's own code; otherwise no scanned manifest
    locates it, and it is a row with an unrecorded source. crates.io is not
    asked about it either way.
    """

    _UNSEEN = ("pathbuilt", "member", "deeper")

    @staticmethod
    def _project(tmp_path: Path, declaration: str = 'pathbuilt = "1"') -> Path:
        """A crate ``app`` whose manifest ends with ``declaration``, and its lockfile."""
        project = tmp_path / "project"
        _write(
            project / "Cargo.toml",
            '[package]\nname = "app"\nversion = "0.1.0"\nlicense = "MIT"\n\n'
            f'[dependencies]\nregular = "1.0"\nmember = "0.2"\n{declaration}\n',
        )
        _write(
            project / "crates" / "member" / "Cargo.toml",
            '[package]\nname = "member"\nversion = "0.2.0"\n',
        )
        (project / "Cargo.lock").write_text(
            _cargo_lock(
                ("app", "0.1.0", "", ("regular", "pathbuilt", "member")),
                ("regular", "1.0.3", _CRATES_IO_INDEX, ()),
                # Built from a path: no source. It pulls in a registry crate
                # and another path crate.
                ("pathbuilt", "1.2.0", "", ("via-child", "deeper")),
                ("via-child", "0.3.0", _CRATES_IO_INDEX, ()),
                ("deeper", "0.0.1", "", ()),
                ("member", "0.2.0", "", ()),
            ),
            encoding="utf-8",
        )
        _mock_crate("regular", "1.0.3")
        _mock_crate("via-child", "0.3.0")
        # crates.io owns the other names too, under another license.
        _mock_crate("pathbuilt", "1.2.0", "GPL-3.0-only")
        _mock_crate("member", "0.2.0", "GPL-3.0-only")
        _mock_crate("deeper", "0.0.1", "GPL-3.0-only")
        _refuse_everything_else()
        return project

    @respx.mock
    def test_crate_no_scanned_manifest_locates_is_an_unknown_row(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project)
        assert result.exit_code == 1
        assert _versions(data) == {
            "regular": ("", "1.0.3"),
            "via-child": ("", "0.3.0"),
            "pathbuilt": ("unrecorded source", "1.2.0"),
        }
        rows = _rows(data)
        assert (rows["pathbuilt"]["license"], rows["pathbuilt"]["source"]) == (
            "UNKNOWN",
            "Cargo.toml",
        )
        assert rows["pathbuilt"]["estimated"] == []
        assert rows["via-child"]["direct_ancestors"] == ["pathbuilt"]
        # ``member`` is a crate of the scanned tree, and ``deeper`` is a path
        # crate no scanned manifest names: neither is a row.
        assert _requests_mentioning(*self._UNSEEN) == []
        assert data["diagnostics"] == []

        _review_file(
            project,
            """\
            [[review]]
            ecosystem = "rust"
            package = "pathbuilt"
            version = "1.2.0"
            source = "unrecorded source"
            license = "MIT"
            """,
        )
        reviewed, _ = _check_json(project)
        assert reviewed.exit_code == 0

    @respx.mock
    def test_declaration_the_locked_version_does_not_satisfy_is_not_looked_up(self, tmp_path):
        project = self._project(tmp_path, 'pathbuilt = "2"')
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        # One row for the name, the lockfile's: the declaration is not
        # resolved through the registry beside it.
        assert sorted(
            (d["name"], d["origin"], d["resolved_version"]) for d in data["dependencies"]
        ) == [
            ("pathbuilt", "unrecorded source", "1.2.0"),
            ("regular", "", "1.0.3"),
            ("via-child", "", "0.3.0"),
        ]
        assert _requests_mentioning(*self._UNSEEN) == []
        assert data["diagnostics"] == []

    @respx.mock
    def test_dev_dependency_follows_the_dev_flag(self, tmp_path):
        project = self._project(tmp_path, '\n[dev-dependencies]\npathbuilt = "1"')
        result, data = _check_json(project, "--dev", "--no-strict")
        assert result.exit_code == 0
        row = _rows(data)["pathbuilt"]
        assert (row["origin"], row["group"]) == ("unrecorded source", "dev")
        without_dev, data = _check_json(project)
        assert without_dev.exit_code == 0
        assert set(_rows(data)) == {"regular"}
        assert _requests_mentioning(*self._UNSEEN) == []

    @respx.mock
    def test_crate_another_manifest_builds_from_a_directory_of_the_scan_is_no_row(self, tmp_path):
        # One manifest declares the crate by version, another from a
        # directory the scan walks, which holds no Cargo.toml.
        project = tmp_path / "project"
        _dirs(project, "shared-src")
        _write(
            project / "a" / "Cargo.toml",
            '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nshared = "1"\n',
        )
        _write(
            project / "b" / "Cargo.toml",
            '[package]\nname = "b"\nversion = "0.1.0"\n\n[dependencies]\n'
            'shared = { path = "../shared-src" }\n',
        )
        (project / "Cargo.lock").write_text(
            _cargo_lock(
                ("a", "0.1.0", "", ("shared",)),
                ("b", "0.1.0", "", ("shared",)),
                ("shared", "1.0.0", "", ("via-child",)),
                ("via-child", "0.3.0", _CRATES_IO_INDEX, ()),
            ),
            encoding="utf-8",
        )
        _mock_crate("via-child", "0.3.0")
        _mock_crate("shared", "1.0.0", "GPL-3.0-only")
        _refuse_everything_else()
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert _versions(data) == {"via-child": ("", "0.3.0")}
        assert _requests_mentioning("shared") == []


class TestCargoCrateOfTheTreeByName:
    """A crate declared by version is the published one, though the tree holds one of its name."""

    _DECLARED = 'codec_next = { package = "codec", version = "2" }'

    def _project(self, tmp_path: Path, *locked: tuple[str, str, str, tuple[str, ...]]) -> Path:
        """Crate ``codec`` 1.4, which builds on the published ``codec`` 2."""
        _write(
            tmp_path / "Cargo.toml",
            '[package]\nname = "codec"\nversion = "1.4.0"\nlicense = "MIT"\n\n'
            f"[dependencies]\n{self._DECLARED}\n",
        )
        if locked:
            (tmp_path / "Cargo.lock").write_text(_cargo_lock(*locked), encoding="utf-8")
        _mock_crate("codec", "1.4.0", "GPL-3.0-only")
        _mock_crate("codec", "2.0.0", "AGPL-3.0-only", requires=("under-codec",))
        _mock_crate("under-codec", "1.0.0")
        _refuse_everything_else()
        return tmp_path

    @respx.mock
    def test_with_a_lockfile(self, tmp_path):
        project = self._project(
            tmp_path,
            ("codec", "1.4.0", "", ("codec 2.0.0",)),
            ("codec", "2.0.0", _CRATES_IO_INDEX, ("under-codec",)),
            ("under-codec", "1.0.0", _CRATES_IO_INDEX, ()),
        )
        result, data = _check_json(project)
        assert result.exit_code == 1
        assert _versions(data) == {"codec": ("", "2.0.0"), "under-codec": ("", "1.0.0")}
        assert _rows(data)["codec"]["verdict"] == "incompatible"
        assert data["diagnostics"] == []

    @pytest.mark.parametrize("locked", [(), (("codec", "1.4.0", "", ()),)], ids=["none", "stale"])
    @respx.mock
    def test_without_a_lockfile_that_holds_it(self, tmp_path, locked):
        project = self._project(tmp_path, *locked)
        result, data = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 1
        assert _versions(data) == {"codec": ("", "2.0.0"), "under-codec": ("", "1.0.0")}
        assert _rows(data)["codec"]["verdict"] == "incompatible"
        assert [diag["path"] for diag in data["diagnostics"]] == ["Cargo.toml"]

    @respx.mock
    def test_required_by_another_workspace_of_the_tree(self, tmp_path):
        # The lockfile holds ``codec`` as a crate of the root workspace, at a
        # version ``apart`` admits. That one is a workspace of its own with no
        # lockfile: it gets the published crate.
        project = self._project(
            tmp_path,
            ("codec", "1.4.0", "", ("codec 2.0.0",)),
            ("codec", "2.0.0", _CRATES_IO_INDEX, ("under-codec",)),
            ("under-codec", "1.0.0", _CRATES_IO_INDEX, ()),
        )
        _write(
            project / "apart" / "Cargo.toml",
            '[package]\nname = "apart"\n\n[workspace]\n\n[dependencies]\ncodec = "=1.4.0"\n',
        )
        _, data = _check_json(project)
        assert sorted(
            (d["name"], d["resolved_version"], d["source"]) for d in data["dependencies"]
        ) == [
            ("codec", "1.4.0", "apart/Cargo.toml"),
            ("codec", "2.0.0", "Cargo.toml"),
            ("under-codec", "1.0.0", ""),
        ]
        assert [diag["path"] for diag in data["diagnostics"]] == ["apart/Cargo.toml"]

    @respx.mock
    def test_own_crate_beside_a_fork_of_its_name_is_no_row(self, tmp_path):
        # ``tool`` takes a fork from git. The lockfile of the workspace that
        # holds the crate gives it no source: that entry is the crate, not
        # the fork.
        _write(
            tmp_path / "ws" / "Cargo.toml",
            '[package]\nname = "codec"\nversion = "1.4.0"\nlicense = "MIT"\n',
        )
        _write(tmp_path / "ws" / "Cargo.lock", _cargo_lock(("codec", "1.4.0", "", ())))
        fork = f"{_TEAM}/codec"
        _write(
            tmp_path / "tool" / "Cargo.toml",
            '[package]\nname = "tool"\nversion = "0.1.0"\n\n'
            f'[dependencies]\ncodec = {{ git = "{fork}" }}\n',
        )
        _write(
            tmp_path / "tool" / "Cargo.lock",
            _cargo_lock(
                ("codec", "1.9.0", f"git+{fork}#0123abcd", ()),
                ("tool", "0.1.0", "", ("codec",)),
            ),
        )
        _refuse_everything_else()
        _, data = _check_json(tmp_path)
        assert [(d["origin"], d["resolved_version"]) for d in data["dependencies"]] == [
            (f"git+{fork}@0123abcd", "1.9.0")
        ]
        assert respx.calls.call_count == 0


class TestCargoMemberScannedAlone:
    """The scanned directory is a workspace member; its root is above it."""

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        _write(
            tmp_path / "Cargo.toml",
            '[workspace]\nmembers = ["api"]\n\n[workspace.dependencies]\nshared = "1.0"\n',
        )
        _write(
            tmp_path / "api" / "Cargo.toml",
            '[package]\nname = "api"\nversion = "0.1.0"\nlicense = "MIT"\n\n'
            '[dependencies]\nshared = { workspace = true }\nplain = "1.0"\n',
        )
        _mock_crate("shared", "1.0.0", "AGPL-3.0-only")
        _mock_crate("plain", "1.0.0")
        _refuse_everything_else()
        return tmp_path / "api"

    @pytest.mark.parametrize("mode", ["--transitive", "--no-transitive"])
    @respx.mock
    def test_inherited_dependency_is_an_unknown_row_and_a_gap(self, tmp_path, mode):
        project = self._project(tmp_path)
        result, data = _check_json(project, mode, "--no-require-lockfile")
        assert result.exit_code == 1
        rows = _rows(data)
        assert set(rows) == {"shared", "plain"}
        assert (rows["shared"]["license"], rows["shared"]["resolved_version"]) == ("UNKNOWN", "")
        assert [(diag["path"], diag["severity"]) for diag in _file_diagnostics(data)] == [
            ("Cargo.toml", "gap")
        ]
        assert "workspace root that was not read" in _file_diagnostics(data)[0]["reason"]

    @respx.mock
    def test_lockfile_pins_it(self, tmp_path):
        project = self._project(tmp_path)
        lock = _cargo_lock(
            ("api", "0.1.0", "", ("plain", "shared")),
            ("plain", "1.0.0", _CRATES_IO_INDEX, ()),
            ("shared", "1.0.0", _CRATES_IO_INDEX, ()),
        )
        _write(project / "Cargo.lock", lock)
        result, data = _check_json(project)
        assert result.exit_code == 1
        assert _versions(data) == {"shared": ("", "1.0.0"), "plain": ("", "1.0.0")}
        assert _rows(data)["shared"]["verdict"] == "incompatible"
        # The row is the lockfile's. What the manifest refers to is still not
        # known, and stays on record.
        assert [diag["severity"] for diag in data["diagnostics"]] == ["gap"]


class TestCargoPatchOfAnotherWorkspace:
    @respx.mock
    def test_patch_applies_to_the_graph_of_its_own_workspace(self, tmp_path):
        # Both require ``regular``, which requires ``deep``. One workspace
        # patches ``deep`` to its own code, and the other gets the release.
        crate = '[package]\nname = "{0}"\nversion = "0.1.0"\n\n[dependencies]\nregular = "1.0"\n'
        _dirs(tmp_path, "forks/deep")
        patch = '\n[patch.crates-io]\ndeep = { path = "../forks/deep" }\n'
        _write(tmp_path / "one" / "Cargo.toml", crate.format("one") + patch)
        _mock_crate("regular", "1.0.0", requires=("deep",))
        _mock_crate("deep", "1.0.0", "AGPL-3.0-only")
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 0
        assert _versions(data) == {"regular": ("", "1.0.0")}

        _write(tmp_path / "two" / "Cargo.toml", crate.format("two"))
        result, data = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 1
        assert _versions(data) == {"regular": ("", "1.0.0"), "deep": ("", "1.0.0")}


# ---------------------------------------------------------------- PHP: Composer

_VENDOR_GIT = "https://git.example.org/acme"


def _mock_packagist(name: str, version: str = "1.0.0", license_id: str = "MIT") -> None:
    respx.get(f"https://repo.packagist.org/p2/{name}.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "packages": {name: [{"version": version, "license": [license_id], "require": {}}]}
            },
        )
    )


_COMPOSER_REPOSITORIES = [
    {
        "type": "package",
        "package": {
            "name": "acme/inline-git",
            "version": "1.2.0",
            "source": {
                "type": "git",
                "url": "https://tok3n@git.example.org/acme/inline-git.git",
                "reference": "v1.2.0",
            },
        },
    },
    {
        "type": "package",
        "package": [
            {
                "name": "acme/inline-zip",
                "version": "2.0.0",
                "dist": {
                    "type": "zip",
                    "url": "https://dl.example.org/inline-zip-2.0.0.zip",
                    "shasum": "abc123",
                },
            },
            {"name": "acme/inline-bare", "version": "0.1.0"},
            {
                "name": "acme/inline-own",
                "version": "0.2.0",
                "dist": {"type": "path", "url": "lib/inline-own"},
            },
        ],
    },
    {"type": "path", "url": "./packages/*"},
    {"type": "path", "url": "../outside-lib"},
    {"type": "vcs", "url": f"{_VENDOR_GIT}/vcs-fork"},
    {"type": "hg", "url": "https://hg.example.org/acme/hg-fork"},
    {"type": "composer", "url": "https://packages.internal.example.org"},
]

_COMPOSER_REQUIRE = {
    "php": "^8.1",
    "acme/regular": "^1.0",
    "acme/mirrored": "^1.0",
    "acme/inline-git": "^1.2",
    "acme/inline-zip": "^2.0",
    "acme/inline-bare": "*",
    "acme/inline-own": "*",
    "acme/own-lib": "*",
    "acme/vcs-fork": "dev-main",
    "acme/hg-fork": "dev-default",
    "acme/outside-lib": "*",
}


def _composer_project(tmp_path: Path, repositories: object = None) -> Path:
    """A composer.json that takes packages from every kind of repository."""
    project = tmp_path / "project"
    _dirs(project, "lib/inline-own")
    manifest = {
        "name": "acme/app",
        "license": "MIT",
        "repositories": _COMPOSER_REPOSITORIES if repositories is None else repositories,
        "require": _COMPOSER_REQUIRE,
        "require-dev": {"acme/own-lib": "*"},
    }
    _write(project / "composer.json", json.dumps(manifest))
    # The project's own package, held by the ``packages/*`` path repository.
    own = {"name": "acme/own-lib", "require": {"acme/own-dep": "^1.0"}}
    _write(project / "packages" / "own-lib" / "composer.json", json.dumps(own))
    return project


class TestComposerManifestSources:
    """composer.json without a composer.lock."""

    _INLINE = {
        "acme/inline-git": f"git+{_VENDOR_GIT}/inline-git.git@v1.2.0",
        "acme/inline-zip": "https://dl.example.org/inline-zip-2.0.0.zip#abc123",
        "acme/inline-bare": "unrecorded source",
    }
    # Looked up on Packagist: registry packages, and the packages of a
    # ``vcs`` repository or of a ``path`` repository outside the scanned
    # directory, which composer.json does not name.
    _LOOKED_UP = (
        "acme/regular",
        "acme/mirrored",
        "acme/own-dep",
        "acme/vcs-fork",
        "acme/hg-fork",
        "acme/outside-lib",
    )

    @respx.mock
    @pytest.mark.parametrize("as_map", [False, True], ids=["list", "map"])
    def test_inline_packages_are_rows_and_own_path_packages_are_not(self, tmp_path, as_map):
        repositories: object = _COMPOSER_REPOSITORIES
        if as_map:
            repositories = {f"repo-{i}": repo for i, repo in enumerate(_COMPOSER_REPOSITORIES)}
        project = _composer_project(tmp_path, repositories)
        for name in self._LOOKED_UP:
            _mock_packagist(name)
        for name in (*self._INLINE, "acme/inline-own", "acme/own-lib"):
            _mock_packagist(name, "9.9.9", "GPL-3.0-only")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict", "--dev")
        assert result.exit_code == 0
        assert _origins(data) == {**dict.fromkeys(self._LOOKED_UP, ""), **self._INLINE}
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in self._INLINE)
        assert all(rows[name]["resolved_version"] == "" for name in self._INLINE)
        assert rows["acme/own-dep"]["source"] == "packages/own-lib/composer.json"
        assert _requests_mentioning("inline-", "own-lib") == []
        assert all(_requests_mentioning(name) for name in self._LOOKED_UP)
        assert "tok3n" not in json.dumps(data)
        # The inline package at a path inside the scanned directory, and both
        # requirements on the package the path repository holds.
        assert "Excluded 3 local PHP workspace package reference(s)" in result.output

    @respx.mock
    def test_malformed_repository_entries_are_read_as_absent(self, tmp_path):
        project = tmp_path / "project"
        manifest = {
            "name": "acme/app",
            "license": "MIT",
            "repositories": [
                "packagist.org",
                {"type": "package", "package": "not a table"},
                {"type": "package", "package": [{"version": "1.0.0"}, 7]},
                {"type": "path", "url": 7},
                {"type": "vcs", "url": None},
            ],
            "require": {"acme/regular": "^1.0"},
        }
        _write(project / "composer.json", json.dumps(manifest))
        _write(project / "composer.lock", json.dumps({"packages": []}))
        _mock_packagist("acme/regular")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {"acme/regular": ""}

    @respx.mock
    def test_repositories_that_are_not_a_list_or_a_map_declare_nothing(self, tmp_path):
        project = tmp_path / "project"
        manifest = {"repositories": "none", "require": {"acme/regular": "^1.0"}}
        _write(project / "composer.json", json.dumps(manifest))
        _mock_packagist("acme/regular")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {"acme/regular": ""}


def _lock_entry(name: str, version: str, **fields: object) -> dict:
    return {"name": name, "version": version, "license": ["MIT"], **fields}


class TestComposerLockSources:
    """composer.lock, read beside the composer.json that declares the repositories."""

    _OFF_REGISTRY = {
        "acme/vcs-fork": ("git+git.example.org:acme/vcs-fork.git@0123abcd", "dev-main"),
        # The repository URL is reported as the lockfile writes it.
        "acme/hg-fork": ("hg+https://hg.example.org/acme/hg-fork/@tip", "dev-default"),
        "acme/inline-git": (f"git+{_VENDOR_GIT}/inline-git.git@89abcdef", "1.2.0"),
        "acme/inline-zip": ("https://dl.example.org/inline-zip-2.0.0.zip#abc123", "2.0.0"),
        "acme/inline-bare": ("unrecorded source", "0.1.0"),
        "acme/outside-lib": ("../outside-lib", "dev-main"),
        # An archive from an ``artifact`` repository: its dist is a path.
        "acme/zipped": ("artifacts/acme-zipped-3.0.0.zip", "3.0.0"),
    }
    _REGISTRY = {
        "acme/regular": "1.0.0",
        "acme/mirrored": "1.4.0",
        "acme/child": "1.1.0",
        "acme/via-vcs": "1.0.0",
        "acme/own-dep": "1.0.0",
    }

    def _lock(self) -> dict:
        hub = "https://github.com/acme"
        internal = "https://packages.internal.example.org/dist"
        return {
            "packages": [
                _lock_entry(
                    "acme/regular",
                    "v1.0.0",
                    source={"type": "git", "url": f"{hub}/regular.git", "reference": "aaa"},
                    dist={"type": "zip", "url": f"{hub}/regular/zipball/aaa", "shasum": ""},
                    require={"php": "^8.1", "acme/child": "^1.0"},
                ),
                _lock_entry("acme/child", "1.1.0"),
                _lock_entry("acme/mirrored", "1.4.0", dist={"type": "zip", "url": internal}),
                _lock_entry(
                    "acme/vcs-fork",
                    "dev-main",
                    source={
                        "type": "git",
                        "url": "git@git.example.org:acme/vcs-fork.git",
                        "reference": "0123abcd",
                    },
                    dist={"type": "zip", "url": f"{_VENDOR_GIT}/vcs-fork/zipball/0123abcd"},
                    license=["GPL-3.0-only"],
                    require={"acme/via-vcs": "^1.0"},
                ),
                _lock_entry("acme/via-vcs", "1.0.0"),
                _lock_entry(
                    "acme/hg-fork",
                    "dev-default",
                    source={
                        "type": "hg",
                        "url": "https://hg.example.org/acme/hg-fork/",
                        "reference": "tip",
                    },
                ),
                _lock_entry(
                    "acme/inline-git",
                    "1.2.0",
                    source={
                        "type": "git",
                        "url": f"{_VENDOR_GIT}/inline-git.git",
                        "reference": "89abcdef",
                    },
                ),
                _lock_entry(
                    "acme/inline-zip",
                    "2.0.0",
                    dist={
                        "type": "zip",
                        "url": "https://dl.example.org/inline-zip-2.0.0.zip",
                        "shasum": "abc123",
                    },
                ),
                _lock_entry("acme/inline-bare", "0.1.0", source={"type": "git"}, dist=None),
                _lock_entry(
                    "acme/inline-own", "0.2.0", dist={"type": "path", "url": "lib/inline-own"}
                ),
                _lock_entry(
                    "acme/outside-lib",
                    "dev-main",
                    dist={"type": "path", "url": "../outside-lib", "reference": "xyz"},
                    license=["GPL-3.0-only"],
                ),
                _lock_entry(
                    "acme/own-lib", "dev-main", dist={"type": "path", "url": "packages/own-lib"}
                ),
                _lock_entry("acme/own-dep", "1.0.0"),
                _lock_entry(
                    "acme/zipped",
                    "3.0.0",
                    dist={"type": "zip", "url": "artifacts/acme-zipped-3.0.0.zip", "shasum": "ff"},
                    license=["GPL-3.0-only"],
                ),
            ],
            "packages-dev": [],
        }

    def _project(self, tmp_path: Path, repositories: object = None) -> Path:
        project = _composer_project(tmp_path, repositories)
        _write(project / "composer.lock", json.dumps(self._lock()))
        # Packagist owns every name, under another license.
        for name in (*self._OFF_REGISTRY, *self._REGISTRY, "acme/own-lib", "acme/inline-own"):
            _mock_packagist(name, "9.9.9", "GPL-3.0-only")
        _refuse_everything_else()
        return project

    @respx.mock
    def test_entries_from_declared_repositories_are_unknown_rows(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project, "--no-strict", "--dev")
        assert result.exit_code == 0
        assert _versions(data) == {
            **{name: ("", version) for name, version in self._REGISTRY.items()},
            **self._OFF_REGISTRY,
        }
        rows = _rows(data)
        # The license the lockfile records for such an entry is not used.
        assert all(rows[name]["license"] == "UNKNOWN" for name in self._OFF_REGISTRY)
        assert all(rows[name]["license"] == "MIT" for name in self._REGISTRY)
        assert rows["acme/via-vcs"]["direct_ancestors"] == ["acme/vcs-fork"]
        assert rows["acme/vcs-fork"]["source"] == "composer.json"
        # The lockfile answers for every name it holds: nothing is asked.
        assert respx.calls.call_count == 0

    @respx.mock
    def test_without_declared_repositories_the_same_entries_are_registry_rows(self, tmp_path):
        # The lockfile alone does not say that an entry came from a
        # version-control repository: only a path entry does.
        project = self._project(tmp_path, repositories=[])
        result, data = _check_json(project, "--no-strict", "--dev")
        origins = _origins(data)
        # A path entry and a local archive say what they are by themselves.
        assert origins.pop("acme/outside-lib") == "../outside-lib"
        assert origins.pop("acme/zipped") == "artifacts/acme-zipped-3.0.0.zip"
        assert "acme/inline-own" not in origins
        assert "acme/own-lib" not in origins
        assert set(origins.values()) == {""}
        # As a registry row it has the license the lockfile records.
        assert _rows(data)["acme/vcs-fork"]["license"] == "GPL-3.0-only"
        assert result.exit_code == 1

    @respx.mock
    def test_review_keyed_on_the_locked_commit_clears_the_row(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project)
        assert result.exit_code == 1
        stanzas = "".join(
            f'[[review]]\necosystem = "php"\npackage = "{dep["name"]}"\n'
            f'source = "{dep["origin"]}"\nlicense = "MIT"\nnote = "read at that source"\n\n'
            for dep in data["dependencies"]
            if dep["origin"]
        )
        (project / REVIEW_FILE_NAME).write_text(stanzas, encoding="utf-8", newline="\n")
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == len(self._OFF_REGISTRY)
        assert respx.calls.call_count == 0

    @respx.mock
    def test_lockfile_without_a_manifest_beside_it(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "lib/inline-own", "packages/own-lib")
        _write(project / "composer.lock", json.dumps(self._lock()))
        _refuse_everything_else()
        _result, data = _check_json(project, "--no-strict")
        origins = _origins(data)
        assert origins.pop("acme/outside-lib") == "../outside-lib"
        assert origins.pop("acme/zipped") == "artifacts/acme-zipped-3.0.0.zip"
        assert set(origins.values()) == {""}
        assert respx.calls.call_count == 0


# ------------------------------------------------- .NET: project references


def _mock_nuspec(name: str, version: str, license_id: str = "MIT") -> None:
    lower = name.lower()
    respx.get(f"https://api.nuget.org/v3-flatcontainer/{lower}/{version}/{lower}.nuspec").mock(
        return_value=httpx.Response(
            200,
            text=(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                f"<metadata><id>{name}</id><version>{version}</version>"
                f'<license type="expression">{license_id}</license></metadata></package>'
            ),
        )
    )


_APP_CSPROJ = """\
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <LibsDir>..\\..\\..\\libs</LibsDir>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Regular.Lib" Version="1.0.0" />
    <PackageReference Include="Pinned.Lib" />
    <ProjectReference Include="..\\..\\..\\Shared\\Shared.csproj" />
    <ProjectReference Include="$(LibsDir)\\ByProperty\\ByProperty.fsproj" />
    <ProjectReference Include="$(SolutionDir)Unlocated\\Unlocated.csproj" />
    <ProjectReference Include="$(RepoRoot)src\\Sibling\\SIBLING.csproj" />
    <ProjectReference Include="$(MSBuildThisFileDirectory)..\\Sibling\\Sibling.csproj" />
    <ProjectReference Include="..\\Sibling\\Sibling.csproj; ..\\..\\..\\Listed\\Listed.csproj" />
  </ItemGroup>
</Project>
"""


class TestDotnetProjectReferences:
    """A ``<ProjectReference>`` is a row only when it leaves the scanned directory."""

    _OUTSIDE = {
        "Shared": "..\\..\\..\\Shared\\Shared.csproj",
        # Located through the project's own property, reported as written.
        "ByProperty": "$(LibsDir)\\ByProperty\\ByProperty.fsproj",
        # A property the project file does not define, and no project file of
        # that name in the scanned tree: not shown to be inside.
        "Unlocated": "$(SolutionDir)Unlocated\\Unlocated.csproj",
        "Listed": "..\\..\\..\\Listed\\Listed.csproj",
    }

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = tmp_path / "project"
        _write(project / "src" / "App" / "App.csproj", _APP_CSPROJ)
        # Central package versions: one for a package, one that happens to
        # carry the name of a referenced project.
        _write(
            project / "Directory.Packages.props",
            """\
            <Project>
              <ItemGroup>
                <PackageVersion Include="Pinned.Lib" Version="2.0.0" />
                <PackageVersion Include="Shared" Version="9.9.9" />
              </ItemGroup>
            </Project>
            """,
        )
        _write(
            project / "src" / "Sibling" / "Sibling.csproj", '<Project Sdk="Microsoft.NET.Sdk" />\n'
        )
        return project

    def _mock_registry(self) -> None:
        _mock_nuspec("Regular.Lib", "1.0.0")
        _mock_nuspec("Pinned.Lib", "2.0.0")
        # NuGet owns every one of the project names, under another license.
        for name in (*self._OUTSIDE, "Sibling"):
            _mock_nuspec(name, "9.9.9", "GPL-3.0-only")
        _refuse_everything_else()

    @respx.mock
    def test_reference_outside_the_scanned_directory_is_an_unknown_row(self, tmp_path):
        project = self._project(tmp_path)
        self._mock_registry()
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "Regular.Lib": ("", "1.0.0"),
            "Pinned.Lib": ("", "2.0.0"),
            # No version is taken from the central package versions.
            **{name: (origin, "") for name, origin in self._OUTSIDE.items()},
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in self._OUTSIDE)
        assert rows["Shared"]["source"] == "src/App/App.csproj"
        assert _requests_mentioning(*self._OUTSIDE, "Sibling") == []

    @respx.mock
    def test_unknown_rows_fail_a_strict_scan_until_reviewed(self, tmp_path):
        # The two registry references have no lockfile; that is accepted here
        # so that the unknown rows alone decide the exit code.
        project = self._project(tmp_path)
        self._mock_registry()
        result, data = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 1
        # A path holds backslashes: the stanza is written by the scaffold.
        report = project / "report.json"
        result = CliRunner().invoke(
            main, ["init-review-file", "--path", str(project), "--from-report", str(report)]
        )
        assert result.exit_code == 0
        scaffold = (project / REVIEW_FILE_NAME).read_text(encoding="utf-8")
        assert 'source = "..\\\\..\\\\..\\\\Shared\\\\Shared.csproj"\n' in scaffold
        (project / REVIEW_FILE_NAME).write_text(
            scaffold.replace('license = ""', 'license = "MIT"'), encoding="utf-8", newline="\n"
        )
        result, data = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == len(self._OUTSIDE)
        assert _requests_mentioning(*self._OUTSIDE, "Sibling") == []

    @respx.mock
    @pytest.mark.parametrize("flags", [(), ("--no-transitive",)], ids=["walk", "declared"])
    def test_project_of_the_scan_with_the_same_file_name(self, tmp_path, flags):
        # The file name of a project does not make another one the project's own.
        project = tmp_path / "project"
        _write(project / "src" / "Shared" / "Shared.csproj", "<Project />")
        outside = "..\\..\\..\\Shared\\Shared.csproj"
        _write(
            project / "src" / "App" / "App.csproj",
            f"""
            <Project><ItemGroup>
              <ProjectReference Include="..\\Shared\\Shared.csproj" />
              <ProjectReference Include="{outside}" />
            </ItemGroup></Project>""",
        )
        _refuse_everything_else()
        result, data = _check_json(project, *flags)
        assert result.exit_code == 1
        assert _versions(data) == {"Shared": (outside, "")}
        assert _rows(data)["Shared"]["license"] == "UNKNOWN"


# -------------------------------------------------------- Maven: system scope


class TestMavenSystemScope:
    """A ``system``-scoped dependency is a local JAR: no repository is asked."""

    _LOCAL = {
        "com.vendor:outside-jar": "${libs.dir}/outside-jar-3.1.jar",
        "com.vendor:jdk-tools": "${java.home}/../lib/tools.jar",
        # A JAR is not something the scan reads, wherever it lies.
        "com.vendor:inside-jar": "${basedir}/lib/inside-jar-2.0.jar",
        "com.vendor:pathless": "unrecorded source",
    }

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = tmp_path / "project"
        _write(
            project / "pom.xml",
            """\
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <modelVersion>4.0.0</modelVersion>
              <groupId>org.example</groupId>
              <artifactId>app</artifactId>
              <version>1.0.0</version>
              <properties>
                <libs.dir>${project.basedir}/../libs</libs.dir>
              </properties>
              <dependencies>
                <dependency>
                  <groupId>org.example</groupId>
                  <artifactId>regular</artifactId>
                  <version>1.0</version>
                </dependency>
                <dependency>
                  <groupId>com.vendor</groupId>
                  <artifactId>outside-jar</artifactId>
                  <version>3.1</version>
                  <scope>system</scope>
                  <systemPath>${libs.dir}/outside-jar-3.1.jar</systemPath>
                </dependency>
                <dependency>
                  <groupId>com.vendor</groupId>
                  <artifactId>jdk-tools</artifactId>
                  <version>1.8</version>
                  <scope>system</scope>
                  <systemPath>${java.home}/../lib/tools.jar</systemPath>
                </dependency>
                <dependency>
                  <groupId>com.vendor</groupId>
                  <artifactId>inside-jar</artifactId>
                  <version>2.0</version>
                  <scope>system</scope>
                  <systemPath>${basedir}/lib/inside-jar-2.0.jar</systemPath>
                </dependency>
                <dependency>
                  <groupId>com.vendor</groupId>
                  <artifactId>pathless</artifactId>
                  <version>1.0</version>
                  <scope>system</scope>
                </dependency>
              </dependencies>
            </project>
            """,
        )
        respx.get(
            "https://repo.maven.apache.org/maven2/org/example/regular/1.0/regular-1.0.pom"
        ).mock(
            return_value=httpx.Response(
                200,
                text=(
                    '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                    "<groupId>org.example</groupId><artifactId>regular</artifactId>"
                    "<version>1.0</version>"
                    "<licenses><license><name>MIT</name></license></licenses></project>"
                ),
            )
        )
        # The registry dependency's own graph is served, so nothing under it
        # is recorded as unread.
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/org.example%3Aregular/versions/1.0"
            ":dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {
                                "system": "MAVEN",
                                "name": "org.example:regular",
                                "version": "1.0",
                            },
                            "relation": "SELF",
                        }
                    ]
                },
            )
        )
        _refuse_everything_else()
        return project

    @respx.mock
    def test_local_jar_outside_the_scanned_directory_is_an_unknown_row(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project, "--no-strict", "--dev")
        assert result.exit_code == 0
        assert _versions(data) == {
            "org.example:regular": ("", "1.0"),
            **{name: (origin, "") for name, origin in self._LOCAL.items()},
        }
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in self._LOCAL)
        assert all(rows[name]["group"] == "dev" for name in self._LOCAL)
        assert rows["org.example:regular"]["license"] == "MIT"
        assert _requests_mentioning("vendor", "-jar", "jdk-tools", "pathless") == []

    @respx.mock
    def test_system_scope_is_left_out_without_dev(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert _origins(data) == {"org.example:regular": ""}
        assert _requests_mentioning("vendor", "-jar", "jdk-tools", "pathless") == []


# ------------------------------- paths inside the scan that nothing reads


class TestPathsInsideTheScanThatNothingReads:
    """A path dependency is the project's own code only when the scan reads it.

    That is a directory inside the scanned directory that the walk enters.
    An archive, a directory under a name the walk skips, a nested
    repository, an excluded directory, and a path that is not there are
    dependencies like a path outside the scanned directory.
    """

    _UNREAD = {
        "wheel-own": "./wheels/wheel_own-1.0-py3-none-any.whl",
        "vendored-py": "./vendor/vendored-py",
        "submodule-py": "./third_party/submodule-py",
        "missing-py": "./libs/missing-py",
        "sdist_own": "./sdists/sdist_own-2.0.tar.gz",
        "tgz-own": "./tarballs/tgz-own-1.0.0.tgz",
        "vendored-node": "./vendor/vendored-node",
        "vendored-gem": "vendor/gems/vendored-gem",
    }
    _OWN = ("walked-py", "generated-py", "walked-node", "walked-gem")

    def _project(self, tmp_path: Path) -> Path:
        project = tmp_path / "project"
        _dirs(
            project,
            "wheels",
            "sdists",
            "tarballs",
            "vendor/vendored-py",
            "vendor/vendored-node",
            "vendor/gems/vendored-gem",
            "third_party/submodule-py",
            "libs/walked-py",
            "generated/generated-py",
            "packages/walked-node",
            "components/walked-gem",
        )
        (project / "wheels" / "wheel_own-1.0-py3-none-any.whl").write_bytes(b"")
        (project / "sdists" / "sdist_own-2.0.tar.gz").write_bytes(b"")
        (project / "tarballs" / "tgz-own-1.0.0.tgz").write_bytes(b"")
        (project / "third_party" / "submodule-py" / ".git").write_text("gitdir: elsewhere\n")
        _write(
            project / "pyproject.toml",
            """\
            [project]
            name = "app"
            version = "1.0"
            license = "MIT"
            dependencies = [
                "regular>=1.0",
                "wheel-own @ file:./wheels/wheel_own-1.0-py3-none-any.whl",
                "vendored-py @ file:./vendor/vendored-py",
                "submodule-py @ file:./third_party/submodule-py",
                "missing-py @ file:./libs/missing-py",
                "walked-py @ file:./libs/walked-py",
                "generated-py @ file:./generated/generated-py",
            ]
            """,
        )
        _write(project / "requirements.txt", "./sdists/sdist_own-2.0.tar.gz\n")
        _npm_manifest(
            project,
            {
                "tgz-own": "file:./tarballs/tgz-own-1.0.0.tgz",
                "vendored-node": "file:./vendor/vendored-node",
                "walked-node": "file:./packages/walked-node",
            },
        )
        _write(
            project / "Gemfile",
            """\
            source "https://rubygems.org"
            gem "vendored-gem", path: "vendor/gems/vendored-gem"
            gem "walked-gem", path: "components/walked-gem"
            """,
        )
        # The registries own every one of these names, under another license.
        for name in (*self._UNREAD, *self._OWN):
            _mock_pypi_release(name, "9.9.9", "GPL-3.0-only")
            _mock_npm_package(name, "9.9.9", "GPL-3.0-only")
            _mock_gem_latest(name, "9.9.9", "GPL-3.0-only")
        _mock_pypi_release("regular", "1.0.0")
        _refuse_everything_else()
        return project

    @respx.mock
    def test_archives_skipped_directories_and_missing_paths_are_unknown_rows(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _origins(data) == {"regular": "", **self._UNREAD}
        rows = _rows(data)
        assert all(rows[name]["license"] == "UNKNOWN" for name in self._UNREAD)
        assert _requests_mentioning(*self._UNREAD, *self._OWN) == []

    @respx.mock
    def test_path_into_an_excluded_directory_is_an_unknown_row(self, tmp_path):
        project = self._project(tmp_path)
        result, data = _check_json(project, "--no-strict", "--exclude-dirs", "generated")
        assert result.exit_code == 0
        assert _origins(data) == {
            "regular": "",
            **self._UNREAD,
            "generated-py": "./generated/generated-py",
        }
        assert _requests_mentioning(*self._UNREAD, *self._OWN) == []

    @respx.mock
    def test_such_a_row_fails_a_strict_scan_until_it_is_reviewed(self, tmp_path):
        # The registry requirements beside these rows have no lockfile; that
        # is accepted here so that the unknown rows alone decide the exit code.
        project = self._project(tmp_path)
        result, data = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 1
        report = project / "report.json"
        result = CliRunner().invoke(
            main, ["init-review-file", "--path", str(project), "--from-report", str(report)]
        )
        assert result.exit_code == 0
        scaffold = (project / REVIEW_FILE_NAME).read_text(encoding="utf-8")
        assert 'source = "./wheels/wheel_own-1.0-py3-none-any.whl"\n' in scaffold
        (project / REVIEW_FILE_NAME).write_text(
            scaffold.replace('license = ""', 'license = "MIT"'), encoding="utf-8", newline="\n"
        )
        result, data = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == len(self._UNREAD)
        assert _requests_mentioning(*self._UNREAD, *self._OWN) == []


# ------------------------- Composer repositories that do not name their packages


def _repository_gap(*kinds: str) -> str:
    listed = ", ".join(f"`{kind}`" for kind in kinds)
    return (
        f"declares repositories ({listed}) without naming their packages, and no composer.lock "
        "was read for it: those packages cannot be told from registry packages and may have "
        "been resolved from Packagist"
    )


class TestComposerRepositoryGap:
    """A repository composer.json cannot map to packages is a gap without a lockfile."""

    @staticmethod
    def _project(tmp_path: Path, repositories: list, require: dict | None = None) -> Path:
        project = tmp_path / "project"
        _dirs(project, "packages", "vendor/kept")
        manifest = {
            "name": "acme/app",
            "license": "MIT",
            "repositories": repositories,
            "require": {"acme/regular": "^1.0"} if require is None else require,
        }
        _write(project / "composer.json", json.dumps(manifest))
        _mock_packagist("acme/regular")
        _refuse_everything_else()
        return project

    @staticmethod
    def _gaps(data: dict) -> list[tuple[str, str]]:
        return [(d["path"], d["reason"]) for d in data["diagnostics"] if d["severity"] == "gap"]

    @respx.mock
    @pytest.mark.parametrize(
        ("repositories", "kinds"),
        [
            ([{"type": "vcs", "url": "https://git.example.org/acme/fork"}], ("vcs",)),
            ([{"type": "github", "url": "https://github.com/acme/fork"}], ("github",)),
            ([{"type": "artifact", "url": "artifacts/"}], ("artifact",)),
            ([{"type": "path", "url": "../outside-lib"}], ("path",)),
            ([{"type": "path", "url": "../libs/*"}], ("path",)),
            # In the scanned directory, under a directory nothing scans.
            ([{"type": "path", "url": "vendor/kept"}], ("path",)),
            (
                [
                    {"type": "vcs", "url": "https://git.example.org/acme/one"},
                    {"type": "path", "url": "../outside-lib"},
                    {"type": "vcs", "url": "https://git.example.org/acme/two"},
                ],
                ("vcs", "path"),
            ),
        ],
        ids=["vcs", "github", "artifact", "path-outside", "path-glob", "path-unread", "several"],
    )
    def test_gap_fails_a_strict_scan_that_is_otherwise_clean(self, tmp_path, repositories, kinds):
        # A composer.json with no composer.lock is also recorded as lacking
        # a lockfile. That is accepted here (it is then an estimate, not a
        # gap), so that the repository gap is the one gap left.
        project = self._project(tmp_path, repositories)
        result, data = _check_json(project, "--no-strict", "--no-require-lockfile")
        assert result.exit_code == 0
        assert self._gaps(data) == [("composer.json", _repository_gap(*kinds))]
        assert data["summary"]["gaps"] == 1
        # Every row resolves to a permissive license: the gap alone fails.
        assert {d["license"] for d in data["dependencies"]} == {"MIT"}
        result, _ = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 1
        assert _repository_gap(*kinds) in result.output

    @respx.mock
    @pytest.mark.parametrize(
        "repositories",
        [
            [],
            [{"type": "composer", "url": "https://packages.internal.example.org"}],
            [{"type": "path", "url": "packages/*"}],
            [{"type": "path", "url": "./packages"}],
            [{"packagist.org": False}],
            [
                {
                    "type": "package",
                    "package": {"name": "acme/inline", "version": "1.0.0", "source": {}},
                }
            ],
        ],
        ids=["none", "composer", "path-glob-read", "path-read", "turned-off", "package"],
    )
    def test_repositories_the_file_maps_to_packages_are_no_gap(self, tmp_path, repositories):
        project = self._project(tmp_path, repositories)
        result, data = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 0
        assert self._gaps(data) == []

    @respx.mock
    def test_no_gap_when_nothing_is_looked_up_on_the_registry(self, tmp_path):
        inline = {
            "type": "package",
            "package": {"name": "acme/inline", "version": "1.0.0", "source": {}},
        }
        vcs = {"type": "vcs", "url": "https://git.example.org/acme/fork"}
        project = self._project(tmp_path, [inline, vcs], require={"acme/inline": "*", "php": "^8"})
        # The inline package has no lockfile entry, which is accepted here:
        # the repository gap is the one this is about.
        result, data = _check_json(project, "--no-strict", "--no-require-lockfile")
        assert result.exit_code == 0
        assert self._gaps(data) == []
        assert respx.calls.call_count == 0

    @respx.mock
    def test_composer_lock_beside_the_file_closes_the_gap(self, tmp_path):
        project = self._project(tmp_path, [{"type": "vcs", "url": "https://example.org/a/fork"}])
        lock = {"packages": [_lock_entry("acme/regular", "1.0.0")]}
        _write(project / "composer.lock", json.dumps(lock))
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert self._gaps(data) == []

    @respx.mock
    def test_direct_only_scan_reads_no_lockfile_so_the_gap_stays(self, tmp_path):
        project = self._project(tmp_path, [{"type": "vcs", "url": "https://example.org/a/fork"}])
        lock = {"packages": [_lock_entry("acme/regular", "1.0.0")]}
        _write(project / "composer.lock", json.dumps(lock))
        result, data = _check_json(project, "--no-transitive")
        assert result.exit_code == 1
        assert self._gaps(data) == [("composer.json", _repository_gap("vcs"))]


# ------------------------------------------------ Go: local-path replacements


def _mock_go_module(module: str, version: str, license_id: str = "MIT") -> None:
    """Answer the module proxy for one Go module; deps.dev is :func:`_mock_go_licenses`."""
    respx.get(f"https://proxy.golang.org/{module}/@v/{version}.mod").mock(
        return_value=httpx.Response(200, text=f"module {module}\n")
    )
    _GO_LICENSES[module, version] = license_id


_GO_LICENSES: dict[tuple[str, str], str] = {}


def _mock_go_licenses() -> None:
    """Answer the deps.dev batch lookup from the modules mocked so far."""

    def batch(request: httpx.Request) -> httpx.Response:
        responses = []
        for item in json.loads(request.content)["requests"]:
            key = item["versionKey"]
            entry: dict = {"request": {"versionKey": key}}
            license_id = _GO_LICENSES.get((key["name"], key["version"]))
            if license_id:
                entry["version"] = {"versionKey": key, "licenses": [license_id], "links": []}
            responses.append(entry)
        return httpx.Response(200, json={"responses": responses, "nextPageToken": ""})

    respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=batch)


class TestGoLocalReplacements:
    """A module replaced by a local path is a row unless the scan reads that path."""

    _UNREAD = {
        "example.org/outside": "../outside",
        "example.org/vendored": "./vendor/vendored",
        "example.org/missing": "./missing",
        "example.org/rooted": "/opt/go/rooted",
    }

    def _project(self, tmp_path: Path, *, go_sum: bool) -> Path:
        project = tmp_path / "project"
        _dirs(project, "vendor/vendored", "internal/walked")
        _write(project / "internal" / "walked" / "go.mod", "module example.org/walked-elsewhere\n")
        _write(
            project / "go.mod",
            """\
            module example.com/app

            go 1.22

            require (
                example.org/regular v1.0.0
                example.org/outside v0.1.0
                example.org/vendored v0.2.0
                example.org/missing v0.3.0
                example.org/rooted v0.4.0
                example.org/walked v0.5.0
            )

            replace (
                example.org/outside => ../outside
                example.org/vendored => ./vendor/vendored
                example.org/missing => ./missing
                example.org/rooted => /opt/go/rooted
                example.org/walked => ./internal/walked
            )
            """,
        )
        _write(project / "LICENSE", "MIT License\n")
        if go_sum:
            _write(
                project / "go.sum",
                "example.org/regular v1.0.0 h1:h\nexample.org/regular v1.0.0/go.mod h1:h\n",
            )
        _GO_LICENSES.clear()
        _mock_go_module("example.org/regular", "v1.0.0")
        # The public index knows every replaced module, under another license.
        for module, version in (
            ("example.org/outside", "v0.1.0"),
            ("example.org/vendored", "v0.2.0"),
            ("example.org/missing", "v0.3.0"),
            ("example.org/rooted", "v0.4.0"),
            ("example.org/walked", "v0.5.0"),
        ):
            _mock_go_module(module, version, "GPL-3.0-only")
        _mock_go_licenses()
        _refuse_everything_else()
        return project

    @respx.mock
    @pytest.mark.parametrize("go_sum", [True, False], ids=["go.sum", "no-go.sum"])
    def test_module_replaced_by_a_path_the_scan_does_not_read_is_an_unknown_row(
        self, tmp_path, go_sum
    ):
        project = self._project(tmp_path, go_sum=go_sum)
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "example.org/regular": ("", "v1.0.0"),
            **{module: (origin, "") for module, origin in self._UNREAD.items()},
        }
        rows = _rows(data)
        assert all(rows[module]["license"] == "UNKNOWN" for module in self._UNREAD)
        assert rows["example.org/outside"]["source"] == "go.mod"
        assert rows["example.org/regular"]["license"] == "MIT"
        # Neither deps.dev nor the module proxy is asked about a replaced
        # module, the one the scan reads included.
        assert _requests_mentioning(*self._UNREAD, "example.org/walked") == []

    @respx.mock
    def test_unknown_rows_fail_a_strict_scan_until_reviewed(self, tmp_path):
        project = self._project(tmp_path, go_sum=True)
        result, data = _check_json(project)
        assert result.exit_code == 1
        stanzas = "".join(
            f'[[review]]\necosystem = "go"\npackage = "{dep["name"]}"\n'
            f'source = "{dep["origin"]}"\nlicense = "MIT"\nnote = "read at that path"\n\n'
            for dep in data["dependencies"]
            if dep["origin"]
        )
        (project / REVIEW_FILE_NAME).write_text(stanzas, encoding="utf-8", newline="\n")
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == len(self._UNREAD)

    @respx.mock
    @pytest.mark.parametrize("flags", [(), ("--no-transitive",)], ids=["walk", "declared"])
    def test_module_of_the_scan_with_the_same_name(self, tmp_path, flags):
        # The name of a module does not make another one the project's own.
        project = tmp_path / "project"
        _write(project / "lib" / "go.mod", "module example.org/lib\n")
        _write(
            project / "go.mod",
            """\
            module example.com/app

            go 1.22

            require example.org/lib v1.0.0

            replace example.org/lib => ../fork/lib
            """,
        )
        _write(
            project / "tools" / "go.mod",
            "module example.com/tools\nrequire example.org/lib v1.0.0\n",
        )
        _refuse_everything_else()
        result, data = _check_json(project, *flags)
        assert result.exit_code == 1
        assert _versions(data) == {"example.org/lib": ("../fork/lib", "")}
        row = _rows(data)["example.org/lib"]
        assert (row["license"], row["source"]) == ("UNKNOWN", "go.mod")
        assert respx.calls.call_count == 0

    @respx.mock
    def test_dev_tool_replaced_by_a_local_path_follows_the_dev_flag(self, tmp_path):
        project = tmp_path / "project"
        _write(
            project / "go.mod",
            """\
            module example.com/app

            go 1.24

            require example.org/gen v1.0.0

            replace example.org/gen => ../gen

            tool example.org/gen/cmd/gen
            """,
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict")
        assert (result.exit_code, data["dependencies"]) == (0, [])
        result, data = _check_json(project, "--no-strict", "--dev")
        row = _rows(data)["example.org/gen"]
        assert (row["origin"], row["group"], row["license"]) == ("../gen", "dev", "UNKNOWN")
        assert respx.calls.call_count == 0

    @respx.mock
    @pytest.mark.parametrize("go_sum", [True, False], ids=["go.sum", "no-go.sum"])
    def test_module_that_go_work_replaces_by_a_local_path_is_not_looked_up(self, tmp_path, go_sum):
        project = tmp_path / "project"
        _write(
            project / "svc" / "go.mod",
            """\
            module example.com/svc

            go 1.22

            require (
                example.org/regular v1.0.0
                example.org/outside v0.1.0
            )
            """,
        )
        _write(
            project / "go.work",
            """\
            go 1.22

            use ./svc

            replace example.org/outside => ../outside
            """,
        )
        _write(project / "LICENSE", "MIT License\n")
        if go_sum:
            _write(
                project / "svc" / "go.sum",
                "example.org/regular v1.0.0 h1:h\nexample.org/regular v1.0.0/go.mod h1:h\n",
            )
        _GO_LICENSES.clear()
        _mock_go_module("example.org/regular", "v1.0.0")
        # The public index knows the replaced module, under another license.
        _mock_go_module("example.org/outside", "v0.1.0", "GPL-3.0-only")
        _mock_go_licenses()
        _refuse_everything_else()

        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _versions(data) == {
            "example.org/regular": ("", "v1.0.0"),
            "example.org/outside": ("../outside", ""),
        }
        row = _rows(data)["example.org/outside"]
        assert (row["license"], row["source"]) == ("UNKNOWN", "svc/go.mod")
        assert _requests_mentioning("example.org/outside") == []


# ------------------------------------------- the stderr counts of a check


class TestUnresolvedAndOffRegistryCounts:
    """Off-registry rows were never looked up: they are not failed lookups."""

    _FAILED = "package(s) could not be resolved from registries."
    _OFF_REGISTRY = "package(s) come from an off-registry source and were not looked up."

    @respx.mock
    def test_each_kind_is_counted_on_its_own_line(self, tmp_path):
        _npm_manifest(
            tmp_path,
            {
                "regular": "^1.0.0",
                "unpublished": "^1.0.0",
                "git-fork": "github:team/git-fork#v1",
                "tarball-fork": "https://dl.example.org/tarball-fork-1.0.0.tgz",
            },
        )
        _mock_npm_package("regular", "1.0.0")
        _refuse_everything_else()
        result, data = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert data["summary"]["unknown"] == 3
        # The registry had no ``unpublished``; the two forks were not asked for.
        assert f"Warning: 1 {self._FAILED}" in result.output
        assert f"Warning: 2 {self._OFF_REGISTRY}" in result.output

    @respx.mock
    def test_off_registry_rows_alone_are_not_failed_lookups(self, tmp_path):
        _npm_manifest(tmp_path, {"regular": "^1.0.0", "git-fork": "github:team/git-fork#v1"})
        _mock_npm_package("regular", "1.0.0")
        _refuse_everything_else()
        result, _ = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert self._FAILED not in result.output
        assert f"Warning: 1 {self._OFF_REGISTRY}" in result.output

    @respx.mock
    def test_failed_lookups_alone_say_nothing_of_off_registry_sources(self, tmp_path):
        _npm_manifest(tmp_path, {"regular": "^1.0.0", "unpublished": "^1.0.0"})
        _mock_npm_package("regular", "1.0.0")
        _refuse_everything_else()
        result, _ = _check_json(tmp_path, "--no-strict")
        assert result.exit_code == 0
        assert f"Warning: 1 {self._FAILED}" in result.output
        assert self._OFF_REGISTRY not in result.output


# ------------------------------------- exclusions reach the lockfile pass


class TestExcludedDirectoryInTheLockfilePass:
    @respx.mock
    def test_path_crate_in_an_excluded_directory_is_a_row_at_its_locked_version(self, tmp_path):
        project = tmp_path / "project"
        _dirs(project, "generated/forked")
        _write(
            project / "Cargo.toml",
            """\
            [package]
            name = "app"
            version = "0.1.0"
            license = "MIT"

            [dependencies]
            regular = "1.0"
            forked = { path = "generated/forked" }
            """,
        )
        (project / "Cargo.lock").write_text(
            _cargo_lock(
                ("app", "0.1.0", "", ("regular", "forked")),
                ("regular", "1.0.3", _CRATES_IO_INDEX, ()),
                ("forked", "0.3.0", "", ("via-fork",)),
                ("via-fork", "2.0.0", _CRATES_IO_INDEX, ()),
            ),
            encoding="utf-8",
        )
        _mock_crate("regular", "1.0.3")
        _mock_crate("via-fork", "2.0.0")
        _mock_crate("forked", "0.3.0", "GPL-3.0-only")
        _refuse_everything_else()

        # Walked: the project's own crate. No row, so the registry crate it
        # pulls in is there and names none.
        _, data = _check_json(project, "--no-strict")
        assert "forked" not in _rows(data)
        assert _rows(data)["via-fork"]["direct_ancestors"] == []

        # Excluded: nothing scans it, so it is a row, at the version the
        # lockfile records for it.
        _, data = _check_json(project, "--no-strict", "--exclude-dirs", "generated")
        assert _versions(data)["forked"] == ("generated/forked", "0.3.0")
        assert _rows(data)["via-fork"]["direct_ancestors"] == ["forked"]
        assert _requests_mentioning("forked") == []


# ---------------------------------------- .NET: wildcard project references

_EMPTY_PROJECT = '<Project Sdk="Microsoft.NET.Sdk" />\n'


def _traversal_project(*includes: str) -> str:
    """A project file whose only content is ``<ProjectReference>`` items."""
    items = "".join(f'    <ProjectReference Include="{include}" />\n' for include in includes)
    opening = '<Project Sdk="Microsoft.Build.Traversal">\n  <ItemGroup>\n'
    return f"{opening}{items}  </ItemGroup>\n</Project>\n"


class TestDotnetWildcardProjectReferences:
    """An ``Include`` with wildcards is judged by the directory its literal part names."""

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = tmp_path / "project"
        for relative in (
            "LibCore/LibCore.csproj",
            "tests/Unit/Unit.csproj",
            "benchmarks/Bench/Bench.csproj",
            "src/LibA/LibA.csproj",
            # Under a directory the scan skips: no project file of the scan.
            "vendor/Kept/Kept.csproj",
        ):
            _write(project / relative, _EMPTY_PROJECT)
        return project

    @respx.mock
    def test_pattern_over_directories_the_scan_reads_is_the_projects_own_code(self, tmp_path):
        project = self._project(tmp_path)
        _write(
            project / "Build.csproj",
            _traversal_project(
                "Lib*/*.csproj",
                "tests/**/*.csproj",
                "benchmarks\\**\\*.csproj",
                "src/Lib?/Lib?.csproj; tests/Unit/*.csproj",
                # Not located, but the scan has project files the name matches.
                "$(RepoRoot)src\\**\\*.csproj",
            ),
        )
        _refuse_everything_else()
        result, data = _check_json(project, "--no-require-lockfile")
        assert result.exit_code == 0
        assert data["dependencies"] == []
        assert respx.calls.call_count == 0

    @respx.mock
    def test_pattern_the_scan_does_not_read_is_one_row_named_by_the_pattern(self, tmp_path):
        project = self._project(tmp_path)
        patterns = (
            "../shared/**/*.csproj",  # leaves the scanned directory
            "vendor/**/*.csproj",  # a directory the scan skips
            "missing/Lib?.csproj",  # not there
            "$(RepoRoot)tools\\*.vbproj",  # not located, and no project file matches
        )
        # One list holds a pattern the scan reads, the four it does not, and
        # a plain path: each item is judged by itself.
        include = "; ".join(("src/Lib?/*.csproj", *patterns, "..\\One\\One.csproj"))
        _write(project / "Build.csproj", _traversal_project(include))
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict", "--no-require-lockfile")
        assert result.exit_code == 0
        assert _origins(data) == {
            **{pattern: pattern for pattern in patterns},
            "One": "..\\One\\One.csproj",
        }
        assert all(row["license"] == "UNKNOWN" for row in data["dependencies"])
        assert respx.calls.call_count == 0


# -------------------------- Python: a path whose last segment names nothing


class TestPythonLocationNames:
    @respx.mock
    def test_path_whose_last_segment_names_nothing_is_named_by_the_path(self, tmp_path):
        project = tmp_path / "project"
        lines = ("../wheels/*.whl", "../..", "wheelhouse/.whl", "-e ../")
        _write(project / "requirements.txt", "\n".join(lines) + "\n")
        _refuse_everything_else()
        result, data = _check_json(project, "--no-strict", "--no-require-lockfile")
        assert result.exit_code == 0
        # Each is a row: none is dropped for want of a name, none is called
        # ``*`` or ``..``.
        assert _origins(data) == {
            "../wheels/*.whl": "../wheels/*.whl",
            "../..": "../..",
            "wheelhouse/.whl": "wheelhouse/.whl",
            "../": "../",
        }
        assert respx.calls.call_count == 0


_WITH_PASSWORD = "https://user:s3cret@git.example.org/team/pkg"
_BACKSLASHES = r"git+https:\\user:s3cret@git.example.org\team\pkg.git"


def _npm_lock(entry: dict) -> dict[str, str]:
    packages = {"": {"dependencies": {"pkg": "^1.0.0"}}, "node_modules/pkg": entry}
    return {
        "package.json": json.dumps({"dependencies": {"pkg": "^1.0.0"}}),
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": packages}),
    }


class TestCredentialsOfAUrlReachNoOutput:
    """A URL can hold a password, and a manifest or a lockfile can hold a URL
    in any of its values: a version, a file to include, the project's license."""

    @respx.mock
    @pytest.mark.parametrize(
        ("files", "shown"),
        [
            pytest.param(
                _npm_lock({"version": f"git+{_WITH_PASSWORD}.git#0123abcd"}),
                "git+https://git.example.org/team/pkg.git@0123abcd",
                id="npm-lockfile-version",
            ),
            pytest.param(
                {
                    "mix.exs": "defmodule A.MixProject do\n  use Mix.Project\n"
                    '  def project, do: [app: :a, deps: [{:pkg, "~> 1.0"}]]\nend\n',
                    "mix.lock": f'%{{\n  "pkg": {{:hex, :pkg, "{_WITH_PASSWORD}", "abc", [:mix], '
                    '[], "hexpm", "def"},\n}\n',
                },
                "https://git.example.org/team/pkg",
                id="hex-lockfile-version",
            ),
            pytest.param(
                {"package.json": json.dumps({"dependencies": {_WITH_PASSWORD: "^1.0.0"}})},
                "https://git.example.org/team/pkg",
                id="name",
            ),
            pytest.param(
                {"package.json": json.dumps({"dependencies": {"a": f"npm:{_WITH_PASSWORD}@1"}})},
                "https://git.example.org/team/pkg",
                id="npm-alias",
            ),
            pytest.param(
                {"requirements.txt": "https://user:s3cret@git.example.org\n"},
                "git.example.org",
                id="python-url-without-a-path",
            ),
            pytest.param(
                {"requirements.txt": f"-r {_WITH_PASSWORD}/r.txt?token=s3cret\n"},
                "references 'https://git.example.org/team/pkg/r.txt', which is a URL",
                id="requirements-include",
            ),
            pytest.param(
                {"setup.cfg": f"[options]\ninstall_requires = file: {_WITH_PASSWORD}\n"},
                "references 'https://git.example.org/team/pkg', which is a URL",
                id="setuptools-file",
            ),
            pytest.param(
                {
                    "App.csproj": '<Project Sdk="Microsoft.NET.Sdk"/>',
                    "Directory.Build.props": '<Project><Import Project="'
                    f'https://user:s3cret{"x" * 120}@git.example.org/a.props"/></Project>',
                },
                "references 'https://git.example.org/a.props'",
                id="msbuild-import-that-is-cut",
            ),
            pytest.param(
                {
                    "App.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><ProjectReference '
                    f'Include="{_WITH_PASSWORD}.csproj"/></ItemGroup></Project>'
                },
                "https://git.example.org/team/pkg.csproj",
                id="msbuild-project-reference",
            ),
            pytest.param(
                {
                    "pom.xml": "<project><dependencies><dependency><groupId>g</groupId>"
                    "<artifactId>a</artifactId><version>1</version><scope>system</scope>"
                    f"<systemPath>{_WITH_PASSWORD}</systemPath></dependency></dependencies>"
                    "</project>"
                },
                "https://git.example.org/team/pkg",
                id="maven-system-path",
            ),
            pytest.param(
                {
                    "DESCRIPTION": "Package: a\nImports: pkg\n",
                    "packrat/packrat.lock": "PackratFormat: 1.4\n\nPackage: pkg\n"
                    f"Source: {_WITH_PASSWORD}\nVersion: 1.0\n",
                },
                "https://git.example.org/team/pkg",
                id="packrat-source",
            ),
            pytest.param(
                {"Pipfile": f'[packages]\npkg = {{path = "{_WITH_PASSWORD}"}}\n'},
                "https://git.example.org/team/pkg",
                id="url-in-the-place-of-a-path",
            ),
            pytest.param(
                {
                    "Cargo.toml": '[package]\nname = "a"\n[dependencies]\n'
                    f'pkg = {{git = "{_WITH_PASSWORD}", rev = "{_WITH_PASSWORD}"}}\n'
                },
                "git+https://git.example.org/team/pkg@https://git.example.org/team/pkg",
                id="url-in-the-place-of-a-revision",
            ),
            pytest.param(
                {"package.json": json.dumps({"dependencies": {"pkg": _BACKSLASHES}})},
                json.dumps(r"git+https:\\git.example.org\team\pkg.git"),
                id="backslashes",
            ),
            pytest.param(
                {
                    "package.json": json.dumps(
                        {"dependencies": {"pkg": f"workspace:{_BACKSLASHES}"}}
                    )
                },
                '"origin": "unrecorded source"',
                id="npm-workspace",
            ),
            pytest.param(
                {
                    "package.json": json.dumps(
                        {"dependencies": {"pkg": "//user:s3cret@host/pkg.tgz"}}
                    )
                },
                '"//host/pkg.tgz"',
                id="no-scheme",
            ),
            pytest.param(
                {"requirements.txt": "pkg @ git+git@user:s3cret@host:team/pkg.git\n"},
                '"git+host:team/pkg.git"',
                id="scp-form",
            ),
            pytest.param(
                {
                    "DESCRIPTION": "Package: a\nImports: pkg\n"
                    f"Remotes: git::{_BACKSLASHES.removeprefix('git+')}\n"
                },
                json.dumps(r"git+https:\\git.example.org\team\pkg.git"),
                id="r-remote",
            ),
            pytest.param(
                {"package.json": json.dumps({"license": _WITH_PASSWORD})},
                "declares the license 'https://git.example.org/team/pkg'",
                id="project-license",
            ),
        ],
    )
    def test_in_no_format_request_or_review_file(self, tmp_path, files, shown):
        _refuse_everything_else()
        for name, text in files.items():
            _write(tmp_path / name, text)
        review = tmp_path / REVIEW_FILE_NAME
        runs = [
            ["check", "-f", "json"],
            ["check", "-f", "markdown"],
            ["check", "-f", "table"],
            ["init-review-file"],
        ]
        for command, *options in runs:
            result = CliRunner().invoke(main, [command, "--path", str(tmp_path), "--dev", *options])
            assert isinstance(result.exception, SystemExit | None), result.exception
            assert "s3cret" not in result.output, options
            if "json" in options:
                assert shown in result.output
        assert not review.exists() or "s3cret" not in review.read_text(encoding="utf-8")
        assert _requests_mentioning("s3cret") == []

    @respx.mock
    @pytest.mark.parametrize(
        ("repository", "shown"),
        [
            (f"git+{_WITH_PASSWORD}.git", "https://git.example.org/team/pkg"),
            ({"type": "git", "url": _BACKSLASHES}, r"https:\\git.example.org\team\pkg"),
            # Read as a repository on github.com, for want of a scheme.
            ("user:s3cret@git.example.org/pkg", "https://github.com/git.example.org/pkg"),
        ],
    )
    def test_nor_do_those_of_a_link_from_the_registry(self, tmp_path, repository, shown):
        _write(tmp_path / "package.json", '{"dependencies": {"pkg": "1.0.0"}}')
        links = {"repository": repository, "homepage": f"{_WITH_PASSWORD}?token=s3cret"}
        respx.get("https://registry.npmjs.org/pkg/1.0.0").mock(
            return_value=httpx.Response(200, json={"license": "GPL-3.0-only", **links})
        )
        _refuse_everything_else()
        _, data = _check_json(tmp_path)
        (row,) = data["dependencies"]
        assert (row["repository_url"], row["homepage_url"]) == (
            shown,
            "https://git.example.org/team/pkg",
        )
        for output in ("json", "table", "markdown"):
            result = CliRunner().invoke(main, ["check", "--path", str(tmp_path), "-f", output])
            assert "GPL-3.0-only" in result.output
            assert "s3cret" not in result.output

    def test_review_source_copied_from_the_manifest_matches_the_origin(self):
        origin = git_origin(f"git+{_WITH_PASSWORD}.git", "v1")
        copied = f"git+{_WITH_PASSWORD}.git@v1"
        assert source_review_key("npm", "pkg", copied) == source_review_key("npm", "pkg", origin)
        assert "s3cret" not in str(source_review_key("npm", "pkg", copied))

    def test_an_invalid_reviewed_license_is_named_without_them(self, tmp_path):
        _review_file(
            tmp_path,
            f"""\
            [[review]]
            ecosystem = "npm"
            package = "pkg"
            version = "1.0.0"
            license = "{_WITH_PASSWORD}"
            """,
        )
        with pytest.raises(click.ClickException) as caught:
            load_review_file(tmp_path)
        assert "'https://git.example.org/team/pkg'" in caught.value.message
