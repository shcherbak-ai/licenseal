"""Tests for licenseal.models."""

from __future__ import annotations

import pytest

from licenseal.models import (
    AnalysisReport,
    CompatibilityResult,
    CompatibilityVerdict,
    Dependency,
    DependencyGroup,
    Ecosystem,
    LicenseInfo,
    RiskLevel,
    strip_url_credentials,
)


class TestStripUrlCredentials:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("https://user:pw@example.org/x.git#v1", "https://example.org/x.git#v1"),
            ("==git+ssh://git@example.org/x.git", "==git+ssh://example.org/x.git"),
            ("https://example.org/x?token=pw", "https://example.org/x"),
            ("https://example.org/x?token=pw#sha256=ab", "https://example.org/x#sha256=ab"),
            ("a.props;https://pw@example.org/b.props", "a.props;https://example.org/b.props"),
            (
                "https://a:1@one.example https://b:2@two.example/x",
                "https://one.example https://two.example/x",
            ),
            # Written with backslashes, whole or in part.
            (r"git+https:\\user:pw@example.org\x.git", r"git+https:\\example.org\x.git"),
            (r"https:\\pw@example.org\x?token=pw#v1", r"https:\\example.org\x#v1"),
            (r"https:\/user:pw@example.org/x", r"https:\/example.org/x"),
            (r"./https:\\\\user:pw@example.org\\x", r"./https:\\\\example.org\\x"),
            # Without a scheme, or with one slash after it.
            ("//user:pw@host/x.tgz", "//host/x.tgz"),
            ("==//:pw@host/x.tgz", "==//host/x.tgz"),
            (r"\\user:pw@host\x", r"\\host\x"),
            ("https:/user:pw@host/x", "https:/host/x"),
            ("name@//user:pw@host/x", "name@//host/x"),
            # The scp form: the password goes, the login name stays.
            ("git@user:pw@host:x/y.git", "git@host:x/y.git"),
            ("git@user:pw@git.example.org:x/y.git", "git@git.example.org:x/y.git"),
            ("user:p@w@git.example.org:x/y.git", "git.example.org:x/y.git"),
            ("git+user:pw@git.example.org/x/y.git", "git+git.example.org/x/y.git"),
            ("-e 'user:pw@git.example.org/x'", "-e 'git.example.org/x'"),
        ],
    )
    def test_strips(self, text, expected):
        assert strip_url_credentials(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "user@example.org",
            "lib?/*.props",
            # A login name is no secret.
            "git@host:x/y.git",
            "git@git.example.org:x/y.git",
            # Packages: what follows the ``@`` is a version, a range, or a type.
            "@scope/name",
            "@scope/name@1.0.0",
            "npm:real@1.2.3",
            "npm:@scope/real@^1",
            "npm:real@1.0.0-beta.io",
            "workspace:pkg@*",
            "leaf@npm:1.0.0, leaf@npm:^1.0.0",
            "leaf@patch:leaf@npm:1.0.0#./leaf.patch",
            "leaf@file:foo.tgz(peer@18.0.0)(@scope/peer@20)",
            "group:artifact",
            "group:artifact:1.0:classifier@jar",
            "example.org/module@v1",
            # Paths: a network share on a port, a drive, a folder with an ``@``.
            "//host@8080/share/x",
            r"\\host@SSL\share\x",
            r"C:\Users\me@corp\x",
            "C:/a:b@c/d",
            "file:/me@work/x",
            "file:///home/me@work/x",
            # An ``@`` after the host of a URL.
            "https://example.org/a//b:c@d/e",
        ],
    )
    def test_text_that_holds_no_credentials_stays_as_it_is(self, text):
        assert strip_url_credentials(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            "://" * 100_000,
            "://" + "a" * 300_000,
            "://?" * 100_000,
            "'" * 300_000,
            "a:" * 150_000,
            "a+" * 150_000,
            "ab:/" * 75_000,
            "ab:\\\\" * 60_000,
        ],
    )
    def test_a_long_value_is_read_once(self, text):
        assert "@" not in strip_url_credentials(text)

    def test_the_links_a_registry_gives_hold_none(self):
        info = LicenseInfo(
            Dependency("pkg", "", Ecosystem.NPM),
            license_id="MIT",
            license_raw="MIT",
            repository_url="https://user:pw@example.org/x",
            homepage_url="https://example.org/x?token=pw#readme",
        )
        assert info.repository_url == "https://example.org/x"
        assert info.homepage_url == "https://example.org/x#readme"

    def test_a_dependency_holds_none_in_its_name_and_version(self):
        dep = Dependency(
            name="https://pw@example.org/a",
            version_constraint="==https://pw@example.org/b",
            ecosystem=Ecosystem.NPM,
            registry_name="https://pw@example.org/c",
            # The revision of a repository at the root of its host.
            origin="git+https://example.org@v1",
        )
        assert dep.name == "https://example.org/a"
        assert dep.version_constraint == "==https://example.org/b"
        assert dep.registry_name == "https://example.org/c"
        assert dep.origin == "git+https://example.org@v1"


class TestRiskLevel:
    def test_severity_ordering(self):
        assert RiskLevel.PERMISSIVE.severity < RiskLevel.WEAK_COPYLEFT.severity
        assert RiskLevel.WEAK_COPYLEFT.severity < RiskLevel.STRONG_COPYLEFT.severity
        assert RiskLevel.STRONG_COPYLEFT.severity < RiskLevel.NETWORK_COPYLEFT.severity
        assert RiskLevel.NETWORK_COPYLEFT.severity < RiskLevel.UNKNOWN.severity

    def test_values(self):
        assert RiskLevel.PERMISSIVE.value == "permissive"
        assert RiskLevel.UNKNOWN.value == "unknown"


class TestDependency:
    def test_defaults(self):
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.NPM)
        assert dep.group == DependencyGroup.PROD

    def test_registry_identity_is_that_of_the_published_package(self):
        renamed = Dependency("socket", "", Ecosystem.HEX, registry_name="Other_Socket")
        assert (renamed.identity, renamed.registry_identity) == ("socket", "other_socket")
        plain = Dependency("Foo.Bar", "", Ecosystem.PYTHON)
        assert plain.registry_identity == plain.identity == "foo-bar"


class TestLicenseInfo:
    def test_is_unknown(self):
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        li = LicenseInfo(dependency=dep, license_id="UNKNOWN", license_raw="")
        assert li.is_unknown is True

        li2 = LicenseInfo(dependency=dep, license_id="MIT", license_raw="MIT")
        assert li2.is_unknown is False

    def test_noassertion_is_unknown(self):
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        li = LicenseInfo(dependency=dep, license_id="NOASSERTION", license_raw="")
        assert li.is_unknown is True

    def test_empty_is_unknown(self):
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        li = LicenseInfo(dependency=dep, license_id="", license_raw="")
        assert li.is_unknown is True

    def test_detected_license_defaults_to_license_id(self):
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        li = LicenseInfo(dependency=dep, license_id="MIT", license_raw="MIT")
        assert li.detected_license_id == "MIT"
        assert li.reviewed is False

    def test_reviewed_property(self):
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        li = LicenseInfo(
            dependency=dep,
            license_id="UNKNOWN",
            license_raw="UNKNOWN",
            reviewed_license_id="MIT",
        )
        assert li.reviewed is True
        assert li.detected_license_id == "UNKNOWN"
        assert li.effective_license_id == "MIT"
        assert li.is_unknown is False


class TestAnalysisReport:
    def _make_result(self, verdict: CompatibilityVerdict) -> CompatibilityResult:
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        li = LicenseInfo(dependency=dep, license_id="MIT", license_raw="MIT")
        return CompatibilityResult(
            license_info=li,
            risk_level=RiskLevel.PERMISSIVE,
            verdict=verdict,
        )

    def test_categorization(self):
        report = AnalysisReport(
            project_license="MIT",
            results=[
                self._make_result(CompatibilityVerdict.COMPATIBLE),
                self._make_result(CompatibilityVerdict.COMPATIBLE),
                self._make_result(CompatibilityVerdict.WARNING),
                self._make_result(CompatibilityVerdict.INCOMPATIBLE),
                self._make_result(CompatibilityVerdict.UNKNOWN),
            ],
        )
        assert len(report.ok) == 2
        assert len(report.warnings) == 1
        assert len(report.violations) == 1
        assert len(report.unknown) == 1

    def test_reviewed_results(self):
        dep = Dependency(name="pkg", version_constraint="", ecosystem=Ecosystem.PYTHON)
        reviewed = CompatibilityResult(
            license_info=LicenseInfo(
                dependency=dep,
                license_id="UNKNOWN",
                license_raw="UNKNOWN",
                reviewed_license_id="MIT",
            ),
            risk_level=RiskLevel.PERMISSIVE,
            verdict=CompatibilityVerdict.COMPATIBLE,
        )
        report = AnalysisReport(project_license="MIT", results=[reviewed])
        assert len(report.reviewed) == 1

    def test_empty_report(self):
        report = AnalysisReport(project_license="MIT")
        assert report.ok == []
        assert report.violations == []


class TestEnums:
    def test_ecosystem_values(self):
        assert Ecosystem.PYTHON.value == "python"
        assert Ecosystem.NPM.value == "npm"
        assert Ecosystem.RUST.value == "rust"
        assert Ecosystem.GO.value == "go"
        assert Ecosystem.JAVA.value == "java"
        assert Ecosystem.DOTNET.value == "dotnet"
        assert Ecosystem.R.value == "r"

    def test_every_ecosystem_has_a_label(self):
        # The CLI workspace-filter echo iterates Ecosystem and reads ``.label``;
        # a missing entry would raise KeyError there, so enforce completeness.
        for eco in Ecosystem:
            assert isinstance(eco.label, str) and eco.label

    def test_label_examples(self):
        assert Ecosystem.R.label == "R"
        assert Ecosystem.DOTNET.label == ".NET"
        assert Ecosystem.JAVA.label == "Java/JVM"

    def test_dependency_group_values(self):
        assert DependencyGroup.PROD.value == "prod"
        assert DependencyGroup.DEV.value == "dev"

    def test_verdict_values(self):
        assert CompatibilityVerdict.COMPATIBLE.value == "compatible"
        assert CompatibilityVerdict.INCOMPATIBLE.value == "incompatible"
        assert CompatibilityVerdict.WARNING.value == "warning"
        assert CompatibilityVerdict.UNKNOWN.value == "unknown"
