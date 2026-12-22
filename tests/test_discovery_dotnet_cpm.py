"""Tests for ``Directory.Packages.props``: NuGet Central Package Management."""

from __future__ import annotations

from pathlib import Path

import pytest

from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.models import DependencyGroup
from tests._helpers import _write

_NS = "http://schemas.microsoft.com/developer/msbuild/2003"


def _items(*items: str) -> str:
    return f"<Project><ItemGroup>{''.join(items)}</ItemGroup></Project>"


def _central(name: str, version: str) -> str:
    return f'<PackageVersion Include="{name}" Version="{version}" />'


def _references(*names: str) -> str:
    return _items(*(f'<PackageReference Include="{name}" />' for name in names))


def _rows(root: Path, files: dict[str, str]) -> list[tuple[str, str, DependencyGroup, str]]:
    """``(name, version, group, source)`` of the rows for ``files``."""
    for name, text in files.items():
        _write(root / name, text)
    deps, _ = discover_all_dependencies(root)
    return [(d.name, d.version_constraint, d.group, d.source) for d in deps]


def _versions(root: Path, files: dict[str, str]) -> dict[str, list[str]]:
    """The versions of each package of ``files``."""
    out: dict[str, list[str]] = {}
    for name, version, _, _ in _rows(root, files):
        out.setdefault(name, []).append(version)
    return out


class TestCentralVersions:
    def test_version_of_a_reference_without_one(self, tmp_path):
        assert _rows(
            tmp_path,
            {
                "Directory.Packages.props": _items(
                    _central("Lib", "13.0.1"), _central("Unused", "1.0.0")
                ),
                "src/App/App.csproj": _references("Lib", "Unmanaged"),
            },
        ) == [
            ("Lib", "13.0.1", DependencyGroup.PROD, "src/App/App.csproj"),
            ("Unmanaged", "", DependencyGroup.PROD, "src/App/App.csproj"),
        ]

    def test_package_ids_are_compared_without_case(self, tmp_path):
        assert _versions(
            tmp_path,
            {
                "Directory.Packages.props": _items(_central("Contoso.Lib", "1.0.0")),
                "App.csproj": _references("contoso.LIB"),
            },
        ) == {"contoso.LIB": ["1.0.0"]}

    def test_override_wins_over_the_central_version(self, tmp_path):
        assert _versions(
            tmp_path,
            {
                "Directory.Packages.props": _items(
                    *(_central(name, "2.0.0") for name in ("Attribute", "Element", "Open", "Plain"))
                ),
                "App.csproj": """
                    <Project>
                      <PropertyGroup><Newer>9.0.0</Newer></PropertyGroup>
                      <ItemGroup>
                        <PackageReference Include="Attribute" VersionOverride="$(Newer)" />
                        <PackageReference Include="Element">
                          <VersionOverride>8.0.0</VersionOverride>
                        </PackageReference>
                        <PackageReference Include="Open" versionoverride="$(Unset)" />
                        <PackageReference Include="Plain" VersionOverride="" />
                      </ItemGroup>
                    </Project>""",
            },
        ) == {
            "Attribute": ["9.0.0"],
            "Element": ["8.0.0"],
            "Open": ["$(Unset)"],
            "Plain": ["2.0.0"],
        }

    def test_own_version_of_a_reference_wins(self, tmp_path):
        assert _versions(
            tmp_path,
            {
                "Directory.Packages.props": _items(_central("Lib", "2.0.0")),
                "App.csproj": _items('<PackageReference Include="Lib" Version="1.0.0" />'),
            },
        ) == {"Lib": ["1.0.0"]}

    def test_item_forms(self, tmp_path):
        # A version in a child element, an item in a <Choose>, the old XML
        # namespace. An item without a name or a version gives nothing.
        assert _versions(
            tmp_path,
            {
                "Directory.Packages.props": f"""
                    <Project xmlns="{_NS}">
                      <PropertyGroup><Managed>true</Managed></PropertyGroup>
                      <Choose>
                        <When Condition="'$(Managed)' == 'true'"><ItemGroup>
                          <PackageVersion Include="Chosen" Version="1.0.0" />
                        </ItemGroup></When>
                      </Choose>
                      <ItemGroup>
                        <PackageVersion Include="Element"><Version>2.0.0</Version></PackageVersion>
                        <PackageVersion Include="Bare" />
                        <PackageVersion Version="3.0.0" />
                        <Reference Include="Assembly" Version="4.0.0" />
                      </ItemGroup>
                    </Project>""",
                "App.csproj": _references("Chosen", "Element", "Bare", "Assembly"),
            },
        ) == {"Chosen": ["1.0.0"], "Element": ["2.0.0"], "Bare": [""], "Assembly": [""]}

    def test_one_version_for_each_target_framework(self, tmp_path):
        central = f"""
            <Project>
              <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'">
                {_central("Lib", "9.0.0")}{_central("Same", "1.0.0")}
              </ItemGroup>
              <ItemGroup Condition="'$(TargetFramework)' == 'net48'">
                {_central("Lib", "2.0.0")}{_central("Same", "1.0.0")}
              </ItemGroup>
            </Project>"""
        app = _references("Lib", "Same")
        assert _versions(tmp_path, {"Directory.Packages.props": central, "App.csproj": app}) == {
            "Lib": ["9.0.0", "2.0.0"],
            "Same": ["1.0.0"],
        }
        # A project for one framework takes the version for that one.
        single = app.replace(
            "<ItemGroup>",
            "<PropertyGroup><TargetFramework>net48</TargetFramework></PropertyGroup><ItemGroup>",
        )
        assert _versions(tmp_path, {"App.csproj": single}) == {"Lib": ["2.0.0"], "Same": ["1.0.0"]}

    def test_several_references_to_one_package(self, tmp_path):
        assert _rows(
            tmp_path,
            {
                "Directory.Packages.props": _items(_central("Lib", "1.0.0")),
                "App.csproj": _items(
                    '<PackageReference Include="Lib" />',
                    '<PackageReference Include="lib" />',
                    '<PackageReference Include="Lib" PrivateAssets="all" />',
                    '<PackageReference Include="Lib" VersionOverride="3.0.0" />',
                ),
            },
        ) == [
            ("Lib", "1.0.0", DependencyGroup.PROD, "App.csproj"),
            ("Lib", "3.0.0", DependencyGroup.PROD, "App.csproj"),
        ]


class TestWhichFileApplies:
    def test_nearest_file_above_the_project(self, tmp_path):
        versions = _rows(
            tmp_path,
            {
                "Directory.Packages.props": _items(_central("Lib", "1.0.0")),
                "src/Directory.Packages.props": _items(_central("Lib", "2.0.0")),
                "src/App/App.csproj": _references("Lib"),
                "test/App/App.csproj": _references("Lib"),
            },
        )
        assert [(version, source) for _, version, _, source in versions] == [
            ("2.0.0", "src/App/App.csproj"),
            ("1.0.0", "test/App/App.csproj"),
        ]

    def test_file_of_a_sibling_directory_does_not_apply(self, tmp_path):
        assert _versions(
            tmp_path,
            {
                "other/Directory.Packages.props": _items(_central("Lib", "1.0.0")),
                "src/App.csproj": _references("Lib"),
            },
        ) == {"Lib": [""]}

    def test_nested_file_that_imports_the_one_above(self, tmp_path):
        # The nested file takes all versions of the outer one and changes one.
        assert _versions(
            tmp_path,
            {
                "Directory.Packages.props": _items(
                    _central("Lib", "1.0.0"), _central("Other", "1.0.0")
                ),
                "src/Directory.Packages.props": """
                    <Project>
                      <Import Project="$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props,
                        $(MSBuildThisFileDirectory)..))" />
                      <ItemGroup>
                        <PackageVersion Update="lib" Version="2.0.0" />
                        <PackageVersion Update="Unknown" Version="3.0.0" />
                      </ItemGroup>
                    </Project>""",
                "src/App.csproj": _references("Lib", "Other", "Unknown"),
            },
        ) == {"Lib": ["2.0.0"], "Other": ["1.0.0"], "Unknown": [""]}

    @pytest.mark.parametrize("content", ["<not closed", '<!DOCTYPE a [<!ENTITY b "c">]><Project/>'])
    def test_file_that_cannot_be_parsed_is_a_gap(self, tmp_path, content):
        with collect_read_diagnostics() as diags:
            assert _versions(
                tmp_path,
                {"Directory.Packages.props": content, "App.csproj": _references("Lib")},
            ) == {"Lib": [""]}
        assert {(d.path, d.reason, d.is_gap) for d in diags} == {
            (tmp_path / "Directory.Packages.props", "is not valid XML; skipped", True)
        }

    def test_unreadable_file_is_a_gap(self, tmp_path, monkeypatch):
        _rows(
            tmp_path,
            {
                "Directory.Packages.props": _items(_central("Lib", "1.0.0")),
                "App.csproj": _references("Lib"),
            },
        )
        original = Path.open

        def explode(self, *args, **kwargs):
            if self.name == "Directory.Packages.props":
                raise OSError("denied")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", explode)
        with collect_read_diagnostics() as diags:
            assert _versions(tmp_path, {}) == {"Lib": [""]}
        assert {(d.path, d.is_gap) for d in diags} == {
            (tmp_path / "Directory.Packages.props", True)
        }

    def test_byte_order_mark(self, tmp_path):
        _write(tmp_path / "App.csproj", _references("Lib"))
        (tmp_path / "Directory.Packages.props").write_bytes(
            b"\xef\xbb\xbf" + _items(_central("Lib", "1.0.0")).encode()
        )
        assert _versions(tmp_path, {}) == {"Lib": ["1.0.0"]}


class TestGlobalPackageReferences:
    """Packages that every project under the file gets, as if each referenced them."""

    _SOURCE = "Directory.Packages.props"

    def test_one_dev_row_for_all_projects(self, tmp_path):
        assert _rows(
            tmp_path,
            {
                self._SOURCE: _items(
                    '<GlobalPackageReference Include="Analyzer" Version="1.0.0" />',
                    '<GlobalPackageReference Include="Linker"><Version>2.0.0</Version>'
                    "</GlobalPackageReference>",
                ),
                "A/A.csproj": _references(),
                "B/B.csproj": _references(),
            },
        ) == [
            ("Analyzer", "1.0.0", DependencyGroup.DEV, self._SOURCE),
            ("Linker", "2.0.0", DependencyGroup.DEV, self._SOURCE),
        ]

    def test_without_a_project_file_below(self, tmp_path):
        assert _rows(
            tmp_path,
            {self._SOURCE: _items('<GlobalPackageReference Include="Tool" Version="1.0.0" />')},
        ) == [("Tool", "1.0.0", DependencyGroup.DEV, self._SOURCE)]

    def test_in_an_imported_file(self, tmp_path):
        assert _rows(
            tmp_path,
            {
                self._SOURCE: '<Project><Import Project="eng/Global.props" /></Project>',
                "eng/Global.props": _items(
                    '<GlobalPackageReference Include="Tool" Version="1.0.0" />'
                ),
                "App.csproj": _references(),
            },
        ) == [("Tool", "1.0.0", DependencyGroup.DEV, self._SOURCE)]
