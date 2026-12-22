"""Tests for ``Directory.Build.props`` / ``.targets`` discovery."""

from __future__ import annotations

from pathlib import Path

import pytest

from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.dotnet import discover_msbuild_dependencies
from licenseal.models import DependencyGroup, Ecosystem
from tests._helpers import _NON_RELATIVE_PATH_VALUES, _record_path_io


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _properties(**values: str) -> str:
    """A ``<PropertyGroup>`` that sets ``values``."""
    body = "".join(f"<{name}>{value}</{name}>" for name, value in values.items())
    return f"<PropertyGroup>{body}</PropertyGroup>"


def _seen(directory: Path, *names: str, root: Path | None = None) -> dict[str, str]:
    """The values that a project file in ``directory`` sees for the properties ``names``.

    A property that no file sets is left as ``$(Name)``. ``root`` is the
    scanned directory, ``directory`` itself when not given.
    """
    references = "".join(
        f'<PackageReference Include="{name}" Version="$({name})" />' for name in names
    )
    _write(directory / "Seen.csproj", f"<Project><ItemGroup>{references}</ItemGroup></Project>")
    deps, _ = discover_msbuild_dependencies(root or directory)
    return {d.name: d.version_constraint for d in deps if d.source.endswith("Seen.csproj")}


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------


class TestProperties:
    def test_properties_of_the_props_file(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            f"<Project>{_properties(FirstVersion='13.0.1', SecondVersion='3.1.1')}</Project>",
        )
        assert _seen(tmp_path, "FirstVersion", "SecondVersion") == {
            "FirstVersion": "13.0.1",
            "SecondVersion": "3.1.1",
        }

    def test_last_definition_wins(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            f"<Project>{_properties(X='first', Y='only-in-first')}"
            f"{_properties(X='second', Z='only-in-second')}</Project>",
        )
        assert _seen(tmp_path, "X", "Y", "Z") == {
            "X": "second",
            "Y": "only-in-first",
            "Z": "only-in-second",
        }

    def test_empty_definition_empties_the_property(self, tmp_path):
        # As in a build: what comes before the empty definition is gone.
        _write(
            tmp_path / "Directory.Build.props",
            f"<Project>{_properties(X='1.0.0', Y='1.0.0')}{_properties(X='', Y='  ')}</Project>",
        )
        assert _seen(tmp_path, "X", "Y") == {"X": "", "Y": ""}

    def test_item_group_and_other_elements_set_nothing(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            '<Project><ItemGroup><X Include="1" /></ItemGroup><Target Name="T">'
            f"{_properties(X='1')}</Target>{_properties(Y='2')}</Project>",
        )
        assert _seen(tmp_path, "X", "Y") == {"X": "$(X)", "Y": "2"}

    def test_msbuild_namespace(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
            f"{_properties(X='1')}</Project>",
        )
        assert _seen(tmp_path, "X") == {"X": "1"}

    def test_targets_file_is_read_after_the_project(self, tmp_path):
        # MSBuild imports it behind the project file, so its definitions
        # replace those of the project and of Directory.Build.props.
        _write(
            tmp_path / "Directory.Build.props",
            f"<Project>{_properties(Shared='from-props', OnlyInProps='props')}</Project>",
        )
        _write(
            tmp_path / "Directory.Build.targets",
            f"<Project>{_properties(Shared='from-targets', OnlyInTargets='targets')}</Project>",
        )
        assert _seen(tmp_path, "Shared", "OnlyInProps", "OnlyInTargets") == {
            "Shared": "from-targets",
            "OnlyInProps": "props",
            "OnlyInTargets": "targets",
        }

    def test_only_the_nearest_file_applies(self, tmp_path):
        # MSBuild stops at the first Directory.Build.props above the project.
        # One further up counts only when that one imports it.
        _write(
            tmp_path / "Directory.Build.props",
            f"<Project>{_properties(X='root', OnlyAtRoot='root')}</Project>",
        )
        _write(
            tmp_path / "src" / "Directory.Build.props", f"<Project>{_properties(X='src')}</Project>"
        )
        assert _seen(tmp_path / "src" / "App", "X", "OnlyAtRoot", root=tmp_path) == {
            "X": "src",
            "OnlyAtRoot": "$(OnlyAtRoot)",
        }
        assert _seen(tmp_path / "test" / "App", "X", "OnlyAtRoot", root=tmp_path) == {
            "X": "root",
            "OnlyAtRoot": "root",
        }

    def test_file_of_a_sibling_directory_does_not_apply(self, tmp_path):
        _write(
            tmp_path / "other" / "Directory.Build.props", f"<Project>{_properties(X='1')}</Project>"
        )
        assert _seen(tmp_path / "src", "X", root=tmp_path) == {"X": "$(X)"}

    @pytest.mark.parametrize(
        "content",
        [
            "<not closed",
            '<!DOCTYPE a [<!ENTITY b "c"><!ENTITY d "&b;&b;">]><Project><PropertyGroup>'
            "<X>&d;</X></PropertyGroup></Project>",
            '<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><Project><PropertyGroup>'
            "<X>&b;</X></PropertyGroup></Project>",
        ],
        ids=["malformed", "entity-expansion", "external-entity"],
    )
    def test_file_that_cannot_be_parsed_is_a_gap(self, tmp_path, content):
        _write(tmp_path / "Directory.Build.props", content)
        _write(
            tmp_path / "good" / "Directory.Build.props", f"<Project>{_properties(X='1')}</Project>"
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "X") == {"X": "$(X)"}
            assert _seen(tmp_path / "good", "X", root=tmp_path) == {"X": "1"}
        assert {(d.path, d.reason, d.is_gap) for d in diags} == {
            (tmp_path / "Directory.Build.props", "is not valid XML; skipped", True)
        }


def _dotnet_rows(project: Path) -> list[tuple[str, str, DependencyGroup, str]]:
    """``(name, version, group, source)`` of every .NET dep discovery finds on disk."""
    deps, _ = discover_all_dependencies(project)
    return [
        (d.name, d.version_constraint, d.group, d.source)
        for d in deps
        if d.ecosystem == Ecosystem.DOTNET
    ]


def _project(*references: str) -> str:
    return (
        '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
        + "".join(f"    {reference}\n" for reference in references)
        + "  </ItemGroup>\n</Project>\n"
    )


class TestDirectoryBuildPackageReferences:
    """``<PackageReference>`` items declared in ``Directory.Build.props`` /
    ``.targets`` are direct dependencies, read from files on disk through the
    aggregator, with versions stitched like a project file's references.
    """

    def test_references_in_props_and_targets_are_direct_dependencies(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            _project(
                '<PackageReference Include="Shared.Lib" Version="1.0.0" />',
                '<PackageReference Include="Shared.Tool" Version="2.0.0" PrivateAssets="all" />',
            ),
        )
        _write(
            tmp_path / "Directory.Build.targets",
            _project(
                '<PackageReference Include="Late.Lib" Version="3.0.0" />',
                '<PackageReference Include="Late.Tool"><Version>4.0.0</Version>'
                "<PrivateAssets>all</PrivateAssets></PackageReference>",
            ),
        )
        _write(
            tmp_path / "src" / "App" / "App.csproj",
            _project('<PackageReference Include="Own.Lib" Version="5.0.0" />'),
        )
        assert _dotnet_rows(tmp_path) == [
            ("Own.Lib", "5.0.0", DependencyGroup.PROD, "src/App/App.csproj"),
            ("Shared.Lib", "1.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Shared.Tool", "2.0.0", DependencyGroup.DEV, "Directory.Build.props"),
            ("Late.Lib", "3.0.0", DependencyGroup.PROD, "Directory.Build.targets"),
            ("Late.Tool", "4.0.0", DependencyGroup.DEV, "Directory.Build.targets"),
        ]

    def test_reference_is_emitted_without_a_project_file_beneath(self, tmp_path):
        # The projects the file applies to can be of a kind discovery does
        # not read; the reference is reported either way.
        _write(
            tmp_path / "native" / "Directory.Build.props",
            _project('<PackageReference Include="Shared.Lib" Version="1.0.0" />'),
        )
        assert _dotnet_rows(tmp_path) == [
            ("Shared.Lib", "1.0.0", DependencyGroup.PROD, "native/Directory.Build.props")
        ]

    def test_cpm_versions_and_property_tokens_are_stitched(self, tmp_path):
        # Versionless references take the Central Package Management version;
        # $(Property) tokens expand from the file itself, from the other
        # Directory.Build file beside it, from a file it imports, and from an
        # ancestor's Directory.Build.props.
        _write(
            tmp_path / "Directory.Packages.props",
            _project(
                '<PackageVersion Include="Cpm.Lib" Version="1.0.0" />',
                '<PackageVersion Include="Cpm.Nested" Version="1.5.0" />',
            ),
        )
        _write(
            tmp_path / "eng" / "Versions.props",
            "<Project><PropertyGroup><ImportedVersion>2.0.0</ImportedVersion>"
            "</PropertyGroup></Project>",
        )
        _write(
            tmp_path / "Directory.Build.props",
            """<Project>
  <Import Project="eng\\Versions.props" />
  <PropertyGroup>
    <OwnVersion>3.0.0</OwnVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Cpm.Lib" />
    <PackageReference Include="Own.Lib" Version="$(OwnVersion)" />
    <PackageReference Include="Imported.Lib" Version="$(ImportedVersion)" />
    <PackageReference Include="Sibling.Lib" Version="$(TargetsVersion)" />
    <PackageReference Include="Missing.Lib" Version="$(NotDeclared)" />
    <PackageReference Include="Unmanaged.Lib" />
  </ItemGroup>
</Project>""",
        )
        _write(
            tmp_path / "Directory.Build.targets",
            "<Project><PropertyGroup><TargetsVersion>4.0.0</TargetsVersion>"
            "</PropertyGroup></Project>",
        )
        _write(
            tmp_path / "src" / "Directory.Build.targets",
            _project(
                '<PackageReference Include="Cpm.Nested" />',
                '<PackageReference Include="Ancestor.Lib" Version="$(OwnVersion)" />',
            ),
        )
        assert _dotnet_rows(tmp_path) == [
            ("Cpm.Lib", "1.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Own.Lib", "3.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Imported.Lib", "2.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Sibling.Lib", "4.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Missing.Lib", "$(NotDeclared)", DependencyGroup.PROD, "Directory.Build.props"),
            ("Unmanaged.Lib", "", DependencyGroup.PROD, "Directory.Build.props"),
            ("Cpm.Nested", "1.5.0", DependencyGroup.PROD, "src/Directory.Build.targets"),
            ("Ancestor.Lib", "3.0.0", DependencyGroup.PROD, "src/Directory.Build.targets"),
        ]

    def test_references_in_imported_files_are_emitted(self, tmp_path):
        # A Directory.Build file's <Import> chain is part of it: references
        # in the imported files are reported under the importing
        # Directory.Build file, with that file's property scope.
        _write(
            tmp_path / "eng" / "Analyzers.props",
            _project(
                '<PackageReference Include="Nested.Analyzer" Version="1.0.0" PrivateAssets="all" />'
            ),
        )
        _write(
            tmp_path / "eng" / "Packages.props",
            """<Project>
  <Import Project="Analyzers.props" />
  <ItemGroup>
    <PackageReference Include="Imported.Lib" Version="$(ImportedVersion)" />
  </ItemGroup>
</Project>""",
        )
        _write(
            tmp_path / "Directory.Build.props",
            """<Project>
  <Import Project="eng/Packages.props" />
  <PropertyGroup>
    <ImportedVersion>2.0.0</ImportedVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Own.Lib" Version="3.0.0" />
  </ItemGroup>
</Project>""",
        )
        assert _dotnet_rows(tmp_path) == [
            ("Nested.Analyzer", "1.0.0", DependencyGroup.DEV, "Directory.Build.props"),
            ("Imported.Lib", "2.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Own.Lib", "3.0.0", DependencyGroup.PROD, "Directory.Build.props"),
        ]

    def test_choose_branches_in_a_build_file_are_unioned(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.targets",
            """<Project>
  <Choose>
    <When Condition="'$(TargetFrameworkIdentifier)' == '.NETFramework'">
      <ItemGroup>
        <PackageReference Include="Framework.Lib" Version="1.0.0" />
      </ItemGroup>
    </When>
    <Otherwise>
      <ItemGroup>
        <PackageReference Include="Core.Lib" Version="2.0.0" />
      </ItemGroup>
    </Otherwise>
  </Choose>
</Project>""",
        )
        assert _dotnet_rows(tmp_path) == [
            ("Framework.Lib", "1.0.0", DependencyGroup.PROD, "Directory.Build.targets"),
            ("Core.Lib", "2.0.0", DependencyGroup.PROD, "Directory.Build.targets"),
        ]

    def test_item_group_condition_marks_build_file_references_dev(self, tmp_path):
        # Test packages shared through a conditioned <ItemGroup>: in the
        # Directory.Build file itself, in a file it imports, and in a
        # <Choose> branch. A group that is also restored in Release is
        # production.
        _write(
            tmp_path / "eng" / "Tests.props",
            """<Project>
  <ItemGroup Condition="'$(Configuration)' == 'Debug'">
    <PackageReference Include="Imported.Debug" Version="1.0.0" />
  </ItemGroup>
  <ItemGroup>
    <PackageReference Include="Imported.Lib" Version="2.0.0" />
  </ItemGroup>
</Project>""",
        )
        _write(
            tmp_path / "Directory.Build.props",
            """<Project>
  <Import Project="eng/Tests.props" />
  <ItemGroup Condition="'$(IsTestProject)' == 'true'">
    <PackageReference Include="Test.Framework" Version="3.0.0" />
    <PackageReference Include="Test.Runner" Version="4.0.0" />
  </ItemGroup>
  <ItemGroup Condition="'$(IsTestProject)' == 'true' Or '$(IsPackable)' == 'true'">
    <PackageReference Include="Either.Lib" Version="5.0.0" />
  </ItemGroup>
  <Choose>
    <When Condition="'$(TargetFramework)' == 'net48'">
      <ItemGroup Condition="$(IsTestProject) == 'true'">
        <PackageReference Include="Branch.Test" Version="6.0.0" />
      </ItemGroup>
    </When>
  </Choose>
</Project>""",
        )
        assert _dotnet_rows(tmp_path) == [
            ("Imported.Debug", "1.0.0", DependencyGroup.DEV, "Directory.Build.props"),
            ("Imported.Lib", "2.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Test.Framework", "3.0.0", DependencyGroup.DEV, "Directory.Build.props"),
            ("Test.Runner", "4.0.0", DependencyGroup.DEV, "Directory.Build.props"),
            ("Either.Lib", "5.0.0", DependencyGroup.PROD, "Directory.Build.props"),
            ("Branch.Test", "6.0.0", DependencyGroup.DEV, "Directory.Build.props"),
        ]

    def test_production_reference_wins_over_a_dev_one_for_the_same_package(self, tmp_path):
        # Dev in the Directory.Build file and production in a project, and
        # the other way round: either way the package ships.
        _write(
            tmp_path / "Directory.Build.props",
            _project(
                '<PackageReference Include="Dev.Above" Version="1.0.0" PrivateAssets="all" />',
                '<PackageReference Include="Prod.Above" Version="2.0.0" />',
            ),
        )
        _write(
            tmp_path / "App.csproj",
            _project(
                '<PackageReference Include="Dev.Above" Version="1.0.0" />',
                '<PackageReference Include="Prod.Above" Version="2.0.0" PrivateAssets="all" />',
            ),
        )
        assert _dotnet_rows(tmp_path) == [
            ("Dev.Above", "1.0.0", DependencyGroup.PROD, "App.csproj"),
            ("Prod.Above", "2.0.0", DependencyGroup.PROD, "Directory.Build.props"),
        ]

    def test_reference_named_like_an_in_tree_project_is_filtered(self, tmp_path):
        _write(tmp_path / "Local.Lib" / "Local.Lib.csproj", '<Project Sdk="Microsoft.NET.Sdk" />')
        _write(
            tmp_path / "Directory.Build.props",
            _project(
                '<PackageReference Include="Local.Lib" Version="1.0.0" />',
                '<PackageReference Include="Published.Lib" Version="2.0.0" />',
            ),
        )
        deps, counts = discover_all_dependencies(tmp_path)
        assert [d.name for d in deps] == ["Published.Lib"]
        assert counts["dotnet"] == 1

    def test_unreadable_build_file_is_a_gap_and_the_rest_is_read(self, tmp_path, monkeypatch):
        _write(
            tmp_path / "Directory.Build.props",
            _project('<PackageReference Include="Hidden.Lib" Version="1.0.0" />'),
        )
        _write(
            tmp_path / "Directory.Build.targets",
            _project('<PackageReference Include="Read.Lib" Version="2.0.0" />'),
        )
        original = Path.open

        def explode(self, *args, **kwargs):
            if self.name == "Directory.Build.props":
                raise OSError("denied")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", explode)
        with collect_read_diagnostics() as diags:
            rows = _dotnet_rows(tmp_path)
        assert rows == [("Read.Lib", "2.0.0", DependencyGroup.PROD, "Directory.Build.targets")]
        assert {(d.path, d.is_gap) for d in diags} == {(tmp_path / "Directory.Build.props", True)}

    def test_malformed_build_file_and_malformed_import_are_gaps(self, tmp_path):
        _write(tmp_path / "Directory.Build.targets", "<Project><ItemGroup>")
        _write(tmp_path / "eng" / "Broken.props", "<Project><broken")
        _write(
            tmp_path / "Directory.Build.props",
            """<Project>
  <Import Project="eng/Broken.props" />
  <ItemGroup>
    <PackageReference Include="Own.Lib" Version="1.0.0" />
  </ItemGroup>
</Project>""",
        )
        with collect_read_diagnostics() as diags:
            rows = _dotnet_rows(tmp_path)
        assert rows == [("Own.Lib", "1.0.0", DependencyGroup.PROD, "Directory.Build.props")]
        assert {(d.path, d.reason) for d in diags if d.is_gap} == {
            (tmp_path / "Directory.Build.targets", "is not valid XML; skipped"),
            ((tmp_path / "eng" / "Broken.props").resolve(), "is not valid XML; skipped"),
        }


class TestImports:
    """The ``<Import>`` elements of ``Directory.Build`` files."""

    def test_sibling_file(self, tmp_path):
        _write(tmp_path / "Versions.props", f"<Project>{_properties(FromImport='1')}</Project>")
        _write(
            tmp_path / "Directory.Build.props",
            f'<Project><Import Project="Versions.props" />{_properties(Own="2")}</Project>',
        )
        assert _seen(tmp_path, "FromImport", "Own") == {"FromImport": "1", "Own": "2"}

    def test_definition_that_comes_later_wins(self, tmp_path):
        # An imported file counts where its <Import> stands.
        _write(tmp_path / "Versions.props", f"<Project>{_properties(X='imported')}</Project>")
        imported = '<Import Project="Versions.props" />'
        own = _properties(X="own")
        _write(tmp_path / "a" / "Directory.Build.props", f"<Project>{own}</Project>")
        _write(tmp_path / "a" / "Versions.props", f"<Project>{_properties(X='imported')}</Project>")
        _write(tmp_path / "a" / "Directory.Build.props", f"<Project>{imported}{own}</Project>")
        assert _seen(tmp_path / "a", "X") == {"X": "own"}
        _write(tmp_path / "a" / "Directory.Build.props", f"<Project>{own}{imported}</Project>")
        assert _seen(tmp_path / "a", "X") == {"X": "imported"}

    def test_windows_separators(self, tmp_path):
        _write(tmp_path / "build" / "Common.props", f"<Project>{_properties(X='1')}</Project>")
        _write(
            tmp_path / "Directory.Build.props",
            r'<Project><Import Project="build\Common.props" /></Project>',
        )
        assert _seen(tmp_path, "X") == {"X": "1"}

    def test_chain_of_imports_is_followed_to_its_end(self, tmp_path):
        for step in range(30):
            _write(
                tmp_path / f"P{step}.props",
                f'<Project><Import Project="P{step + 1}.props" Condition="Exists(\'x\')" />'
                f"{_properties(**{f'From{step}': str(step)})}</Project>",
            )
        _write(
            tmp_path / "Directory.Build.props", '<Project><Import Project="P0.props" /></Project>'
        )
        assert _seen(tmp_path, "From0", "From29") == {"From0": "0", "From29": "29"}

    def test_circle_of_imports_ends(self, tmp_path):
        _write(
            tmp_path / "A.props",
            f'<Project><Import Project="B.props" />{_properties(FromA="a")}</Project>',
        )
        _write(
            tmp_path / "B.props",
            '<Project><Import Project="A.props" /><Import Project="Directory.Build.props" />'
            f"{_properties(FromB='b')}</Project>",
        )
        _write(
            tmp_path / "Directory.Build.props", '<Project><Import Project="A.props" /></Project>'
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "FromA", "FromB") == {"FromA": "a", "FromB": "b"}
        assert diags == []

    def test_import_without_a_path_is_skipped(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            f'<Project><Import Project="" /><Import />{_properties(Own="1")}</Project>',
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "Own") == {"Own": "1"}
        assert diags == []

    def test_file_that_is_not_there_is_a_gap(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            f'<Project><Import Project="Missing.props" />{_properties(Own="1")}</Project>',
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "Own") == {"Own": "1"}
        assert {(d.path, d.reason, d.is_gap) for d in diags} == {
            (
                tmp_path / "Directory.Build.props",
                "references 'Missing.props', which is not there; not followed",
                True,
            )
        }

    @pytest.mark.parametrize(
        "imported",
        [
            """<Import Project="Missing.props" Condition="Exists('Missing.props')" />""",
            """<Import Project="Missing.props"
                 Condition="'$(X)' != '' And exists('Missing.props')" />""",
            """<ImportGroup Condition="Exists('Missing.props')">
                 <Import Project="Missing.props" /></ImportGroup>""",
        ],
        ids=["import", "part-of-a-condition", "group"],
    )
    def test_optional_file_that_is_not_there_is_no_gap(self, tmp_path, imported):
        _write(
            tmp_path / "Directory.Build.props",
            f"<Project>{imported}{_properties(Own='1')}</Project>",
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "Own") == {"Own": "1"}
        assert diags == []

    def test_malformed_imported_file_is_a_gap(self, tmp_path):
        _write(tmp_path / "Bad.props", "<not closed")
        _write(
            tmp_path / "Directory.Build.props",
            f'<Project><Import Project="Bad.props" />{_properties(Own="1")}</Project>',
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "Own") == {"Own": "1"}
        assert [(d.path, d.reason) for d in diags] == [
            (tmp_path / "Bad.props", "is not valid XML; skipped")
        ]

    def test_unreadable_imported_file_is_a_gap(self, tmp_path, monkeypatch):
        _write(tmp_path / "Sibling.props", f"<Project>{_properties(X='1')}</Project>")
        _write(
            tmp_path / "Directory.Build.props",
            f'<Project><Import Project="Sibling.props" />{_properties(Own="1")}</Project>',
        )
        original = Path.open

        def explode(self, *args, **kwargs):
            if self.name == "Sibling.props":
                raise OSError("denied")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", explode)
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "X", "Own") == {"X": "$(X)", "Own": "1"}
        assert [(d.path, d.is_gap) for d in diags] == [(tmp_path / "Sibling.props", True)]


class TestImportPathConfinement:
    """An ``<Import Project>`` value is followed only when it is a relative
    path. A rooted, drive-qualified, UNC or device value is rejected before
    any filesystem call and recorded as a gap on the importing file.
    """

    _VERSIONS = f"<Project>{_properties(LibVersion='3.1.1')}</Project>"

    @pytest.mark.parametrize("value", _NON_RELATIVE_PATH_VALUES)
    @pytest.mark.parametrize("through_a_property", [False, True])
    def test_non_relative_import_never_reaches_filesystem(
        self, tmp_path, monkeypatch, value, through_a_property
    ):
        _write(tmp_path / "Versions.props", self._VERSIONS)
        manifest = tmp_path / "Directory.Build.props"
        written = "$(Shared)" if through_a_property else value
        _write(
            manifest,
            f"<Project>{_properties(Shared=value)}"
            f'<Import Project="{written}" /><Import Project="Versions.props" /></Project>',
        )
        calls = _record_path_io(monkeypatch, "example.invalid")
        with collect_read_diagnostics() as diags:
            seen = _seen(tmp_path, "LibVersion")

        assert [call for call in calls if "example.invalid" in call[1]] == []
        # The recorder is live: the relative import beside it was looked for
        # and read.
        followed = {method for method, path in calls if Path(path).name == "Versions.props"}
        assert {"stat", "open"} <= followed
        assert seen == {"LibVersion": "3.1.1"}

        gaps = {(d.path, d.reason) for d in diags if d.is_gap}
        assert gaps == {
            (manifest, f"references {value!r}, which is not a relative path; not followed")
        }

    def test_rejected_import_in_imported_file_names_that_file(self, tmp_path, monkeypatch):
        # The gap points at the file that carried the value, which is the
        # imported file here, not the top-level one.
        imported = tmp_path / "build" / "Common.props"
        _write(
            imported,
            r'<Project><Import Project="\\example.invalid\share\external.props" />'
            f"{_properties(X='1')}</Project>",
        )
        _write(
            tmp_path / "Directory.Build.props",
            r'<Project><Import Project="build\Common.props" /></Project>',
        )
        calls = _record_path_io(monkeypatch, "example.invalid")
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path, "X") == {"X": "1"}

        assert [call for call in calls if "example.invalid" in call[1]] == []
        assert [d.path for d in diags if d.is_gap] == [imported]

    def test_import_out_of_the_scanned_directory(self, tmp_path):
        # ``..`` stays a relative reference: a props file shared from above
        # the scanned directory is read, with no gap.
        _write(tmp_path / "shared" / "Versions.props", self._VERSIONS)
        _write(
            tmp_path / "src" / "Directory.Build.props",
            r'<Project><Import Project="..\shared\Versions.props" /></Project>',
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path / "src", "LibVersion") == {"LibVersion": "3.1.1"}
        assert diags == []

    def test_rejected_import_leaves_version_token_unexpanded(self, tmp_path):
        # The property the rejected import would have supplied is not
        # invented, and the gap is recorded.
        _write(
            tmp_path / "Directory.Build.props",
            r'<Project><Import Project="\\example.invalid\share\external.props" /></Project>',
        )
        with collect_read_diagnostics() as diags:
            assert _seen(tmp_path / "src", "LibVersion", root=tmp_path) == {
                "LibVersion": "$(LibVersion)"
            }
        assert {d.path for d in diags if d.is_gap} == {tmp_path / "Directory.Build.props"}
