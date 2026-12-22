"""Tests for .NET ecosystem discovery (.csproj / .fsproj / .vbproj)."""

from __future__ import annotations

from pathlib import Path

import pytest

from licenseal.discovery import ProjectLicense, detect_project_license, discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.discovery.dotnet import (
    detect_project_license_csproj,
    discover_msbuild_dependencies,
)
from licenseal.discovery.dotnet._msbuild import local_name
from licenseal.discovery.dotnet.csproj import (
    _discover_workspace_local_project_ids,
    _is_dev_condition,
)
from licenseal.models import DependencyGroup, Ecosystem


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _read(tmp_path: Path, text: str) -> list[tuple[str, str, DependencyGroup]]:
    """``(name, version, group)`` of what a project file with this content declares."""
    _write(tmp_path / "App.csproj", text)
    deps, _ = discover_msbuild_dependencies(tmp_path)
    return [(d.name, d.version_constraint, d.group) for d in deps]


# ---------------------------------------------------------------------------
# local_name
# ---------------------------------------------------------------------------


class TestLocalName:
    def test_strips_msbuild_2003_namespace(self):
        namespace = "{http://schemas.microsoft.com/developer/msbuild/2003}"
        assert local_name(f"{namespace}PackageReference") == "packagereference"

    def test_name_without_a_namespace(self):
        # SDK-style projects have no XML namespace.
        assert local_name("PackageReference") == "packagereference"

    def test_unrelated_namespace_left_intact(self):
        # We only strip the canonical MSBuild 2003 namespace; an unrelated
        # namespace is not our concern.
        assert local_name("{http://example.com/foo}Bar") == "{http://example.com/foo}bar"


# ---------------------------------------------------------------------------
# _is_dev_condition
# ---------------------------------------------------------------------------


class TestIsDevCondition:
    def test_unrelated_condition_stays_prod(self):
        assert _is_dev_condition("'$(TargetFramework)' == 'net8.0'") is False

    def test_no_condition_stays_prod(self):
        assert _is_dev_condition("") is False

    @pytest.mark.parametrize(
        "cond",
        [
            "'$(Configuration)'=='Debug'",
            "  '$(configuration)' == 'DEBUG'  ",
            "'$(Configuration)' == 'Test'",
            "'$(IsTestProject)' == 'True'",
            "$(IsTestProject) == 'true'",
        ],
    )
    def test_whole_dev_condition_ignores_case_and_spacing(self, cond):
        assert _is_dev_condition(cond) is True

    @pytest.mark.parametrize(
        "cond",
        [
            # Restored in Release too, in either operand order.
            "'$(Configuration)' == 'Debug' Or '$(Configuration)' == 'Release'",
            "'$(Configuration)' == 'Release' Or '$(Configuration)' == 'Debug'",
            "'$(IsTestProject)' == 'true' Or '$(IsPackable)' == 'true'",
            # The negation of a dev comparison.
            "!('$(Configuration)' == 'Debug')",
            "'$(Configuration)' != 'Debug'",
            # A dev comparison narrowed by a second one is still not matched:
            # only the listed whole conditions are.
            "'$(Configuration)' == 'Debug' And '$(TargetFramework)' == 'net8.0'",
            "'$(Configuration)|$(Platform)' == 'Debug|AnyCPU'",
            "'$(Configuration)' == 'Debugging'",
        ],
    )
    def test_condition_that_only_contains_a_dev_comparison_stays_prod(self, cond):
        assert _is_dev_condition(cond) is False


# ---------------------------------------------------------------------------
# SDK-style project files
# ---------------------------------------------------------------------------


class TestSdkStyleProject:
    def test_simple_package_reference_attr_version(self, tmp_path):
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("Newtonsoft.Json", "13.0.1", DependencyGroup.PROD)]

    def test_nested_version_element(self, tmp_path):
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Serilog">
      <Version>3.1.1</Version>
    </PackageReference>
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("Serilog", "3.1.1", DependencyGroup.PROD)]

    @pytest.mark.parametrize("name", ["App.CSPROJ", "App.FsProj", "App.VBproj"])
    def test_extension_in_another_case(self, tmp_path, name):
        (tmp_path / name).write_text(
            '<Project><ItemGroup><PackageReference Include="Lib" Version="1.0.0" />'
            "</ItemGroup></Project>",
            encoding="utf-8",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.source) for d in deps] == [("Lib", "1.0.0", name)]

    def test_private_assets_all_classifies_as_dev(self, tmp_path):
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="xunit" Version="2.6.1" PrivateAssets="all" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("xunit", "2.6.1", DependencyGroup.DEV)]

    def test_project_reference_is_not_a_package(self, tmp_path):
        # A link to a project of the scanned tree is no dependency.
        (tmp_path / "Other").mkdir()
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <ProjectReference Include="Other\\Other.csproj" />
    <PackageReference Include="RealDep" Version="1.0" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("RealDep", "1.0", DependencyGroup.PROD)]

    def test_empty_include_skipped(self, tmp_path):
        # A PackageReference with no Include attribute is malformed; skip it
        # rather than crashing.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Version="1.0" />
    <PackageReference Include="ValidDep" Version="2.0" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("ValidDep", "2.0", DependencyGroup.PROD)]

    def test_no_version_leaves_constraint_empty(self, tmp_path):
        # Nothing gives the package a version: no Directory.Packages.props.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Microsoft.Extensions.Logging" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("Microsoft.Extensions.Logging", "", DependencyGroup.PROD)]

    def test_property_expansion_in_version_attribute(self, tmp_path):
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <NewtonsoftVersion>13.0.1</NewtonsoftVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="$(NewtonsoftVersion)" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("Newtonsoft.Json", "13.0.1", DependencyGroup.PROD)]

    def test_unresolved_property_left_literal(self, tmp_path):
        # When no file declares the property, the literal token is kept. The
        # resolver detects $( and UNKNOWNs it.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="ExternalProp" Version="$(NotDeclared)" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("ExternalProp", "$(NotDeclared)", DependencyGroup.PROD)]

    def test_unrecognized_root_child_ignored(self, tmp_path):
        # ``<Target>``, ``<Import>``, ``<UsingTask>`` etc. are valid MSBuild
        # elements that don't carry NuGet info; the parser must skip them
        # cleanly (loop falls through to the next child).
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <Target Name="BeforeBuild" />
  <Import Project="some.targets" />
  <ItemGroup>
    <PackageReference Include="OnlyOne" Version="1.0" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("OnlyOne", "1.0", DependencyGroup.PROD)]

    def test_unrecognized_itemgroup_child_ignored(self, tmp_path):
        # ItemGroup can carry many item types (Reference, Compile, Content,
        # EmbeddedResource, etc.) — only PackageReference and ProjectReference
        # are relevant; the rest must fall through silently.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <Reference Include="System.Web" />
    <Compile Include="Program.cs" />
    <Content Include="appsettings.json" />
    <PackageReference Include="OnlyOne" Version="1.0" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("OnlyOne", "1.0", DependencyGroup.PROD)]

    def test_empty_project_reference_include_skipped(self, tmp_path):
        # A ProjectReference with whitespace-only Include names no project.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <ProjectReference Include="   " />
    <ProjectReference Include="..\\Real\\Real.csproj" />
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("Real", "", DependencyGroup.PROD)]

    def test_package_reference_with_non_version_children_ignored(self, tmp_path):
        # A nested element that isn't <Version> (e.g. <ExcludeAssets>,
        # <IncludeAssets>) must not crash the version reader; the loop
        # continues past non-matching children.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="HasOtherChildren">
      <ExcludeAssets>runtime</ExcludeAssets>
      <PrivateAssets>none</PrivateAssets>
      <Version>2.0.0</Version>
    </PackageReference>
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("HasOtherChildren", "2.0.0", DependencyGroup.PROD)]

    def test_package_reference_with_empty_version_child_falls_through(self, tmp_path):
        # A <PackageReference><Version></Version></PackageReference> with an
        # empty Version child must not be treated as a hit; the for-loop
        # continues and the function returns the empty string.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="EmptyVersionChild">
      <Version></Version>
    </PackageReference>
  </ItemGroup>
</Project>"""
        assert _read(tmp_path, text) == [("EmptyVersionChild", "", DependencyGroup.PROD)]

    def test_private_assets_child_element_classifies_as_dev(self, tmp_path):
        # The element form is the same metadata as the attribute form. An
        # empty attribute does not hide the element, and any value other than
        # ``all`` stays PROD in either form.
        text = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="ElementAll" Version="1.0.0">
      <PrivateAssets>All</PrivateAssets>
    </PackageReference>
    <PackageReference Include="EmptyAttribute" Version="1.0.0" PrivateAssets="">
      <PrivateAssets>all</PrivateAssets>
    </PackageReference>
    <PackageReference Include="ElementPartial" Version="1.0.0">
      <PrivateAssets>analyzers;build</PrivateAssets>
    </PackageReference>
    <PackageReference Include="AttributeAll" Version="1.0.0" PrivateAssets="all" />
  </ItemGroup>
</Project>"""
        assert {name: group for name, _, group in _read(tmp_path, text)} == {
            "ElementAll": DependencyGroup.DEV,
            "EmptyAttribute": DependencyGroup.DEV,
            "ElementPartial": DependencyGroup.PROD,
            "AttributeAll": DependencyGroup.DEV,
        }


# ---------------------------------------------------------------------------
# <Choose> / <When> / <Otherwise>, item metadata and Condition — from disk
# ---------------------------------------------------------------------------


class TestChooseBranchesAndReferenceMetadata:
    def test_references_of_every_choose_branch_are_unioned(self, tmp_path):
        # Each branch's references are emitted, a nested <Choose> included,
        # with the project's properties and the per-reference DEV rules
        # applied as outside a <Choose>.
        (tmp_path / "Sibling").mkdir()
        _write(
            tmp_path / "App.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <Choose>
    <When Condition="'$(TargetFramework)' == 'net48'">
      <ItemGroup>
        <PackageReference Include="Legacy.Lib" Version="1.0.0" />
        <PackageReference Include="Token.Lib" Version="$(TokenVersion)" />
        <ProjectReference Include="Sibling\\Sibling.csproj" />
      </ItemGroup>
    </When>
    <When Condition="'$(TargetFramework)' == 'net6.0'">
      <Choose>
        <When Condition="'$(OS)' == 'Windows_NT'">
          <ItemGroup>
            <PackageReference Include="Nested.Lib" Version="2.0.0" />
          </ItemGroup>
        </When>
      </Choose>
    </When>
    <Otherwise>
      <ItemGroup>
        <PackageReference Include="Modern.Lib" Version="3.0.0" />
        <PackageReference Include="Tool.Lib" Version="4.0.0" PrivateAssets="all" />
      </ItemGroup>
    </Otherwise>
  </Choose>
  <PropertyGroup>
    <TokenVersion>5.0.0</TokenVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Plain.Lib" Version="6.0.0" />
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint, d.group, d.source) for d in deps] == [
            ("Legacy.Lib", "1.0.0", DependencyGroup.PROD, "App.csproj"),
            ("Token.Lib", "5.0.0", DependencyGroup.PROD, "App.csproj"),
            ("Nested.Lib", "2.0.0", DependencyGroup.PROD, "App.csproj"),
            ("Modern.Lib", "3.0.0", DependencyGroup.PROD, "App.csproj"),
            ("Tool.Lib", "4.0.0", DependencyGroup.DEV, "App.csproj"),
            ("Plain.Lib", "6.0.0", DependencyGroup.PROD, "App.csproj"),
        ]

    def test_property_set_in_every_branch_gives_one_version_for_each(self, tmp_path):
        # Which branch a build takes is unknown, so both values are possible
        # ones. Neither branch renames the project.
        _write(
            tmp_path / "App.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <Choose>
    <When Condition="'$(UseOld)' == 'true'">
      <PropertyGroup>
        <LibVersion>1.0.0</LibVersion>
        <PackageId>Renamed.In.Branch</PackageId>
      </PropertyGroup>
      <ItemGroup>
        <PackageReference Include="Branch.Lib" Version="$(LibVersion)" />
      </ItemGroup>
    </When>
    <Otherwise>
      <PropertyGroup>
        <LibVersion>2.0.0</LibVersion>
      </PropertyGroup>
    </Otherwise>
  </Choose>
  <ItemGroup>
    <PackageReference Include="Root.Lib" Version="$(LibVersion)" />
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [
            ("Branch.Lib", "1.0.0"),
            ("Branch.Lib", "2.0.0"),
            ("Root.Lib", "1.0.0"),
            ("Root.Lib", "2.0.0"),
        ]
        assert _discover_workspace_local_project_ids(tmp_path) == {"app"}

    def test_choose_nested_past_the_recursion_limit_is_read(self, tmp_path):
        depth = 5_000
        _write(
            tmp_path / "App.csproj",
            '<Project Sdk="Microsoft.NET.Sdk">'
            + "<Choose><When>" * depth
            + '<ItemGroup><PackageReference Include="Deep.Lib" Version="1.0.0" /></ItemGroup>'
            + "</When></Choose>" * depth
            + "</Project>",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [("Deep.Lib", "1.0.0")]

    def test_reference_restored_in_debug_or_release_is_production(self, tmp_path):
        # The Condition names Debug, but the reference is restored in Release
        # as well, so it ships. The whole-condition forms beside it are DEV.
        _write(
            tmp_path / "App.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Either.Lib" Version="1.0.0"
        Condition="'$(Configuration)' == 'Debug' Or '$(Configuration)' == 'Release'" />
    <PackageReference Include="Debug.Lib" Version="2.0.0"
        Condition="'$(Configuration)' == 'Debug'" />
    <PackageReference Include="Test.Lib" Version="3.0.0"
        Condition="'$(IsTestProject)' == 'true'" />
    <PackageReference Include="Element.Lib" Version="4.0.0">
      <PrivateAssets>all</PrivateAssets>
    </PackageReference>
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.group for d in deps} == {
            "Either.Lib": DependencyGroup.PROD,
            "Debug.Lib": DependencyGroup.DEV,
            "Test.Lib": DependencyGroup.DEV,
            "Element.Lib": DependencyGroup.DEV,
        }

    def test_item_group_condition_marks_its_references_dev(self, tmp_path):
        # A reference is included only when its group's Condition and its own
        # both hold. A Debug / Test / IsTestProject condition on the group
        # makes every reference in it DEV; a group restored in Release as well
        # leaves the decision to each reference.
        _write(
            tmp_path / "App.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup Condition="'$(IsTestProject)' == 'true'">
    <PackageReference Include="Group.Test" Version="1.0.0" />
    <PackageReference Include="Group.Test.Either" Version="1.1.0"
        Condition="'$(Configuration)' == 'Debug' Or '$(Configuration)' == 'Release'" />
  </ItemGroup>
  <ItemGroup Condition=" '$(CONFIGURATION)'=='debug' ">
    <PackageReference Include="Group.Debug" Version="2.0.0" />
  </ItemGroup>
  <ItemGroup Condition="'$(Configuration)' == 'Debug' Or '$(Configuration)' == 'Release'">
    <PackageReference Include="Group.Either" Version="3.0.0" />
    <PackageReference Include="Group.Either.Debug" Version="3.1.0"
        Condition="'$(Configuration)' == 'Debug'" />
  </ItemGroup>
  <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'">
    <PackageReference Include="Group.Framework" Version="4.0.0" />
  </ItemGroup>
  <ItemGroup Condition="">
    <PackageReference Include="Group.Empty" Version="5.0.0" />
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.group for d in deps} == {
            "Group.Test": DependencyGroup.DEV,
            "Group.Test.Either": DependencyGroup.DEV,
            "Group.Debug": DependencyGroup.DEV,
            "Group.Either": DependencyGroup.PROD,
            "Group.Either.Debug": DependencyGroup.DEV,
            "Group.Framework": DependencyGroup.PROD,
            "Group.Empty": DependencyGroup.PROD,
        }

    def test_item_group_condition_inside_a_choose_branch(self, tmp_path):
        # The <ItemGroup> condition is read inside a branch as outside one.
        # The <When> condition itself is not evaluated: a Debug-only branch
        # with an unconditioned group stays production.
        _write(
            tmp_path / "App.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <Choose>
    <When Condition="'$(Configuration)' == 'Debug'">
      <ItemGroup>
        <PackageReference Include="Branch.Plain" Version="1.0.0" />
      </ItemGroup>
      <ItemGroup Condition="'$(IsTestProject)' == 'true'">
        <PackageReference Include="Branch.Test" Version="2.0.0" />
      </ItemGroup>
    </When>
    <Otherwise>
      <ItemGroup Condition="'$(Configuration)' == 'Test'">
        <PackageReference Include="Otherwise.Test" Version="3.0.0" />
      </ItemGroup>
    </Otherwise>
  </Choose>
</Project>""",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.group for d in deps} == {
            "Branch.Plain": DependencyGroup.PROD,
            "Branch.Test": DependencyGroup.DEV,
            "Otherwise.Test": DependencyGroup.DEV,
        }

    def test_item_group_condition_in_a_legacy_namespace_project(self, tmp_path):
        _write(
            tmp_path / "Old.csproj",
            """<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup Condition="'$(Configuration)' == 'Debug'">
    <PackageReference Include="Legacy.Debug" Version="1.0.0" />
  </ItemGroup>
  <ItemGroup>
    <PackageReference Include="Legacy.Plain" Version="2.0.0" />
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.group for d in deps} == {
            "Legacy.Debug": DependencyGroup.DEV,
            "Legacy.Plain": DependencyGroup.PROD,
        }


# ---------------------------------------------------------------------------
# Robustness
# ---------------------------------------------------------------------------


class TestUnreadableProjectFile:
    @pytest.mark.parametrize(
        "text",
        [
            "<not closed",
            "",
            # defusedxml refuses entity expansion and external entities.
            """<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="&lol2;" Version="1.0" />
  </ItemGroup>
</Project>""",
            """<?xml version="1.0"?>
<!DOCTYPE Project [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="&xxe;" Version="1.0" />
  </ItemGroup>
</Project>""",
        ],
        ids=["malformed", "empty", "entity-expansion", "external-entity"],
    )
    def test_is_a_gap(self, tmp_path, text):
        with collect_read_diagnostics() as diags:
            assert _read(tmp_path, text) == []
        assert {(d.path, d.reason, d.is_gap) for d in diags} == {
            (tmp_path / "App.csproj", "is not valid XML; skipped", True)
        }


# ---------------------------------------------------------------------------
# discover_msbuild_dependencies
# ---------------------------------------------------------------------------


class TestDiscoverMsbuildDependencies:
    def test_single_csproj_emits_deps(self, tmp_path):
        _write(
            tmp_path / "MyApp.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Serilog" Version="3.1.1" />
  </ItemGroup>
</Project>""",
        )
        deps, filtered = discover_msbuild_dependencies(tmp_path)
        assert filtered == 0
        names = {d.name for d in deps}
        assert names == {"Newtonsoft.Json", "Serilog"}
        assert all(d.ecosystem == Ecosystem.DOTNET for d in deps)
        assert all(d.group == DependencyGroup.PROD for d in deps)

    def test_fsproj_and_vbproj_handled_by_same_parser(self, tmp_path):
        _write(
            tmp_path / "FApp.fsproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="FSharp.Core" Version="8.0.0" />
  </ItemGroup>
</Project>""",
        )
        _write(
            tmp_path / "VbApp.vbproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Microsoft.VisualBasic" Version="10.4.0" />
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_msbuild_dependencies(tmp_path)
        names = {d.name for d in deps}
        assert "FSharp.Core" in names
        assert "Microsoft.VisualBasic" in names

    def test_multi_project_workspace_dedup(self, tmp_path):
        # Two .csproj files referencing the same NuGet package surface as
        # one Dependency per source-manifest line (no dedup at this layer;
        # the aggregator does cross-format dedup).
        _write(
            tmp_path / "ProjA" / "ProjA.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Shared.Lib" Version="1.0.0" />
  </ItemGroup>
</Project>""",
        )
        _write(
            tmp_path / "ProjB" / "ProjB.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Shared.Lib" Version="1.0.0" />
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_msbuild_dependencies(tmp_path)
        # Two entries because two manifests declared it.
        shared = [d for d in deps if d.name == "Shared.Lib"]
        assert len(shared) == 2
        sources = {d.source for d in shared}
        assert sources == {"ProjA/ProjA.csproj", "ProjB/ProjB.csproj"}

    def test_workspace_local_project_id_collision_filtered(self, tmp_path):
        # Edge case: an in-tree project is named ``Shared.Lib`` AND another
        # project's .csproj declares ``<PackageReference Include="Shared.Lib"/>``
        # — should be filtered as workspace-local, not register-resolved.
        _write(
            tmp_path / "Shared.Lib" / "Shared.Lib.csproj",
            """<Project Sdk="Microsoft.NET.Sdk" />""",
        )
        _write(
            tmp_path / "Consumer" / "Consumer.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Shared.Lib" Version="1.0.0" />
  </ItemGroup>
</Project>""",
        )
        deps, filtered = discover_msbuild_dependencies(tmp_path)
        assert filtered == 1
        assert all(d.name != "Shared.Lib" for d in deps)

    def test_unreadable_csproj_skipped(self, tmp_path, monkeypatch):
        _write(tmp_path / "A.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
        original = Path.open

        def explode(self, *args, **kwargs):
            if self.name == "A.csproj":
                raise OSError("denied")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", explode)
        deps, _ = discover_msbuild_dependencies(tmp_path)
        assert deps == []

    def test_malformed_csproj_skipped_gracefully(self, tmp_path):
        _write(tmp_path / "A.csproj", "<not closed")
        deps, filtered = discover_msbuild_dependencies(tmp_path)
        assert deps == []
        assert filtered == 0

    def test_utf8_bom_tolerated(self, tmp_path):
        # Visual Studio has historically written .csproj with a UTF-8 BOM.
        path = tmp_path / "App.csproj"
        path.write_bytes(
            b'\xef\xbb\xbf<Project Sdk="Microsoft.NET.Sdk">'
            b"<ItemGroup>"
            b'<PackageReference Include="BomDep" Version="1.0" />'
            b"</ItemGroup>"
            b"</Project>"
        )
        deps, _ = discover_msbuild_dependencies(tmp_path)
        assert len(deps) == 1
        assert deps[0].name == "BomDep"

    def test_source_path_is_relative_posix(self, tmp_path):
        _write(
            tmp_path / "src" / "App" / "App.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Dep" Version="1.0" />
  </ItemGroup>
</Project>""",
        )
        deps, _ = discover_msbuild_dependencies(tmp_path)
        # Source must be POSIX-style relative path for cross-platform stability.
        assert deps[0].source == "src/App/App.csproj"


# ---------------------------------------------------------------------------
# _discover_workspace_local_project_ids
# ---------------------------------------------------------------------------


class TestDiscoverWorkspaceLocalProjectIds:
    def test_file_stem_used_as_default_project_id(self, tmp_path):
        _write(tmp_path / "MyLib.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
        ids = _discover_workspace_local_project_ids(tmp_path)
        # A NuGet id is the same id in any case: it comes back as its identity key.
        assert ids == {"mylib"}

    def test_packageid_overrides_file_stem(self, tmp_path):
        _write(
            tmp_path / "MyLib.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <PackageId>Custom.Name</PackageId>
  </PropertyGroup>
</Project>""",
        )
        ids = _discover_workspace_local_project_ids(tmp_path)
        assert ids == {"custom.name"}

    def test_malformed_file_skipped(self, tmp_path):
        _write(tmp_path / "Good.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
        _write(tmp_path / "Bad.csproj", "<not closed")
        ids = _discover_workspace_local_project_ids(tmp_path)
        assert ids == {"good"}

    def test_unreadable_file_skipped(self, tmp_path, monkeypatch):
        _write(tmp_path / "Good.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
        _write(tmp_path / "Bad.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
        original = Path.open

        def explode(self, *args, **kwargs):
            if self.name == "Bad.csproj":
                raise OSError("denied")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", explode)
        ids = _discover_workspace_local_project_ids(tmp_path)
        assert ids == {"good"}


# ---------------------------------------------------------------------------
# detect_project_license_csproj
# ---------------------------------------------------------------------------


class TestDetectProjectLicenseCsproj:
    @staticmethod
    def _project(*properties: str) -> str:
        body = "".join(f"    {line}\n" for line in properties)
        return f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
{body}  </PropertyGroup>
</Project>"""

    def test_modern_expression_returned_as_declared(self, tmp_path):
        _write(
            tmp_path / "Lib.csproj",
            self._project("<PackageLicenseExpression>MIT</PackageLicenseExpression>"),
        )
        assert detect_project_license_csproj(tmp_path / "Lib.csproj") == "MIT"
        assert detect_project_license(tmp_path) == ProjectLicense(
            license="MIT", source="Lib.csproj", declared=(("Lib.csproj", "MIT"),)
        )

    def test_legacy_url_mapped_via_known_pattern(self, tmp_path):
        # The probe returns the URL as declared; the license normalizer maps
        # the Apache 2.0 URL to its SPDX ID.
        url = "https://www.apache.org/licenses/LICENSE-2.0"
        _write(
            tmp_path / "Lib.csproj", self._project(f"<PackageLicenseUrl>{url}</PackageLicenseUrl>")
        )
        assert detect_project_license_csproj(tmp_path / "Lib.csproj") == url
        assert detect_project_license(tmp_path) == ProjectLicense(
            license="Apache-2.0", source="Lib.csproj", declared=(("Lib.csproj", url),)
        )

    def test_no_license_metadata_returns_empty(self, tmp_path):
        _write(tmp_path / "App.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
        assert detect_project_license_csproj(tmp_path / "App.csproj") == ""

    def test_malformed_csproj_skipped(self, tmp_path):
        _write(tmp_path / "Bad.csproj", "<not closed")
        _write(
            tmp_path / "Good.csproj",
            self._project("<PackageLicenseExpression>BSD-3-Clause</PackageLicenseExpression>"),
        )
        with collect_read_diagnostics() as diags:
            assert detect_project_license_csproj(tmp_path / "Bad.csproj") == ""
            detected = detect_project_license(tmp_path)
        assert (detected.license, detected.source) == ("BSD-3-Clause", "Good.csproj")
        assert {(d.path, d.reason, d.is_gap) for d in diags} == {
            (tmp_path / "Bad.csproj", "is not valid XML; skipped", True)
        }

    def test_unreadable_csproj_skipped(self, tmp_path, monkeypatch):
        _write(
            tmp_path / "Bad.csproj",
            self._project("<PackageLicenseExpression>MIT</PackageLicenseExpression>"),
        )
        _write(
            tmp_path / "Good.csproj",
            self._project("<PackageLicenseExpression>Apache-2.0</PackageLicenseExpression>"),
        )
        original = Path.open

        def explode(self, *args, **kwargs):
            if self.name == "Bad.csproj":
                raise OSError("denied")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", explode)
        # Bad.csproj cannot be read, so Good.csproj is the one that declares.
        assert detect_project_license_csproj(tmp_path / "Bad.csproj") == ""
        assert detect_project_license(tmp_path) == ProjectLicense(
            license="Apache-2.0", source="Good.csproj", declared=(("Good.csproj", "Apache-2.0"),)
        )

    def test_expression_that_is_not_a_license_is_not_recognised(self, tmp_path):
        # The declaration is kept for the warning; nothing is detected from it.
        _write(
            tmp_path / "Lib.csproj",
            self._project(
                "<PackageLicenseExpression>SomethingTotallyMadeUp</PackageLicenseExpression>"
            ),
        )
        assert detect_project_license(tmp_path) == ProjectLicense(
            declared=(("Lib.csproj", "SomethingTotallyMadeUp"),)
        )

    def test_expression_is_read_ahead_of_license_url(self, tmp_path):
        # A project file with both declares its license by the expression.
        _write(
            tmp_path / "Lib.csproj",
            self._project(
                "<PackageLicenseExpression>MIT</PackageLicenseExpression>",
                "<PackageLicenseUrl>https://www.apache.org/licenses/LICENSE-2.0</PackageLicenseUrl>",
            ),
        )
        assert detect_project_license_csproj(tmp_path / "Lib.csproj") == "MIT"

    def test_unmappable_license_url_is_not_recognised(self, tmp_path):
        # The first project file in the scanned directory declares a URL of
        # no canonical license page. It decides, and the project file after
        # it is reported as declaring something else.
        url = "https://invented-domain.example/license"
        _write(
            tmp_path / "First.csproj",
            self._project(f"<PackageLicenseUrl>{url}</PackageLicenseUrl>"),
        )
        _write(
            tmp_path / "Second.csproj",
            self._project("<PackageLicenseExpression>BSD-3-Clause</PackageLicenseExpression>"),
        )
        assert detect_project_license(tmp_path) == ProjectLicense(
            declared=(("First.csproj", url), ("Second.csproj", "BSD-3-Clause"))
        )

    @pytest.mark.parametrize(
        ("url", "shown"),
        [
            ("https://not-unlicense.org/commercial", "https://not-unlicense.org/commercial"),
            # The user-info of a URL can be a password, and is not shown.
            ("https://unlicense.org@evil.example/terms", "https://evil.example/terms"),
            (
                "https://example.org/apache.org/licenses/LICENSE-2.0",
                "https://example.org/apache.org/licenses/LICENSE-2.0",
            ),
            (
                "https://example.org/spdx.org/licenses/MIT",
                "https://example.org/spdx.org/licenses/MIT",
            ),
        ],
    )
    def test_license_url_naming_a_canonical_host_elsewhere_is_not_mapped(
        self, tmp_path, url, shown
    ):
        # The project's own ``PackageLicenseUrl`` only mentions a canonical
        # license host — in a lookalike domain, the user-info, or another
        # site's path. No project license is detected from it.
        _write(
            tmp_path / "Lib.csproj", self._project(f"<PackageLicenseUrl>{url}</PackageLicenseUrl>")
        )
        assert detect_project_license(tmp_path) == ProjectLicense(declared=(("Lib.csproj", shown),))
