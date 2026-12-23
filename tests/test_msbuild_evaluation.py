"""How MSBuild files are evaluated: which definition of a property or a version
counts, which imports are followed, and what stays open.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.models import DependencyGroup
from tests._helpers import _link, _record_path_io, _write

_REFERENCE = '<PackageReference Include="Lib" Version="$(LibVersion)" />'
_VERSIONLESS_REF = "<PackageReference Include='Lib' />"
_VERSIONLESS = f"<Project><ItemGroup>{_VERSIONLESS_REF}</ItemGroup></Project>"
_VERSION_NINE = "<Project><PropertyGroup><LibVersion>9.0.0</LibVersion></PropertyGroup></Project>"


def _scan(root: Path, files: dict[str, str]) -> tuple[list[tuple[str, str, str]], set[str]]:
    """``(name, version, source)`` of the rows for ``files``, and the reasons of the gaps."""
    for name, text in files.items():
        _write(root / name, text)
    with collect_read_diagnostics() as diags:
        deps, _ = discover_all_dependencies(root)
    return (
        [(d.name, d.version_constraint, d.source) for d in deps],
        {f"{d.path.relative_to(root).as_posix()} {d.reason}" for d in diags if d.is_gap},
    )


def _versions(root: Path, files: dict[str, str]) -> list[str]:
    """The versions of the package ``Lib``, of a scan without a gap."""
    rows, gaps = _scan(root, files)
    assert gaps == set()
    return [version for name, version, _ in rows if name == "Lib"]


def _app(body: str = "", *, reference: str = _REFERENCE) -> str:
    """A project file that references ``Lib``, with ``body`` ahead of the reference."""
    return f'<Project Sdk="Microsoft.NET.Sdk">{body}<ItemGroup>{reference}</ItemGroup></Project>'


def _condition(condition: str, version: str) -> str:
    return (
        f'<PropertyGroup><LibVersion Condition="{condition}">{version}</LibVersion></PropertyGroup>'
    )


class TestOrderOfDefinitions:
    """Every property is evaluated before any item, over all files in the order a
    build imports them: Directory.Build.props, Directory.Packages.props, the
    project file, Directory.Build.targets.
    """

    def test_property_set_behind_the_reference(self, tmp_path):
        assert _versions(
            tmp_path,
            {
                "Directory.Build.props": _VERSION_NINE.replace("9.0.0", "2.0.0"),
                "App/App.csproj": f"""
                    <Project>
                      <ItemGroup>{_REFERENCE}</ItemGroup>
                      <PropertyGroup><LibVersion>9.0.0</LibVersion></PropertyGroup>
                    </Project>""",
            },
        ) == ["9.0.0"]

    def test_later_file_wins(self, tmp_path):
        files = {
            "App/App.csproj": _VERSIONLESS,
            "Directory.Packages.props": """
                <Project><ItemGroup>
                  <PackageVersion Include="Lib" Version="$(LibVersion)" />
                </ItemGroup></Project>""",
        }
        assert _versions(tmp_path, files) == ["$(LibVersion)"]
        order = (
            ("Directory.Build.props", "1.0.0"),
            ("Directory.Packages.props", "2.0.0"),
            ("App/App.csproj", "3.0.0"),
            ("Directory.Build.targets", "4.0.0"),
        )
        for name, version in order:
            group = f"<PropertyGroup><LibVersion>{version}</LibVersion></PropertyGroup></Project>"
            files[name] = files.get(name, "<Project></Project>").replace("</Project>", group)
            assert _versions(tmp_path, files) == [version]

    def test_property_takes_the_values_known_where_it_is_set(self, tmp_path):
        # A property in the value of another one is read when that is set;
        # what is set behind it does not count.
        assert _versions(
            tmp_path,
            {
                "App.csproj": _app(
                    "<PropertyGroup><Major>8</Major><LibVersion>$(Major).0.0</LibVersion>"
                    "<Major>9</Major></PropertyGroup>"
                )
            },
        ) == ["8.0.0"]
        assert _versions(
            tmp_path,
            {
                "App.csproj": _app(
                    "<PropertyGroup><LibVersion>$(Major).0.0</LibVersion><Major>9</Major>"
                    "</PropertyGroup>"
                )
            },
        ) == ["$(Major).0.0"]

    def test_shared_reference_is_read_with_the_properties_of_each_project(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "Directory.Build.props": _app(),
                "A/A.csproj": _VERSION_NINE,
                "B/B.csproj": _VERSION_NINE.replace("9.0.0", "8.0.0"),
                "C/C.csproj": _VERSION_NINE,
            },
        )
        assert rows == [
            ("Lib", "9.0.0", "Directory.Build.props"),
            ("Lib", "8.0.0", "Directory.Build.props"),
        ]
        assert gaps == set()

    def test_property_of_the_project_itself(self, tmp_path):
        assert _versions(
            tmp_path,
            {
                "9.0.0/9.0.0.csproj": _app(
                    "<PropertyGroup><LibVersion>$(MSBuildProjectName)</LibVersion></PropertyGroup>"
                )
            },
        ) == ["9.0.0"]


class TestNames:
    def test_property_and_metadata_names_are_compared_without_case(self, tmp_path):
        rows, _ = _scan(
            tmp_path,
            {
                "App.csproj": """
                    <Project>
                      <PropertyGroup><LibVersion>9.0.0</LibVersion></PropertyGroup>
                      <ItemGroup>
                        <PackageReference Include="A" Version="$(libversion)" />
                        <PackageReference Include="B" version="1.0.0" />
                        <PackageReference Include="C"><version>2.0.0</version></PackageReference>
                      </ItemGroup>
                    </Project>"""
            },
        )
        assert [row[:2] for row in rows] == [("A", "9.0.0"), ("B", "1.0.0"), ("C", "2.0.0")]

    def test_each_entry_of_a_list_is_a_package(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "App.csproj": """
                    <Project>
                      <PropertyGroup><More>C; D</More><Prefix>Contoso</Prefix></PropertyGroup>
                      <ItemGroup>
                        <PackageReference Include="A;B; ;$(More)" Version="1.0.0" />
                        <PackageReference Include="$(Prefix).Core" Version="2.0.0" />
                        <PackageReference Include="E;F" />
                      </ItemGroup>
                    </Project>""",
                "Directory.Packages.props": """
                    <Project><ItemGroup><PackageVersion Include="E;F" Version="3.0.0" />
                    </ItemGroup></Project>""",
            },
        )
        assert [row[:2] for row in rows] == [
            ("A", "1.0.0"),
            ("B", "1.0.0"),
            ("C", "1.0.0"),
            ("D", "1.0.0"),
            ("Contoso.Core", "2.0.0"),
            ("E", "3.0.0"),
            ("F", "3.0.0"),
        ]
        assert gaps == set()

    @pytest.mark.parametrize(
        "name",
        ["$(Unset)", "$(Unset).Core", "@(Packages)", "%(Packages.Identity)", "Contoso.*"],
    )
    def test_package_whose_name_is_not_written_out_is_a_gap(self, tmp_path, name):
        rows, gaps = _scan(
            tmp_path,
            {
                "App.csproj": f"""
                    <Project><ItemGroup>
                      <PackageReference Include="A;{name}" Version="1.0.0" />
                    </ItemGroup></Project>"""
            },
        )
        assert [row[:2] for row in rows] == [("A", "1.0.0")]
        assert gaps == {
            "App.csproj holds a package item whose name is not written out, which is not read; "
            "dependencies may be missing or incomplete"
        }


class TestConditions:
    """A condition that the files decide picks a definition; any other one leaves
    the version open between the ones that are possible.
    """

    @pytest.mark.parametrize(
        "condition",
        [
            "",
            " ",
            "true",
            "'$(Flavor)' == 'NEW'",
            "'$(Flavor)' != 'old'",
            "$(Flavor) == 'new'",
            "'$(Flavor)-$(Flavor)' == 'new-new'",
            "'$(Flavor)' != ''",
            # Nothing sets it, so it is empty unless the build is given it.
            "'$(Unset)' == ''",
            "'$(Unset)$(Unset2)' == ''",
            # Two numbers are compared as numbers, and two booleans as booleans.
            "'8.0' == '8'",
            "'08' == '8.'",
            "'+0.5' == '.50'",
            "'-0' == '0'",
            "'0x10' == '16'",
            "'0x00FFFFFFFF' == '-1'",
            "'on' == 'TRUE'",
            "'!yes' == 'off'",
            "'true' != 'no'",
        ],
    )
    def test_condition_that_holds(self, tmp_path, condition):
        body = "<PropertyGroup><Flavor>new</Flavor><LibVersion>1.0.0</LibVersion></PropertyGroup>"
        assert _versions(tmp_path, {"App.csproj": _app(body + _condition(condition, "9.0.0"))}) == [
            "9.0.0"
        ]

    @pytest.mark.parametrize(
        "condition",
        [
            "false",
            "'$(Flavor)' == 'old'",
            "'$(Flavor)' == ''",
            "'$(Unset)' != ''",
            "'8.0' != '8'",
            "'on' == 'off'",
            # None of these is a pair of numbers or of booleans.
            "'8.0.0' == '8.0'",
            "'net8.0' == 'net8'",
            "'1e1' == '10'",
            "'0x100000000' == '4294967296'",
            "'٨' == '8'",
            "'1' == 'true'",
            "'0' == ''",
            f"'{'9' * 400}' == '{'9' * 401}'",
        ],
    )
    def test_condition_that_does_not_hold(self, tmp_path, condition):
        body = "<PropertyGroup><Flavor>new</Flavor><LibVersion>1.0.0</LibVersion></PropertyGroup>"
        assert _versions(tmp_path, {"App.csproj": _app(body + _condition(condition, "9.0.0"))}) == [
            "1.0.0"
        ]

    @pytest.mark.parametrize(
        "condition",
        [
            "'$(Unset)' == 'x'",
            "'$(Unset)' != 'x'",
            # The target framework and the configuration are chosen when the
            # build runs, whatever default a file gives the second.
            "'$(TargetFramework)' == 'net48'",
            "'$(TargetFramework)' == ''",
            "'$(Configuration)' == 'Release'",
            "'$(Chosen)' == 'Release'",
            # Not one comparison.
            "'$(Flavor)' == 'new' And '$(Unset)' == 'x'",
            "!('$(Flavor)' == 'new')",
            "Exists('x')",
            "'$(Flavor)' >= 'new'",
            # A property that can have several values itself.
            "'$(Either)' == 'a'",
            "'$(Either)' != 'a'",
        ],
    )
    def test_condition_that_is_not_known(self, tmp_path, condition):
        body = """
            <PropertyGroup>
              <Flavor>new</Flavor>
              <LibVersion>1.0.0</LibVersion>
              <Configuration Condition="'$(Configuration)' == ''">Debug</Configuration>
              <Chosen>$(Configuration)</Chosen>
              <Either Condition="Exists('a')">a</Either>
              <Either Condition="Exists('b')">b</Either>
            </PropertyGroup>"""
        assert _versions(tmp_path, {"App.csproj": _app(body + _condition(condition, "9.0.0"))}) == [
            "1.0.0",
            "9.0.0",
        ]

    def test_condition_of_the_group(self, tmp_path):
        def group(condition: str, version: str) -> str:
            return (
                f'<PropertyGroup Condition="{condition}"><LibVersion>{version}</LibVersion>'
                "</PropertyGroup>"
            )

        body = (
            group("true", "1.0.0")
            + group("false", "2.0.0")
            + group("'$(TargetFramework)' == 'net48'", "3.0.0")
        )
        assert _versions(tmp_path, {"App.csproj": _app(body)}) == ["1.0.0", "3.0.0"]

    def test_target_framework_that_the_project_sets(self, tmp_path):
        # With one target framework the condition is decided.
        body = (
            "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>"
            + _condition("'$(TargetFramework)' == 'net48'", "4.0.0")
            + _condition("'$(TargetFramework)' == 'net8.0'", "8.0.0")
        )
        assert _versions(tmp_path, {"App.csproj": _app(body)}) == ["8.0.0"]

    @pytest.mark.parametrize(
        "body",
        [
            "<TargetFrameworks>net48;net8.0</TargetFrameworks>",
            "<TargetFramework /><TargetFrameworks>net48;net8.0</TargetFrameworks>",
            "<TargetFrameworks Condition=\"Exists('x')\">net48;net8.0</TargetFrameworks>",
            "<TargetFrameworks>$(Frameworks)</TargetFrameworks>",
        ],
    )
    def test_project_that_targets_several_frameworks_whatever_the_default(self, tmp_path, body):
        # A build gives the project each of the frameworks in turn, the one of
        # the shared file included or not.
        files = {
            "Directory.Build.props": "<Project><PropertyGroup><TargetFramework>net8.0"
            "</TargetFramework></PropertyGroup></Project>",
            "App.csproj": _app(
                f"<PropertyGroup>{body}</PropertyGroup>", reference=_VERSIONLESS_REF
            ),
            "Directory.Packages.props": """
                <Project><ItemGroup>
                  <PackageVersion Include="Lib" Version="8.0.0" />
                  <PackageVersion Update="Lib" Version="4.0.0"
                    Condition="'$(TargetFramework)' == 'net48'" />
                </ItemGroup></Project>""",
        }
        assert _versions(tmp_path, files) == ["8.0.0", "4.0.0"]
        files["Directory.Packages.props"] = (
            "<Project>"
            + _condition("'$(TargetFramework)' == 'net8.0'", "8.0.0")
            + _condition("'$(TargetFramework)' == 'net48'", "4.0.0")
            + "</Project>"
        )
        files["App.csproj"] = files["App.csproj"].replace(_VERSIONLESS_REF, _REFERENCE)
        assert _versions(tmp_path, files) == ["8.0.0", "4.0.0"]
        # An empty list of frameworks is none.
        files["App.csproj"] = _app("<PropertyGroup><TargetFrameworks /></PropertyGroup>")
        assert _versions(tmp_path, files) == ["8.0.0"]

    def test_default_value(self, tmp_path):
        # The usual way to write a default: it counts when nothing came before.
        default = _condition("'$(LibVersion)' == ''", "1.0.0")
        assert _versions(tmp_path, {"App.csproj": _app(default)}) == ["1.0.0"]
        assert _versions(tmp_path, {"Directory.Build.props": _VERSION_NINE}) == ["9.0.0"]

    def test_two_open_properties_in_one_version(self, tmp_path):
        body = """
            <PropertyGroup>
              <Major>1</Major><Major Condition="Exists('a')">2</Major>
              <Minor>0</Minor><Minor Condition="Exists('b')">5</Minor>
              <LibVersion>$(Major).$(Minor)</LibVersion>
            </PropertyGroup>"""
        assert _versions(tmp_path, {"App.csproj": _app(body)}) == ["1.0", "1.5", "2.0", "2.5"]

    def test_version_with_too_many_possible_values_stays_open(self, tmp_path):
        many = "".join(_condition("Exists('x')", f"{n}.0.0") for n in range(40))
        assert "$(libversion)" in _versions(tmp_path, {"App.csproj": _app(many)})
        some = "".join(_condition("Exists('x')", str(n)) for n in range(6))
        reference = '<PackageReference Include="Lib" Version="$(LibVersion).$(LibVersion)" />'
        assert _versions(tmp_path, {"App.csproj": _app(some, reference=reference)}) == [
            "$(LibVersion).$(LibVersion)"
        ]

    def test_choose_takes_the_first_branch_that_holds(self, tmp_path):
        def branch(tag: str, version: str) -> str:
            name = tag.split()[0]
            return (
                f"<{tag}><PropertyGroup><LibVersion>{version}</LibVersion></PropertyGroup></{name}>"
            )

        def choose(*branches: str) -> dict[str, str]:
            return {"App.csproj": _app(f"<Choose>{''.join(branches)}</Choose>")}

        otherwise = branch("Otherwise", "3.0.0")
        holds = branch('When Condition="true"', "1.0.0")
        holds_not = branch('When Condition="false"', "2.0.0")
        unknown = branch("When Condition=\"'$(TargetFramework)' == 'net48'\"", "4.0.0")
        assert _versions(tmp_path, choose(holds_not, holds, unknown, otherwise)) == ["1.0.0"]
        assert _versions(tmp_path, choose(holds_not, otherwise)) == ["3.0.0"]
        assert _versions(tmp_path, choose(unknown, holds_not, otherwise)) == ["4.0.0", "3.0.0"]

    def test_reference_is_reported_whatever_its_condition(self, tmp_path):
        rows, _ = _scan(
            tmp_path,
            {
                "App.csproj": """
                    <Project>
                      <ItemGroup Condition="false">
                        <PackageReference Include="A" Version="1.0.0" />
                      </ItemGroup>
                      <Choose>
                        <When Condition="true" />
                        <Otherwise><ItemGroup>
                          <PackageReference Include="B" Version="2.0.0" />
                        </ItemGroup></Otherwise>
                      </Choose>
                    </Project>"""
            },
        )
        assert [row[:2] for row in rows] == [("A", "1.0.0"), ("B", "2.0.0")]


class TestVersionOfAReference:
    def test_condition_of_the_version_element(self, tmp_path):
        reference = """
            <PackageReference Include="Lib">
              <Version Condition="'$(TargetFramework)' == 'net48'">4.0.0</Version>
              <Version Condition="'$(TargetFramework)' == 'net8.0'">8.0.0</Version>
              <Version Condition="false">1.0.0</Version>
            </PackageReference>"""
        assert _versions(tmp_path, {"App.csproj": _app(reference=reference)}) == ["4.0.0", "8.0.0"]

    def test_update_sets_the_version_of_a_reference(self, tmp_path):
        # A solution that keeps its versions in one place without Central
        # Package Management does it with these.
        def updates(*items: str) -> dict[str, str]:
            return {
                "App/App.csproj": _app(
                    reference='<PackageReference Include="Lib" Version="1.0.0" />'
                    '<PackageReference Include="Lib" />'
                ),
                "Directory.Build.targets": (
                    f"<Project><ItemGroup>{''.join(items)}</ItemGroup></Project>"
                ),
            }

        certain = '<PackageReference Update="lib" Version="9.0.0" />'
        possible = '<PackageReference Update="Lib" Version="8.0.0" Condition="Exists(\'x\')" />'
        without = '<PackageReference Update="Lib" PrivateAssets="none" />'
        other = '<PackageReference Update="Other" Version="7.0.0" />'
        assert _versions(tmp_path, updates(certain, without, other)) == ["9.0.0"]
        assert _versions(tmp_path, updates(possible)) == ["1.0.0", "8.0.0"]

    @pytest.mark.parametrize("name", ["VersionOverride", "Version"])
    def test_version_that_the_reference_sets_under_a_condition(self, tmp_path, name):
        # Where the condition does not hold, the version is what it would be
        # without the element.
        def project(condition: str) -> str:
            return _app(
                reference=f'<PackageReference Include="Lib"><{name} Condition="{condition}">2.0.0'
                f"</{name}></PackageReference>"
            )

        files = {
            "App.csproj": project("'$(TargetFramework)' == 'net48'"),
            "Directory.Packages.props": """
                <Project><ItemGroup>
                  <PackageVersion Include="Lib" Version="9.0.0" />
                </ItemGroup></Project>""",
        }
        assert _versions(tmp_path, files) == ["9.0.0", "2.0.0"]
        assert _versions(tmp_path, {**files, "App.csproj": project("true")}) == ["2.0.0"]
        assert _versions(tmp_path, {**files, "App.csproj": project("false")}) == ["9.0.0"]

    def test_update_sets_what_overrides_the_central_version(self, tmp_path):
        def project(*items: str) -> dict[str, str]:
            return {
                "App.csproj": _app(reference="".join(items)),
                "Directory.Packages.props": """
                    <Project><ItemGroup>
                      <PackageVersion Include="Lib" Version="1.0.0" />
                    </ItemGroup></Project>""",
            }

        def update(rest: str) -> str:
            return f'<PackageReference Update="Lib" {rest} />'

        override = update('VersionOverride="9.0.0"')
        possible = update('VersionOverride="8.0.0" Condition="Exists(\'x\')"')
        versions = {
            (_VERSIONLESS_REF, override): ["9.0.0"],
            (_VERSIONLESS_REF, possible): ["1.0.0", "8.0.0"],
            (_VERSIONLESS_REF, override, possible): ["9.0.0", "8.0.0"],
            (_VERSIONLESS_REF, possible, override): ["9.0.0"],
            (_VERSIONLESS_REF, override, update('VersionOverride=""')): ["1.0.0"],
            (_VERSIONLESS_REF, override, update('Version="3.0.0"')): ["9.0.0"],
            # An update changes the references that stand before it.
            (override, _VERSIONLESS_REF): ["1.0.0"],
        }
        for items, expected in versions.items():
            assert _versions(tmp_path, project(*items)) == expected, items

    def test_path_in_a_version_is_shown_as_written(self, tmp_path):
        reference = '<PackageReference Include="Lib" Version="$(MSBuildThisFileDirectory)" />'
        assert _versions(tmp_path, {"App.csproj": _app(reference=reference)}) == [
            "$(MSBuildThisFileDirectory)"
        ]


def _props(import_: str) -> dict[str, str]:
    """A solution whose shared file holds ``import_``, with the version in ``eng/V.props``."""
    return {
        "Directory.Build.props": f"<Project>{import_}</Project>",
        "eng/V.props": _VERSION_NINE,
        "src/App/App.csproj": _app(),
    }


class TestWhereAnImportLeads:
    @pytest.mark.parametrize(
        "import_",
        [
            '<Import Project="$(MSBuildThisFileDirectory)eng/V.props" />',
            r'<Import Project="$(MSBuildThisFileDirectory)\eng\V.props" />',
            '<Import Project="$(msbuildthisfiledirectory)src/../eng/V.props" />',
            '<ImportGroup><Import Project="eng/V.props" /></ImportGroup>',
            """<ImportGroup Condition="'$(Unset)' != 'x'"><Import Project="eng/V.props" />
               </ImportGroup>""",
            '<Import Project="eng/V.props;eng/V.props" />',
            # A directory that a property names, wherever it is used.
            """<PropertyGroup><Eng>$(MSBuildThisFileDirectory)eng/</Eng></PropertyGroup>
               <Import Project="$(Eng)V.props" />""",
            """<PropertyGroup><Eng>eng</Eng></PropertyGroup><Import Project="$(Eng)/V.props" />""",
            '<Import Project="$(MSBuildProjectDirectory)/../../eng/V.props" />',
            '<Import Project="$(ProjectDir)../../eng/V.props" />',
            """<Import Project="$([MSBuild]::GetPathOfFileAbove('V.props',
               '$(MSBuildThisFileDirectory)eng/'))" />""",
            '<Import Project="$([MSBuild]::GetPathOfFileAbove(eng/V.props))" Condition="false" />'
            '<Import Project="eng/V.props" />',
        ],
    )
    def test_file_is_found(self, tmp_path, import_):
        assert _versions(tmp_path, _props(import_)) == ["9.0.0"]

    @pytest.mark.parametrize(
        "above",
        [
            "$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', "
            "'$(MSBuildThisFileDirectory)../'))",
            "$([MSBuild]::GetPathOfFileAbove(Directory.Build.props, "
            "$(MSBuildThisFileDirectory)..))",
            "$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory).., "
            "Directory.Build.props))/Directory.Build.props",
            "$(MSBuildThisFileDirectory)../Directory.Build.props",
            r"..\Directory.Build.props",
        ],
    )
    def test_file_of_the_same_name_above(self, tmp_path, above):
        # How a nested Directory.Build.props takes in the one above it.
        assert _versions(
            tmp_path,
            {
                "Directory.Build.props": _VERSION_NINE,
                "src/Directory.Build.props": f'<Project><Import Project="{above}" /></Project>',
                "src/App/App.csproj": _app(),
            },
        ) == ["9.0.0"]

    def test_file_that_a_build_imports_by_itself_too(self, tmp_path):
        # Read where the <Import> stands, and not a second time.
        rows, gaps = _scan(
            tmp_path,
            {
                "Directory.Build.props": f"""
                    <Project>
                      <Import Project="Directory.Packages.props" />
                      {_condition("true", "9.0.0")}
                    </Project>""",
                "Directory.Packages.props": _app(_condition("true", "1.0.0")),
                "App.csproj": "<Project />",
            },
        )
        assert rows == [("Lib", "9.0.0", "Directory.Build.props")]
        assert gaps == set()

    def test_no_file_of_that_name_above(self, tmp_path):
        # The function gives nothing, and there is nothing to import.
        name = "Surely.Not.In.Any.Directory.Above.props"
        assert _versions(
            tmp_path,
            _props(
                f"""<Import Project="$([MSBuild]::GetPathOfFileAbove('{name}'))" />
                    <Import Project="eng/V.props" />"""
            ),
        ) == ["9.0.0"]

    def test_items_of_an_imported_file_see_where_it_is(self, tmp_path):
        rows, gaps = _scan(
            tmp_path,
            {
                "Directory.Build.props": '<Project><Import Project="eng/9.0.0.props" /></Project>',
                "eng/9.0.0.props": """
                    <Project><ItemGroup>
                      <PackageReference Include="Lib" Version="$(MSBuildThisFileName)" />
                    </ItemGroup></Project>""",
            },
        )
        assert rows == [("Lib", "9.0.0", "Directory.Build.props")]
        assert gaps == set()

    @pytest.mark.parametrize(
        ("project", "why"),
        [
            ("$(Unset)/V.props", "holds a property that is not known"),
            ("eng/$(MSBuildThisFileDirectory)V.props", "holds a property that is not known"),
            ("$(Unset", "holds a property that is not known"),
            ("$([MSBuild]::Unknown('eng'))/V.props", "holds a property that is not known"),
            (
                "$([MSBuild]::GetPathOfFileAbove('$(Unset).props'))",
                "holds a property that is not known",
            ),
            (
                "$([MSBuild]::GetPathOfFileAbove('V.props', '$(Unset)'))",
                "holds a property that is not known",
            ),
            ("eng/*.props", "is a pattern"),
            ("eng/W.props", "is not there"),
        ],
    )
    def test_file_that_is_not_found_is_a_gap(self, tmp_path, project, why):
        rows, gaps = _scan(tmp_path, _props(f'<Import Project="{project}" />'))
        assert rows == [("Lib", "$(LibVersion)", "src/App/App.csproj")]
        assert gaps == {f"Directory.Build.props references {project!r}, which {why}; not followed"}

    def test_start_of_a_search_that_is_not_a_relative_path(self, tmp_path, monkeypatch):
        calls = _record_path_io(monkeypatch, "example.invalid")
        rows, gaps = _scan(
            tmp_path,
            _props(
                r"""<Import Project="$([MSBuild]::GetPathOfFileAbove('V.props',
                    '\\example.invalid\share'))" />"""
            ),
        )
        assert [call for call in calls if "example.invalid" in call[1]] == []
        assert rows == [("Lib", "$(LibVersion)", "src/App/App.csproj")]
        assert (
            r"Directory.Build.props references '\\\\example.invalid\\share', "
            "which is not a relative path; not followed"
        ) in gaps

    @pytest.mark.parametrize(
        "import_",
        [
            '<Import Project="Sdk.props" Sdk="Microsoft.NET.Sdk" />',
            r'<Import Project="$(MSBuildExtensionsPath)\Extra.props" />',
            r'<Import Project="$(VSToolsPath)\Web.targets" />',
            r"""<PropertyGroup><VSToolsPath>$(MSBuildExtensionsPath32)\v17</VSToolsPath>
                </PropertyGroup><Import Project="$(VSToolsPath)\Web.targets" />""",
        ],
    )
    def test_file_of_the_toolchain_is_left_out(self, tmp_path, import_):
        assert _versions(tmp_path, _props(import_)) == ["$(LibVersion)"]

    def test_file_of_another_sdk_is_a_gap(self, tmp_path):
        _, gaps = _scan(tmp_path, _props('<Import Project="Sdk.props" Sdk="Contoso.Build.Sdk" />'))
        assert gaps == {
            "Directory.Build.props references 'Sdk.props', which is a file of another SDK; "
            "not followed"
        }

    def test_import_whose_condition_does_not_hold(self, tmp_path):
        # Its references are reported, like any other one whose condition does
        # not hold. What it defines does not apply, and it may be missing.
        rows, gaps = _scan(
            tmp_path,
            {
                "Directory.Build.props": """
                    <Project>
                      <Import Project="Old.props" Condition="false" />
                      <Import Project="Missing.props" Condition="false" />
                    </Project>""",
                "Old.props": _app(
                    "<PropertyGroup><LibVersion>1.0.0</LibVersion></PropertyGroup>",
                    reference='<PackageReference Include="Old" Version="1.0.0" />',
                ),
                "src/App/App.csproj": _app(),
            },
        )
        assert rows == [
            ("Lib", "$(LibVersion)", "src/App/App.csproj"),
            ("Old", "1.0.0", "Directory.Build.props"),
        ]
        assert gaps == set()

    @pytest.mark.parametrize(
        "target",
        [
            pytest.param(
                r"\\\\example.invalid\share",
                marks=pytest.mark.skipif(
                    sys.platform != "win32",
                    reason="anywhere else this is a file name, of the scanned directory",
                ),
            ),
            "../outside",
        ],
    )
    def test_link_out_of_the_scanned_directory_is_not_followed(self, tmp_path, monkeypatch, target):
        root = (tmp_path / "repo").resolve()
        files = _props('<Import Project="eng/V.props" />')
        _scan(root, files)
        _write(tmp_path / "outside" / "V.props", _VERSION_NINE)
        _link(monkeypatch, {root / "eng": target})
        calls = _record_path_io(monkeypatch, "example.invalid")
        with collect_read_diagnostics() as diags:
            deps, _ = discover_all_dependencies(root)
        assert [d.version_constraint for d in deps] == ["$(LibVersion)"]
        assert {d.reason for d in diags} == {
            "references 'eng/V.props', which is not there; not followed"
        }
        assert [call for call in calls if "example.invalid" in call[1]] == []


class TestSmallFilesThatAskForMuch:
    def test_each_file_is_imported_once(self, tmp_path, monkeypatch):
        # Followed for every <Import>, this is more than a million files.
        files = {
            "Directory.Build.props": "<Project>"
            + '<Import Project="p0.props" />' * 8
            + "</Project>",
            "App.csproj": _app(),
        }
        for step in range(8):
            files[f"p{step}.props"] = (
                "<Project>" + f'<Import Project="p{step + 1}.props" />' * 8 + "</Project>"
            )
        files["p8.props"] = _VERSION_NINE
        assert _versions(tmp_path, files) == ["9.0.0"]
        calls = _record_path_io(monkeypatch, "example.invalid")
        discover_all_dependencies(tmp_path)
        opened = [Path(path).name for method, path in calls if method == "open"]
        assert [opened.count(f"p{step}.props") for step in range(9)] == [1] * 9

    def test_path_no_file_system_takes(self, tmp_path):
        # Too long to be tried. Some interpreters answer it with an exception
        # that is not an OSError.
        long = "/".join(["a" * 100] * 400)
        rows, gaps = _scan(tmp_path, _props(f'<Import Project="{long}" />'))
        assert rows == [("Lib", "$(LibVersion)", "src/App/App.csproj")]
        assert gaps == {
            f"Directory.Build.props references {long[:100] + '...'!r}, which is too long; "
            "not followed"
        }

    @pytest.mark.parametrize("start", ["$(MSBuildThisFileDirectory)", "$(Unset)/"])
    def test_long_path_behind_a_property_is_a_gap(self, tmp_path, start):
        # Such a value is not expanded, and does not lead into the toolchain.
        path = start + "/".join(["a" * 100] * 400)
        rows, gaps = _scan(tmp_path, _props(f'<Import Project="{path}" />'))
        assert rows == [("Lib", "$(LibVersion)", "src/App/App.csproj")]
        assert gaps == {
            f"Directory.Build.props references {path[:100] + '...'!r}, which is too long; "
            "not followed"
        }

    def test_file_system_that_raises_something_else(self, tmp_path, monkeypatch):
        original = Path.stat

        def stat(self, **kwargs):
            if self.name == "V.props":
                raise ValueError("path too long for Windows")
            return original(self, **kwargs)

        monkeypatch.setattr(Path, "stat", stat)
        rows, gaps = _scan(tmp_path, _props('<Import Project="eng/V.props" />'))
        assert rows == [("Lib", "$(LibVersion)", "src/App/App.csproj")]
        assert gaps == {
            "Directory.Build.props references 'eng/V.props', which is not there; not followed"
        }

    @pytest.mark.parametrize("copies", [2, 100])
    def test_property_that_grows_with_each_step_stays_open(self, tmp_path, copies):
        steps = "".join(f"<P{step}>{f'$(P{step - 1})' * copies}</P{step}>" for step in range(1, 40))
        body = f"<PropertyGroup><P0>1</P0>{steps}<LibVersion>$(P39)</LibVersion></PropertyGroup>"
        (version,) = _versions(tmp_path, {"App.csproj": _app(body)})
        assert "$(" in version

    @pytest.mark.parametrize(
        "text",
        ["$(" * 200_000, "$(" * 100_000 + ")" * 50_000, "$()" * 100_000, "$(" + "(" * 200_000],
        ids=["never-closed", "partly-closed", "empty", "open-parentheses"],
    )
    def test_many_property_marks_in_one_value(self, tmp_path, text):
        (version,) = _versions(
            tmp_path,
            {
                "App.csproj": _app(
                    f"<PropertyGroup><LibVersion>{text}</LibVersion></PropertyGroup>",
                )
            },
        )
        assert version == ("" if text.startswith("$()") else "$(LibVersion)")

    def test_many_wildcards_in_a_project_reference(self, tmp_path):
        # The first names no project file of the tree, the second one does.
        # A matcher that goes back over what each star took does not end.
        stars = "a*" * 30
        rows, _ = _scan(
            tmp_path,
            {
                "a" * 60 + ".csproj": "<Project />",
                "lib[1].csproj": "<Project />",
                "App.csproj": _app(
                    reference=f"""<ProjectReference
                      Include="$(X)/{stars}b.csproj;$(X)/{stars}.csproj;$(X)/Lib[?].csproj" />"""
                ),
            },
        )
        assert [row[0] for row in rows] == [f"$(X)/{stars}b.csproj"]

    @pytest.mark.parametrize("filler", [" ", "'", "x", "="])
    def test_long_condition(self, tmp_path, filler):
        condition = f"'$(A)' == 'a'{filler * 200_000}b"
        assert _versions(tmp_path, {"App.csproj": _app(_condition(condition, "9.0.0"))}) == [
            "9.0.0"
        ]


class TestGroup:
    def test_private_assets_that_depend_on_a_condition(self, tmp_path):
        # Kept from the consumers in one case and not in the other: it ships.
        _write(
            tmp_path / "App.csproj",
            """
            <Project><ItemGroup>
              <PackageReference Include="Lib" Version="1.0.0">
                <PrivateAssets>all</PrivateAssets>
                <PrivateAssets Condition="Exists('x')">none</PrivateAssets>
              </PackageReference>
              <PackageReference Include="Unset" Version="1.0.0">
                <PrivateAssets Condition="'$(TargetFramework)' == 'net48'">all</PrivateAssets>
              </PackageReference>
              <PackageReference Include="Tool" Version="1.0.0">
                <PrivateAssets Condition="'$(Unset)' == ''">all</PrivateAssets>
              </PackageReference>
            </ItemGroup></Project>""",
        )
        deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name: d.group for d in deps} == {
            "Lib": DependencyGroup.PROD,
            "Unset": DependencyGroup.PROD,
            "Tool": DependencyGroup.DEV,
        }

    @pytest.mark.parametrize(
        ("own", "updates", "group"),
        [
            ("all", ['PrivateAssets="none"'], DependencyGroup.PROD),
            ("all", ['PrivateAssets=""'], DependencyGroup.PROD),
            ("all", ['PrivateAssets="none" Condition="Exists(\'x\')"'], DependencyGroup.PROD),
            ("all", ['PrivateAssets="none" Condition="false"'], DependencyGroup.DEV),
            ("all", ['Version="2.0.0"'], DependencyGroup.DEV),
            ("none", ['PrivateAssets="All"'], DependencyGroup.DEV),
            ("none", ['PrivateAssets="all" Condition="Exists(\'x\')"'], DependencyGroup.PROD),
            ("none", ['PrivateAssets="none"', 'PrivateAssets="all"'], DependencyGroup.DEV),
            ("all", ['PrivateAssets="all"', 'PrivateAssets="none"'], DependencyGroup.PROD),
        ],
    )
    def test_update_sets_the_private_assets(self, tmp_path, own, updates, group):
        items = "".join(f'<PackageReference Update="lib" {update} />' for update in updates)
        shared = f'<PackageReference Include="Lib" Version="1.0.0" PrivateAssets="{own}" />'
        _write(tmp_path / "Directory.Build.props", _app(reference=shared))
        _write(tmp_path / "App.csproj", _app(reference=items))
        (dep,), _ = discover_all_dependencies(tmp_path)
        assert (dep.name, dep.group) == ("Lib", group)
