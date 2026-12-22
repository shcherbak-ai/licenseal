"""A ``pom.xml`` dependency has one version, with or without the transitive stage.

A POM can leave a dependency's version to its parent chain: to a
``<dependencyManagement>`` entry of a parent, to a BOM a parent imports, or to
a ``${property}`` a parent defines. A scan reports the version the chain
supplies, and reads that version's license, whether or not it then walks the
dependency's own graph. What a parent declares in ``<dependencies>`` is a
dependency of the project as well. ``--no-transitive`` requests the parent and
BOM POMs it needs for that and nothing more: no dependency graph, and no row
beyond the direct dependencies.

Every scan reads a tree from disk against mocked registries. A request to an
endpoint a test does not mock fails the test.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from licenseal.discovery import discover_all_dependencies
from licenseal.models import Dependency, DependencyGroup, Ecosystem
from licenseal.transitive import resolve_declared_versions
from tests._helpers import _check_json, _write

_MODES = pytest.mark.parametrize("mode", ["--transitive", "--no-transitive"])
_CENTRAL = "https://repo.maven.apache.org/maven2"
_UNRESOLVED = ("", "UNKNOWN", [])


def _dependency(artifact: str, version: str = "", scope: str = "") -> str:
    lines = [f"<groupId>com.example</groupId><artifactId>{artifact}</artifactId>"]
    if version:
        lines.append(f"<version>{version}</version>")
    if scope:
        lines.append(f"<scope>{scope}</scope>")
    return f"<dependency>{''.join(lines)}</dependency>"


def _pom(coordinates: str, body: str = "") -> str:
    return f'<project xmlns="http://maven.apache.org/POM/4.0.0">{coordinates}{body}</project>\n'


def _parent_block(
    artifact: str = "parent", group: str = "com.example", version: str = "1.0.0"
) -> str:
    return (
        f"<parent><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        f"<version>{version}</version></parent>"
    )


def _managed(*entries: str) -> str:
    listed = "".join(entries)
    return f"<dependencyManagement><dependencies>{listed}</dependencies></dependencyManagement>"


def _coordinates(artifact: str, group: str = "com.example", version: str = "1.0.0") -> str:
    return (
        f"<groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>"
    )


def _reactor(tmp_path: Path, *, root_body: str, module_dependencies: str) -> None:
    """A reactor root and one module whose parent is the root."""
    _write(
        tmp_path / "pom.xml",
        _pom(
            _coordinates("parent") + "<packaging>pom</packaging>",
            f"<modules><module>app</module></modules>{root_body}",
        ),
    )
    _write(
        tmp_path / "app" / "pom.xml",
        _pom(
            _parent_block() + "<artifactId>app</artifactId>",
            f"<dependencies>{module_dependencies}</dependencies>",
        ),
    )


def _serve_pom(group_path: str, artifact: str, version: str, body: str) -> respx.Route:
    return respx.get(f"{_CENTRAL}/{group_path}/{artifact}/{version}/{artifact}-{version}.pom").mock(
        return_value=httpx.Response(200, text=body)
    )


def _serve_artifact(artifact: str, version: str, license_id: str) -> respx.Route:
    """Serve ``com.example:<artifact>`` at ``version`` with its own license."""
    return _serve_pom(
        "com/example",
        artifact,
        version,
        _pom(
            f"<groupId>com.example</groupId><artifactId>{artifact}</artifactId>"
            f"<version>{version}</version>",
            f"<licenses><license><name>{license_id}</name></license></licenses>",
        ),
    )


def _serve_graph(artifact: str, version: str, *children: tuple[str, str]) -> respx.Route:
    """Serve the deps.dev dependency graph of ``com.example:<artifact>`` at ``version``."""

    def node(name: str, number: str, relation: str) -> dict:
        return {
            "versionKey": {"system": "MAVEN", "name": name, "version": number},
            "relation": relation,
        }

    name = f"com.example:{artifact}"
    return respx.get(
        f"https://api.deps.dev/v3/systems/MAVEN/packages/com.example%3A{artifact}/"
        f"versions/{version}:dependencies"
    ).mock(
        return_value=httpx.Response(
            200,
            json={
                "nodes": [
                    node(name, version, "SELF"),
                    *(node(f"com.example:{child}", number, "DIRECT") for child, number in children),
                ],
                "edges": [{"fromNode": 0, "toNode": i + 1} for i in range(len(children))],
            },
        )
    )


def _rows(report: dict) -> dict[str, tuple[str, str, list[str]]]:
    return {
        dep["name"]: (dep["resolved_version"], dep["license"], dep["estimated"])
        for dep in report["dependencies"]
    }


def _scan(tmp_path: Path, mode: str, *flags: str) -> dict:
    result, report = _check_json(tmp_path, mode, "--no-strict", *flags)
    assert result.exit_code == 0, result.output
    return report


def _requested() -> list[str]:
    return [str(call.request.url) for call in respx.calls]


class TestBothScansReportTheManagedVersion:
    @_MODES
    @respx.mock
    def test_version_managed_by_an_in_tree_parent(self, tmp_path: Path, mode: str):
        _reactor(
            tmp_path,
            root_body=_managed(_dependency("lib", "5.0.0")),
            module_dependencies=_dependency("lib"),
        )
        _serve_artifact("lib", "5.0.0", "MIT")
        graph = _serve_graph("lib", "5.0.0", ("child", "3.0.0"))
        _serve_artifact("child", "3.0.0", "ISC")

        rows = _rows(_scan(tmp_path, mode))
        # The managed version is exact: the manifest fixes it.
        assert rows.pop("com.example:lib") == ("5.0.0", "MIT", [])
        if mode == "--transitive":
            assert rows == {"com.example:child": ("3.0.0", "ISC", ["version"])}
        else:
            # No dependency graph is asked for, and no row is added.
            assert rows == {}
            assert graph.call_count == 0

    @_MODES
    @respx.mock
    def test_version_written_as_a_property_the_parent_defines(self, tmp_path: Path, mode: str):
        _reactor(
            tmp_path,
            root_body="<properties><lib.version>5.1.0</lib.version></properties>",
            module_dependencies=_dependency("lib", "${lib.version}"),
        )
        _serve_artifact("lib", "5.1.0", "Apache-2.0")
        if mode == "--transitive":
            _serve_graph("lib", "5.1.0")
        assert _rows(_scan(tmp_path, mode)) == {"com.example:lib": ("5.1.0", "Apache-2.0", [])}

    @_MODES
    @respx.mock
    def test_version_managed_by_a_published_parent(self, tmp_path: Path, mode: str):
        # The parent is not in the tree: its POM is read from the registry.
        _write(
            tmp_path / "pom.xml",
            _pom(
                _parent_block("platform", "org.platform") + _coordinates("app"),
                f"<dependencies>{_dependency('lib')}</dependencies>",
            ),
        )
        parent = _serve_pom(
            "org/platform",
            "platform",
            "1.0.0",
            _pom(_coordinates("platform", "org.platform"), _managed(_dependency("lib", "5.2.0"))),
        )
        _serve_artifact("lib", "5.2.0", "BSD-3-Clause")
        if mode == "--transitive":
            _serve_graph("lib", "5.2.0")
        assert _rows(_scan(tmp_path, mode)) == {"com.example:lib": ("5.2.0", "BSD-3-Clause", [])}
        assert parent.call_count == 1

    @_MODES
    @respx.mock
    def test_version_managed_by_a_bom_the_parent_imports(self, tmp_path: Path, mode: str):
        bom_import = (
            "<dependency><groupId>org.platform</groupId><artifactId>bom</artifactId>"
            "<version>2.0.0</version><type>pom</type><scope>import</scope></dependency>"
        )
        _reactor(tmp_path, root_body=_managed(bom_import), module_dependencies=_dependency("lib"))
        _serve_pom(
            "org/platform",
            "bom",
            "2.0.0",
            _pom(
                "<groupId>org.platform</groupId><artifactId>bom</artifactId>"
                "<version>2.0.0</version>",
                _managed(_dependency("lib", "5.3.0")),
            ),
        )
        _serve_artifact("lib", "5.3.0", "Zlib")
        if mode == "--transitive":
            _serve_graph("lib", "5.3.0")
        assert _rows(_scan(tmp_path, mode)) == {"com.example:lib": ("5.3.0", "Zlib", [])}

    @_MODES
    @respx.mock
    def test_dev_scope_dependency_is_resolved_the_same_way(self, tmp_path: Path, mode: str):
        _reactor(
            tmp_path,
            root_body=_managed(_dependency("lib", "5.0.0")),
            module_dependencies=_dependency("lib", scope="test"),
        )
        _serve_artifact("lib", "5.0.0", "MIT")
        if mode == "--transitive":
            _serve_graph("lib", "5.0.0")
        report = _scan(tmp_path, mode, "--dev")
        assert _rows(report) == {"com.example:lib": ("5.0.0", "MIT", [])}
        assert [dep["group"] for dep in report["dependencies"]] == ["dev"]
        # Without ``--dev`` the dependency is left out, and nothing is asked for it.
        respx.reset()
        assert _rows(_scan(tmp_path, mode)) == {}
        assert _requested() == []

    @_MODES
    @respx.mock
    def test_version_nothing_manages_stays_unresolved(self, tmp_path: Path, mode: str):
        _reactor(
            tmp_path,
            root_body=_managed(_dependency("other", "1.0.0")),
            module_dependencies=_dependency("lib") + _dependency("tokened", "${undefined.version}"),
        )
        assert _rows(_scan(tmp_path, mode)) == {
            "com.example:lib": _UNRESOLVED,
            "com.example:tokened": _UNRESOLVED,
        }
        assert _requested() == []


class TestDirectOnlyScanRequestsNoGraph:
    @respx.mock
    def test_only_the_parent_chain_and_the_artifact_are_requested(self, tmp_path: Path):
        _write(
            tmp_path / "pom.xml",
            _pom(
                _parent_block("platform", "org.platform") + _coordinates("app"),
                "<dependencies>"
                + _dependency("lib")
                + _dependency("stated", "2.0.0")
                + "</dependencies>",
            ),
        )
        _serve_pom(
            "org/platform",
            "platform",
            "1.0.0",
            _pom(_coordinates("platform", "org.platform"), _managed(_dependency("lib", "5.2.0"))),
        )
        _serve_artifact("lib", "5.2.0", "MIT")
        _serve_artifact("stated", "2.0.0", "ISC")

        assert _rows(_scan(tmp_path, "--no-transitive")) == {
            "com.example:lib": ("5.2.0", "MIT", []),
            "com.example:stated": ("2.0.0", "ISC", []),
        }
        gets = sorted(url for url in _requested() if "versionbatch" not in url)
        assert gets == [
            f"{_CENTRAL}/com/example/lib/5.2.0/lib-5.2.0.pom",
            f"{_CENTRAL}/com/example/stated/2.0.0/stated-2.0.0.pom",
            f"{_CENTRAL}/org/platform/platform/1.0.0/platform-1.0.0.pom",
        ]

    @respx.mock
    def test_project_without_a_parent_requests_no_pom_but_the_artifact_s(self, tmp_path: Path):
        _write(
            tmp_path / "pom.xml",
            _pom(
                _coordinates("app"),
                f"<dependencies>{_dependency('stated', '2.0.0')}</dependencies>",
            ),
        )
        _serve_artifact("stated", "2.0.0", "ISC")
        assert _rows(_scan(tmp_path, "--no-transitive")) == {
            "com.example:stated": ("2.0.0", "ISC", [])
        }
        assert [url for url in _requested() if "versionbatch" not in url] == [
            f"{_CENTRAL}/com/example/stated/2.0.0/stated-2.0.0.pom"
        ]


class TestResolveDeclaredVersions:
    """The step of a direct-only scan, on the dependencies discovery hands it."""

    @staticmethod
    def _resolve(tmp_path: Path, deps: list[Dependency]) -> list[Dependency]:
        with httpx.Client() as client:
            return resolve_declared_versions(deps, tmp_path, include_dev=True, client=client)

    @respx.mock
    def test_only_pom_dependencies_without_a_stated_version_change(self, tmp_path: Path):
        _reactor(
            tmp_path,
            root_body=_managed(_dependency("lib", "5.0.0")),
            module_dependencies=_dependency("lib") + _dependency("stated", "2.0.0"),
        )
        (tmp_path / "build.gradle").write_text(
            "dependencies {\n    implementation 'com.example:bare'\n}\n", encoding="utf-8"
        )
        (tmp_path / "requirements.txt").write_text("requests\n", encoding="utf-8")
        direct, _ = discover_all_dependencies(tmp_path)

        resolved = self._resolve(tmp_path, direct)
        assert sorted((d.name, d.version_constraint) for d in resolved) == [
            ("com.example:bare", ""),
            ("com.example:lib", "5.0.0"),
            ("com.example:stated", "2.0.0"),
            ("requests", ""),
        ]
        assert _requested() == []

    @respx.mock
    def test_dependency_with_an_origin_is_left_as_it_is(self, tmp_path: Path):
        # A system-scoped dependency is a local file: no managed version is
        # looked up for it, though the parent manages one.
        _reactor(
            tmp_path,
            root_body=_managed(_dependency("lib", "5.0.0")),
            module_dependencies=(
                "<dependency><groupId>com.example</groupId><artifactId>lib</artifactId>"
                "<scope>system</scope><systemPath>${basedir}/libs/lib.jar</systemPath>"
                "</dependency>"
            ),
        )
        direct, _ = discover_all_dependencies(tmp_path)
        assert [bool(d.origin) for d in direct] == [True]
        assert self._resolve(tmp_path, direct) == direct

    def test_no_pom_dependency_reads_no_file(self, tmp_path: Path):
        # Nothing to resolve: the tree is not walked for POMs.
        dep = Dependency(
            name="requests",
            version_constraint="",
            ecosystem=Ecosystem.PYTHON,
            group=DependencyGroup.PROD,
            source="requirements.txt",
        )
        assert self._resolve(tmp_path / "missing", [dep]) == [dep]

    @respx.mock
    def test_excluded_parent_directory_is_not_read(self, tmp_path: Path):
        # The in-tree parent sits in an excluded directory, so it is not one
        # of the scan's POMs; it is not published either, and the version
        # stays unresolved.
        _write(
            tmp_path / "platform" / "pom.xml",
            _pom(_coordinates("parent"), _managed(_dependency("lib", "5.0.0"))),
        )
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                _parent_block() + "<artifactId>app</artifactId>",
                f"<dependencies>{_dependency('lib')}</dependencies>",
            ),
        )
        respx.get(url__regex=rf"{_CENTRAL}/com/example/parent/.*").mock(
            return_value=httpx.Response(404)
        )
        respx.get(url__regex=r"https://(dl\.google\.com|repo\.jenkins-ci\.org)/.*").mock(
            return_value=httpx.Response(404)
        )
        excluded = frozenset({(tmp_path / "platform").resolve()})
        direct, _ = discover_all_dependencies(tmp_path, exclude_paths=excluded)
        with httpx.Client() as client:
            resolved = resolve_declared_versions(
                direct, tmp_path, include_dev=True, client=client, exclude_paths=excluded
            )
        assert [(d.name, d.version_constraint) for d in resolved] == [("com.example:lib", "")]

        # Control: with the directory in the scan, the parent supplies the version.
        with_parent, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            resolved = resolve_declared_versions(
                with_parent, tmp_path, include_dev=True, client=client
            )
        assert [(d.name, d.version_constraint) for d in resolved] == [("com.example:lib", "5.0.0")]


def _bom(artifact: str, version: str = "1.0.0", group: str = "com.example") -> str:
    return (
        f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        f"<version>{version}</version><type>pom</type><scope>import</scope></dependency>"
    )


class TestImportedBoms:
    """BOMs that import one another are each read once, and those in reach are all read."""

    def _versions(self, tmp_path: Path) -> list[str]:
        direct, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            resolved = resolve_declared_versions(direct, tmp_path, include_dev=True, client=client)
        return [dep.version_constraint for dep in resolved]

    @respx.mock
    def test_bom_that_imports_itself_is_fetched_once(self, tmp_path: Path):
        _write(
            tmp_path / "pom.xml",
            _pom(
                _coordinates("app"),
                _managed(*[_bom("bom")] * 50)
                + f"<dependencies>{_dependency('lib')}</dependencies>",
            ),
        )
        route = _serve_pom(
            "com/example", "bom", "1.0.0", _pom(_coordinates("bom"), _managed(*[_bom("bom")] * 50))
        )
        assert self._versions(tmp_path) == [""]
        assert route.call_count == 1

    @respx.mock
    def test_local_bom_that_imports_itself(self, tmp_path: Path):
        _write(
            tmp_path / "pom.xml",
            _pom(
                _coordinates("bom"),
                _managed(*[_bom("bom")] * 50)
                + f"<dependencies>{_dependency('lib')}</dependencies>",
            ),
        )
        assert self._versions(tmp_path) == [""]
        assert _requested() == []

    @respx.mock
    def test_bom_reached_again_with_more_levels_left(self, tmp_path: Path):
        # bom0 → bom1 → … → bom4 ends at the depth limit, one level above the
        # BOM that manages the version. The second import leads there.
        for level in range(6):
            _serve_pom(
                "com/example",
                f"bom{level}",
                "1.0.0",
                _pom(_coordinates(f"bom{level}"), _managed(_bom(f"bom{level + 1}"))),
            )
        _serve_pom(
            "com/example",
            "bom6",
            "1.0.0",
            _pom(_coordinates("bom6"), _managed(_dependency("lib", "2.5.0"))),
        )
        _write(
            tmp_path / "pom.xml",
            _pom(
                _coordinates("app"),
                _managed(_bom("bom0"), _bom("bom4"))
                + f"<dependencies>{_dependency('lib')}</dependencies>",
            ),
        )
        assert self._versions(tmp_path) == ["2.5.0"]

    @respx.mock
    @pytest.mark.parametrize("version", ["", "${lib.version}"])
    def test_no_request_for_a_coordinate_with_an_unknown_property(
        self, tmp_path: Path, version: str
    ):
        _write(
            tmp_path / "pom.xml",
            _pom(
                _parent_block(group="${unknown}") + "<artifactId>app</artifactId>",
                _managed(_bom("bom", group="${unknown}"), _bom("${unknown}"))
                + f"<dependencies>{_dependency('lib', version)}</dependencies>",
            ),
        )
        assert self._versions(tmp_path) == [version]
        assert respx.calls.call_count == 0


_PLATFORM = ("org/platform", "platform", "1.0.0")


def _app(tmp_path: Path, body: str) -> None:
    """A project whose parent is the published ``org.platform:platform``."""
    _write(
        tmp_path / "pom.xml",
        _pom(_parent_block("platform", "org.platform") + "<artifactId>app</artifactId>", body),
    )


def _serve_platform(body: str) -> respx.Route:
    return _serve_pom(*_PLATFORM, _pom(_coordinates("platform", "org.platform"), body))


def _depends(*entries: str) -> str:
    return f"<dependencies>{''.join(entries)}</dependencies>"


def _property(name: str, value: str) -> str:
    return f"<properties><{name}>{value}</{name}></properties>"


def _serve(*coordinates: str, license_id: str = "MIT") -> None:
    """Serve each ``artifact@version``, without dependencies of its own."""
    for coordinate in coordinates:
        artifact, version = coordinate.split("@")
        _serve_artifact(artifact, version, license_id)
        _serve_graph(artifact, version)


def _found(report: dict) -> list[tuple[str, str, str, str]]:
    return sorted(
        (
            dep["name"].removeprefix("com.example:"),
            dep["resolved_version"],
            dep["group"],
            dep["source"],
        )
        for dep in report["dependencies"]
    )


def _gap_reasons(report: dict) -> list[tuple[str, str]]:
    return sorted((gap["path"], gap["reason"]) for gap in report["diagnostics"])


class TestPropertyOfTheProject:
    """Maven inherits first and expands afterwards, so the project's own value counts."""

    @_MODES
    @respx.mock
    def test_in_what_an_in_tree_parent_manages(self, tmp_path: Path, mode: str):
        _write(
            tmp_path / "pom.xml",
            _pom(
                _coordinates("parent"),
                _property("lib.version", "1.0.0")
                + _managed(_dependency("lib", "${lib.version}"))
                + _depends(_dependency("tool", "${lib.version}")),
            ),
        )
        for name, own in (("own", _property("lib.version", "2.0.0")), ("plain", "")):
            _write(
                tmp_path / name / "pom.xml",
                _pom(
                    _parent_block() + f"<artifactId>{name}</artifactId>",
                    own + _depends(_dependency("lib")),
                ),
            )
        _serve("lib@1.0.0", "lib@2.0.0", "tool@1.0.0", "tool@2.0.0")
        # The same goes for a dependency that the module inherits.
        assert _found(_scan(tmp_path, mode)) == [
            ("lib", "1.0.0", "prod", "plain/pom.xml"),
            ("lib", "2.0.0", "prod", "own/pom.xml"),
            ("tool", "1.0.0", "prod", "pom.xml"),
            ("tool", "2.0.0", "prod", "own/pom.xml"),
        ]

    @_MODES
    @pytest.mark.parametrize("through", ["parent", "grandparent", "bom"])
    @respx.mock
    def test_in_what_a_published_parent_manages(self, tmp_path: Path, mode: str, through: str):
        _app(tmp_path, _property("lib.version", "2.0.0") + _depends(_dependency("lib")))
        managed = _managed(_dependency("lib", "${lib.version}"))
        if through == "bom":
            managed = _managed(_bom("bom", "${lib.version}"))
            for version, manages in (("1.0.0", "1.0.0"), ("2.0.0", "2.0.0")):
                _serve_pom(
                    "com/example",
                    "bom",
                    version,
                    _pom(_coordinates("bom"), _managed(_dependency("lib", manages))),
                )
        platform = _property("lib.version", "1.0.0") + managed
        if through == "grandparent":
            _serve_pom(
                "org/platform",
                "base",
                "1.0.0",
                _pom(_coordinates("base", "org.platform"), platform),
            )
            platform = _parent_block("base", "org.platform")
        _serve_platform(platform)
        _serve("lib@1.0.0")
        _serve("lib@2.0.0", license_id="ISC")
        assert _rows(_scan(tmp_path, mode)) == {"com.example:lib": ("2.0.0", "ISC", [])}

    @respx.mock
    def test_version_of_the_project_in_what_a_parent_manages(self, tmp_path: Path):
        # ``${project.version}`` too is the project's, not the parent's.
        _write(
            tmp_path / "pom.xml",
            _pom(
                _parent_block("platform", "org.platform")
                + "<artifactId>app</artifactId><version>2.0.0</version>",
                _depends(_dependency("lib")),
            ),
        )
        _serve_platform(_managed(_dependency("lib", "${project.version}")))
        _serve("lib@2.0.0")
        assert _found(_scan(tmp_path, "--transitive")) == [("lib", "2.0.0", "prod", "pom.xml")]

    @respx.mock
    def test_is_not_seen_by_an_imported_bom(self, tmp_path: Path):
        # An import takes the finished entries of the BOM.
        _write(
            tmp_path / "pom.xml",
            _pom(
                _coordinates("app"),
                _property("lib.version", "2.0.0")
                + _managed(_bom("bom"))
                + _depends(_dependency("lib")),
            ),
        )
        _serve_pom(
            "com/example",
            "bom",
            "1.0.0",
            _pom(
                _coordinates("bom"),
                _property("lib.version", "1.0.0") + _managed(_dependency("lib", "${lib.version}")),
            ),
        )
        _serve("lib@1.0.0")
        _serve("lib@2.0.0", license_id="ISC")
        assert _rows(_scan(tmp_path, "--transitive")) == {"com.example:lib": ("1.0.0", "MIT", [])}


class TestManagedEntriesInMavensOrder:
    @_MODES
    @respx.mock
    def test_entry_of_the_parent_before_an_import_of_the_project(self, tmp_path: Path, mode: str):
        _app(tmp_path, _managed(_bom("bom")) + _depends(_dependency("lib"), _dependency("other")))
        _serve_platform(_managed(_dependency("lib", "2.0.0")))
        _serve_pom(
            "com/example",
            "bom",
            "1.0.0",
            _pom(
                _coordinates("bom"),
                _managed(_dependency("lib", "1.0.0"), _dependency("other", "1.0.0")),
            ),
        )
        _serve("lib@1.0.0", "lib@2.0.0", "other@1.0.0")
        assert _found(_scan(tmp_path, mode)) == [
            ("lib", "2.0.0", "prod", "pom.xml"),
            ("other", "1.0.0", "prod", "pom.xml"),
        ]

    @respx.mock
    def test_entry_of_a_profile_with_an_unknown_version_is_passed_over(self, tmp_path: Path):
        managed = _managed(_dependency("lib", "${unknown}"))
        _app(
            tmp_path,
            f"<profiles><profile>{managed}</profile></profiles>" + _depends(_dependency("lib")),
        )
        _serve_platform(_managed(_dependency("lib", "2.0.0")))
        _serve("lib@2.0.0")
        assert _found(_scan(tmp_path, "--transitive")) == [("lib", "2.0.0", "prod", "pom.xml")]

    @respx.mock
    def test_first_import_decides(self, tmp_path: Path):
        # The project's own import comes before its parent's, and the first
        # of two before the second. A BOM has the entries of its own parent.
        _app(
            tmp_path,
            _managed(_bom("first"), _bom("second")) + _depends(_dependency("lib")),
        )
        _serve_platform(_managed(_bom("third")))
        _serve_pom(
            "com/example",
            "first",
            "1.0.0",
            _pom(_parent_block("base") + "<artifactId>first</artifactId>"),
        )
        for artifact, version in (("base", "1.0.0"), ("second", "2.0.0"), ("third", "3.0.0")):
            _serve_pom(
                "com/example",
                artifact,
                "1.0.0",
                _pom(_coordinates(artifact), _managed(_dependency("lib", version))),
            )
        _serve("lib@1.0.0")
        assert _found(_scan(tmp_path, "--transitive")) == [("lib", "1.0.0", "prod", "pom.xml")]

    @respx.mock
    def test_bom_that_is_not_served_is_a_gap(self, tmp_path: Path):
        # It is the first to be asked, so the second one's version is a guess.
        _app(tmp_path, _managed(_bom("missing"), _bom("bom")) + _depends(_dependency("lib")))
        _serve_platform("")
        _serve_pom(
            "com/example",
            "bom",
            "1.0.0",
            _pom(_coordinates("bom"), _managed(_dependency("lib", "1.0.0"))),
        )
        respx.get(url__regex=r".*/missing-1\.0\.0\.pom").mock(return_value=httpx.Response(404))
        _serve("lib@1.0.0")
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == [("lib", "1.0.0", "prod", "pom.xml")]
        ((path, reason),) = _gap_reasons(report)
        assert (path, "com.example:missing:1.0.0" in reason) == ("pom.xml", True)


def _profile(body: str) -> str:
    return f"<profiles><profile>{body}</profile></profiles>"


class TestScopeThatABomManages:
    """A dependency that states no scope has the one of the entry that manages it.

    A BOM that need not be the one that applies gives none: the dependency
    then counts as production.
    """

    _TESTED = _managed(_dependency("lib", "1.0.0", "test"))
    _SHIPPED = _managed(_dependency("lib", "1.0.0"))

    def _groups(self, tmp_path: Path, mode: str, body: str, **boms: str) -> tuple[list, dict]:
        """The rows of a project with ``body``, and the report, with each BOM served."""
        _write(tmp_path / "pom.xml", _pom(_coordinates("app"), body))
        for artifact, content in boms.items():
            _serve_pom("com/example", artifact, "1.0.0", _pom(_coordinates(artifact), content))
        respx.get(url__regex=r".*/missing-1\.0\.0\.pom").mock(return_value=httpx.Response(404))
        _serve("lib@1.0.0")
        report = _scan(tmp_path, mode, "--dev")
        assert [row[:2] for row in _found(report)] == [("lib", "1.0.0")]
        return [group for _, _, group, _ in _found(report)], report

    @_MODES
    @pytest.mark.parametrize("version", ["", "1.0.0"])
    @respx.mock
    def test_is_the_scope_of_the_dependency(self, tmp_path: Path, mode: str, version: str):
        body = _managed(_bom("bom")) + _depends(_dependency("lib", version))
        assert self._groups(tmp_path, mode, body, bom=self._TESTED)[0] == ["dev"]
        assert _found(_scan(tmp_path, mode)) == []

    @pytest.mark.parametrize(
        ("managed", "scope", "group"),
        [
            # The dependency's own scope, and an entry of the POM's own, come first.
            ("", "compile", "prod"),
            (_dependency("lib", "1.0.0"), "", "prod"),
            (_dependency("lib", "1.0.0", "provided"), "", "dev"),
        ],
    )
    @respx.mock
    def test_after_what_the_pom_says(self, tmp_path: Path, managed: str, scope: str, group: str):
        body = _managed(_bom("bom"), managed) + _depends(_dependency("lib", scope=scope))
        assert self._groups(tmp_path, "--transitive", body, bom=self._TESTED)[0] == [group]

    @pytest.mark.parametrize(
        ("boms", "group"),
        [
            # The first import with an entry decides, with a scope or without.
            ({"first": _TESTED, "second": _SHIPPED}, "dev"),
            ({"first": _SHIPPED, "second": _TESTED}, "prod"),
            ({"first": "", "second": _TESTED}, "dev"),
            # A BOM has the entries of its parent, then those it imports.
            ({"first": _managed(_bom("inner")), "second": _SHIPPED, "inner": _TESTED}, "dev"),
            (
                {
                    "first": _property("phase", "test")
                    + _managed(_dependency("lib", "1.0.0", "${phase}")),
                    "second": "",
                },
                "dev",
            ),
            # One that a profile of the BOM manages applies in some builds only.
            ({"first": _profile(_TESTED), "second": ""}, "prod"),
        ],
    )
    @respx.mock
    def test_first_entry_decides(self, tmp_path: Path, boms: dict, group: str):
        body = _managed(_bom("first"), _bom("second")) + _depends(_dependency("lib"))
        assert self._groups(tmp_path, "--transitive", body, **boms)[0] == [group]

    @respx.mock
    def test_of_a_bom_that_a_profile_imports_is_not_applied(self, tmp_path: Path):
        body = _profile(_managed(_bom("bom"))) + _depends(_dependency("lib"))
        assert self._groups(tmp_path, "--transitive", body, bom=self._TESTED)[0] == ["prod"]

    @pytest.mark.parametrize(
        "unread",
        [
            _bom("missing"),
            # What cannot be read is the parent, or an import, of the first BOM.
            _bom("inherits"),
            _bom("imports"),
        ],
    )
    @respx.mock
    def test_after_a_bom_that_is_not_served_is_not_applied(self, tmp_path: Path, unread: str):
        _serve_pom(
            "com/example",
            "inherits",
            "1.0.0",
            _pom(_parent_block("missing") + "<artifactId>inherits</artifactId>"),
        )
        body = _managed(unread, _bom("bom")) + _depends(_dependency("lib", "1.0.0"))
        boms = {"bom": self._TESTED, "imports": _managed(_bom("missing"))}
        groups, report = self._groups(tmp_path, "--transitive", body, **boms)
        assert groups == ["prod"]
        # The version is known, and nothing is missing from the report.
        assert _gap_reasons(report) == []

    @respx.mock
    def test_of_a_local_jar(self, tmp_path: Path):
        entry = _dependency("lib", "1.0.0", "system").replace(
            "</dependency>", "<systemPath>/opt/lib.jar</systemPath></dependency>"
        )
        _serve_pom("com/example", "bom", "1.0.0", _pom(_coordinates("bom"), _managed(entry)))
        _write(
            tmp_path / "pom.xml",
            _pom(_coordinates("app"), _managed(_bom("bom")) + _depends(_dependency("lib"))),
        )
        (row,) = _scan(tmp_path, "--transitive", "--dev")["dependencies"]
        assert (row["group"], row["origin"], row["resolved_version"]) == (
            "dev",
            "/opt/lib.jar",
            "",
        )


class TestBesideAGradleLockfile:
    """The lockfile of a Gradle build says nothing of the version that Maven builds."""

    @staticmethod
    def _project(
        tmp_path: Path, declared: str, locked: str, managed: str = _dependency("lib", "1.0.0")
    ) -> None:
        _reactor(
            tmp_path,
            root_body=_property("lib.version", "1.0.0") + _managed(managed),
            module_dependencies=declared,
        )
        coordinate = f"com.example:lib:{locked}"
        _write(tmp_path / "tool" / "build.gradle", f"dependencies {{ api '{coordinate}' }}\n")
        _write(tmp_path / "tool" / "gradle.lockfile", f"{coordinate}=runtimeClasspath\nempty=\n")

    @_MODES
    @pytest.mark.parametrize("stated", ["", "${lib.version}", "1.0.0", "[1.0.0]"])
    # Gradle takes 1.0.0 for a minimum, and can take a prerelease of its own accord.
    @pytest.mark.parametrize("locked", ["2.0.0", "2.0.0-rc1", "1.0.0-rc1", "1.0"])
    @respx.mock
    def test_version_of_a_pom_is_a_row_beside_the_locked_one(
        self, tmp_path: Path, mode: str, stated: str, locked: str
    ):
        self._project(tmp_path, _dependency("lib", stated), locked)
        _serve_artifact("lib", "1.0.0", "GPL-3.0-only")
        _serve_artifact("lib", locked, "MIT")
        _serve_artifact("child", "3.0.0", "ISC")
        if mode == "--transitive":
            _serve_graph("lib", "1.0.0", ("child", "3.0.0"))
        result, report = _check_json(tmp_path, mode)
        rows = [
            ("lib", "1.0.0", "prod", "app/pom.xml"),
            ("lib", locked, "prod", "tool/build.gradle"),
        ]
        if mode == "--transitive":
            rows.append(("child", "3.0.0", "prod", ""))
        assert _found(report) == sorted(rows)
        assert result.exit_code == 1

    @respx.mock
    def test_locked_version_that_the_pom_names_covers_it(self, tmp_path: Path):
        self._project(tmp_path, _dependency("lib"), "1.0.0")
        _serve_artifact("lib", "1.0.0", "MIT")
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == [("lib", "1.0.0", "prod", "app/pom.xml")]
        assert not [url for url in _requested() if url.endswith(":dependencies")]

    @_MODES
    @pytest.mark.parametrize("stated", ["", "${undefined}", "[1.0.0,3.0.0)", "LATEST"])
    @respx.mock
    def test_pom_that_names_no_version_is_an_unknown_row(
        self, tmp_path: Path, mode: str, stated: str
    ):
        self._project(tmp_path, _dependency("lib", stated), "2.0.0", managed="")
        _serve_artifact("lib", "2.0.0", "MIT")
        assert _found(_scan(tmp_path, mode)) == [
            ("lib", "", "prod", "app/pom.xml"),
            ("lib", "2.0.0", "prod", "tool/build.gradle"),
        ]

    @respx.mock
    def test_local_jar_of_a_pom_leaves_the_locked_package_on_the_registry(self, tmp_path: Path):
        jar = _dependency("lib", "1.0.0", "system").replace(
            "</dependency>", "<systemPath>${basedir}/lib.jar</systemPath></dependency>"
        )
        self._project(tmp_path, jar, "2.0.0")
        _write(tmp_path / "tool" / "build.gradle", "")
        _write(tmp_path / "tool" / "gradle.lockfile", "com.example:lib:2.0.0=checkstyle\n")
        _serve_artifact("lib", "2.0.0", "MIT")
        report = _scan(tmp_path, "--transitive", "--dev")
        assert {
            (d["origin"], d["resolved_version"], d["license"]) for d in report["dependencies"]
        } == {
            ("", "2.0.0", "MIT"),
            ("${basedir}/lib.jar", "", "UNKNOWN"),
        }


class TestVersionOfAPomInTheTree:
    """A POM of the tree is the parent, the BOM, or the module of its own version only.

    A reference to another version is to the published artifact, as in Maven.
    """

    def _platform(self, tmp_path: Path, version: str, properties: str = "") -> None:
        """A POM of the tree that manages version 1.0.0 of the library, where Central's has 2.0.0"""
        _write(
            tmp_path / "platform" / "pom.xml",
            _pom(
                _coordinates("platform", version=version),
                properties + _managed(_dependency("lib", "1.0.0")),
            ),
        )
        _serve_pom(
            "com/example",
            "platform",
            "9.0.0",
            _pom(_coordinates("platform", version="9.0.0"), _managed(_dependency("lib", "2.0.0"))),
        )
        _serve("lib@1.0.0", "lib@2.0.0")

    _REFERENCES = pytest.mark.parametrize(
        ("own", "reference", "version"),
        [
            ("1.0.0", "1.0.0", "1.0.0"),
            ("1.0.0", "9.0.0", "2.0.0"),
            # Either side can name the version by a property.
            ("${revision}", "1.5.0", "1.0.0"),
            ("1.5.0", "${revision}", "1.0.0"),
            ("${revision}", "9.0.0", "2.0.0"),
            ("1.5.0", "[1.0.0,2.0.0)", "1.0.0"),
        ],
    )
    _REVISION = _property("revision", "1.5.0")

    @_MODES
    @_REFERENCES
    @respx.mock
    def test_parent(self, tmp_path: Path, mode: str, own: str, reference: str, version: str):
        self._platform(tmp_path, own, self._REVISION)
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                _parent_block("platform", version=reference) + "<artifactId>app</artifactId>",
                self._REVISION + _depends(_dependency("lib")),
            ),
        )
        report = _scan(tmp_path, mode)
        assert _found(report) == [("lib", version, "prod", "app/pom.xml")]
        assert _gap_reasons(report) == []

    @_MODES
    @_REFERENCES
    @respx.mock
    def test_bom(self, tmp_path: Path, mode: str, own: str, reference: str, version: str):
        self._platform(tmp_path, own, self._REVISION)
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                _coordinates("app"),
                self._REVISION
                + _managed(_bom("platform", version=reference))
                + _depends(_dependency("lib")),
            ),
        )
        assert _found(_scan(tmp_path, mode)) == [("lib", version, "prod", "app/pom.xml")]

    @_MODES
    @respx.mock
    def test_parent_named_by_a_property_it_defines(self, tmp_path: Path, mode: str):
        # The module does not know the property before its parent is found.
        self._platform(tmp_path, "${revision}", self._REVISION)
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                _parent_block("platform", version="${revision}") + "<artifactId>app</artifactId>",
                _depends(_dependency("lib"), _dependency("web", "${project.version}")),
            ),
        )
        _write(tmp_path / "web" / "pom.xml", _pom(_coordinates("web", version="1.5.0")))
        # A POM in the directory above that has the name and another version.
        _write(tmp_path / "pom.xml", _pom(_coordinates("platform", version="3.0.0")))
        assert _found(_scan(tmp_path, mode)) == [("lib", "1.0.0", "prod", "app/pom.xml")]

    @_MODES
    @respx.mock
    def test_parent_that_is_not_served_is_a_gap(self, tmp_path: Path, mode: str):
        self._platform(tmp_path, "1.0.0")
        respx.get(url__regex=r".*/platform-8\.0\.0\.pom").mock(return_value=httpx.Response(404))
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                _parent_block("platform", version="8.0.0") + "<artifactId>app</artifactId>",
                _depends(_dependency("lib", "1.0.0")),
            ),
        )
        assert _gap_reasons(_scan(tmp_path, mode)) == [
            (
                "app/pom.xml",
                "holds a reference to the parent POM com.example:platform:8.0.0, which is not "
                "read; dependencies may be missing or incomplete",
            )
        ]

    @_MODES
    @respx.mock
    def test_dependency(self, tmp_path: Path, mode: str):
        _write(tmp_path / "core" / "pom.xml", _pom(_coordinates("core", version="2.0.0")))
        for module, version in (("app", "2.0.0"), ("tool", "1.0.0")):
            _write(
                tmp_path / module / "pom.xml",
                _pom(_coordinates(module), _depends(_dependency("core", version))),
            )
        _serve("core@1.0.0")
        assert _found(_scan(tmp_path, mode)) == [("core", "1.0.0", "prod", "tool/pom.xml")]

    @_MODES
    @respx.mock
    def test_dependency_at_the_version_that_a_bom_manages(self, tmp_path: Path, mode: str):
        _write(tmp_path / "core" / "pom.xml", _pom(_coordinates("core", version="2.0.0")))
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(_coordinates("app"), _managed(_bom("bom")) + _depends(_dependency("core"))),
        )
        _serve_pom(
            "com/example",
            "bom",
            "1.0.0",
            _pom(_coordinates("bom"), _managed(_dependency("core", "1.0.0"))),
        )
        _serve("core@1.0.0")
        assert _found(_scan(tmp_path, mode)) == [("core", "1.0.0", "prod", "app/pom.xml")]

    @_MODES
    @respx.mock
    def test_module_at_the_version_that_a_published_parent_defines(self, tmp_path: Path, mode: str):
        _serve_pom(
            "com/example", "org", "1.0.0", _pom(_coordinates("org"), _property("line", "4.0.0"))
        )
        named = _parent_block("org") + "<version>${line}</version>"
        _write(tmp_path / "core" / "pom.xml", _pom(f"{named}<artifactId>core</artifactId>"))
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                f"{named}<artifactId>app</artifactId>",
                _depends(_dependency("core", "${project.version}")),
            ),
        )
        assert _found(_scan(tmp_path, mode)) == []

    @_MODES
    @respx.mock
    def test_module_that_leaves_its_version_to_its_parent(self, tmp_path: Path, mode: str):
        # The model of Maven 4 infers what a POM does not repeat of its parent.
        parent = "<parent><groupId>com.example</groupId><artifactId>parent</artifactId></parent>"
        _write(tmp_path / "pom.xml", _pom(_coordinates("parent", version="3.0.0")))
        _write(tmp_path / "core" / "pom.xml", _pom(f"{parent}<artifactId>core</artifactId>"))
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                f"{parent}<artifactId>app</artifactId>",
                _depends(_dependency("core", "${project.version}"), _dependency("core", "3.0.0")),
            ),
        )
        assert _found(_scan(tmp_path, mode)) == []

    @respx.mock
    def test_what_a_dependency_requires(self, tmp_path: Path):
        _write(tmp_path / "core" / "pom.xml", _pom(_coordinates("core", version="2.0.0")))
        _write(tmp_path / "web" / "pom.xml", _pom(_coordinates("web", version="2.0.0")))
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(_coordinates("app"), _depends(_dependency("lib", "1.0.0"))),
        )
        _serve("lib@1.0.0", "core@1.0.0")
        _serve_graph("lib", "1.0.0", ("core", "1.0.0"), ("web", "2.0.0"))
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == [
            ("core", "1.0.0", "prod", ""),
            ("lib", "1.0.0", "prod", "app/pom.xml"),
        ]

    @respx.mock
    def test_module_that_a_pom_declares_comes_before_what_a_dependency_requires(
        self, tmp_path: Path
    ):
        _write(tmp_path / "core" / "pom.xml", _pom(_coordinates("core", version="2.0.0")))
        _write(
            tmp_path / "app" / "pom.xml",
            _pom(
                _coordinates("app"),
                _depends(_dependency("lib", "1.0.0"), _dependency("core", "2.0.0")),
            ),
        )
        _serve("lib@1.0.0")
        _serve_graph("lib", "1.0.0", ("core", "1.0.0"))
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == [("lib", "1.0.0", "prod", "app/pom.xml")]

    @respx.mock
    def test_parent_of_a_test_fixture_named_by_the_version_it_expands_to(self, tmp_path: Path):
        # Neither POM is a module: the parent is the one in the directory above.
        fixture = tmp_path / "src" / "it" / "sample"
        _write(
            fixture / "pom.xml",
            _pom(
                _coordinates("platform", version="${revision}"),
                self._REVISION + _managed(_dependency("lib", "1.0.0")),
            ),
        )
        _write(
            fixture / "app" / "pom.xml",
            _pom(
                _parent_block("platform", version="1.5.0") + "<artifactId>app</artifactId>",
                _depends(_dependency("lib")),
            ),
        )
        _serve("lib@1.0.0")
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == [("lib", "1.0.0", "prod", "src/it/sample/app/pom.xml")]


class TestInheritedDependencies:
    """What a parent declares in ``<dependencies>`` is a dependency of the project."""

    @_MODES
    @respx.mock
    def test_of_a_published_parent(self, tmp_path: Path, mode: str):
        # The project declares nothing itself.
        _app(tmp_path, _property("lib.version", "2.0.0"))
        _serve_platform(
            _property("lib.version", "1.0.0")
            + _managed(_dependency("checked", "3.0.0", scope="test"))
            + _depends(_dependency("lib", "${lib.version}"), _dependency("checked"))
        )
        _serve("lib@2.0.0", "checked@3.0.0")
        lib = ("lib", "2.0.0", "prod", "pom.xml")
        assert _found(_scan(tmp_path, mode)) == [lib]
        assert _found(_scan(tmp_path, mode, "--dev")) == [
            ("checked", "3.0.0", "dev", "pom.xml"),
            lib,
        ]

    @respx.mock
    def test_nearer_declaration_replaces_it(self, tmp_path: Path):
        # One for another file of the artifact does not, and neither does one
        # that applies only while its profile is active.
        in_profile = _depends(_dependency("extra", "2.0.0"))
        profile = f"<profiles><profile>{in_profile}</profile></profiles>"
        tests_jar = _dependency("jar", "2.0.0").replace("</d", "<type>test-jar</type></d")
        _app(tmp_path, _depends(_dependency("lib", "2.0.0"), tests_jar) + profile)
        _serve_platform(
            _depends(
                _dependency("lib", "1.0.0"),
                _dependency("jar", "1.0.0"),
                _dependency("extra", "1.0.0"),
            )
        )
        rows = ("extra@1.0.0", "extra@2.0.0", "jar@1.0.0", "jar@2.0.0", "lib@2.0.0")
        _serve(*rows)
        found = _found(_scan(tmp_path, "--transitive"))
        assert tuple(f"{name}@{version}" for name, version, *_ in found) == rows

    @_MODES
    @respx.mock
    def test_of_a_parent_that_is_not_served_are_a_gap(self, tmp_path: Path, mode: str):
        # The module inherits through the root, where the parent is named.
        _app(tmp_path, _depends(_dependency("lib", "1.0.0")))
        _write(
            tmp_path / "module" / "pom.xml",
            _pom(_parent_block("app", "org.platform") + "<artifactId>module</artifactId>"),
        )
        respx.get(url__regex=r".*/platform-1\.0\.0\.pom").mock(return_value=httpx.Response(404))
        _serve("lib@1.0.0")
        report = _scan(tmp_path, mode)
        assert _found(report) == [("lib", "1.0.0", "prod", "pom.xml")]
        assert _gap_reasons(report) == [
            (
                "pom.xml",
                "holds a reference to the parent POM org.platform:platform:1.0.0, which is not "
                "read; dependencies may be missing or incomplete",
            )
        ]
        result, _ = _check_json(tmp_path, mode)
        assert result.exit_code == 1

    @_MODES
    @respx.mock
    def test_on_a_module_of_the_project_are_no_rows(self, tmp_path: Path, mode: str):
        # The BOM could manage another version of the module, and does not.
        bom = _serve_pom("com/example", "bom", "1.0.0", _pom(_coordinates("bom")))
        _reactor(
            tmp_path,
            root_body=_managed(_bom("bom")) + _depends(_dependency("core")),
            module_dependencies="",
        )
        _write(tmp_path / "core" / "pom.xml", _pom(_coordinates("core")))
        assert _found(_scan(tmp_path, mode)) == []
        assert _requested() == [str(call.request.url) for call in bom.calls]

    @respx.mock
    def test_that_cannot_be_named_are_a_gap(self, tmp_path: Path):
        _app(tmp_path, "")
        _serve_platform(_depends(_dependency("lib_${unknown}", "1.0.0")))
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == []
        assert [path for path, _ in _gap_reasons(report)] == ["pom.xml"]

    @respx.mock
    def test_of_a_parent_beyond_the_depth_limit_are_a_gap(self, tmp_path: Path):
        # Each POM is the parent of the one in the directory below it.
        directory = tmp_path
        for level in range(8):
            _write(
                directory / "pom.xml",
                _pom(
                    (_parent_block(f"m{level - 1}") if level else "") + _coordinates(f"m{level}"),
                    "" if level else _depends(_dependency("lib", "1.0.0")),
                ),
            )
            directory /= "sub"
        _serve("lib@1.0.0")
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == [("lib", "1.0.0", "prod", "pom.xml")]
        assert [path for path, _ in _gap_reasons(report)] == [
            "/".join(["sub"] * level + ["pom.xml"]) for level in (6, 7)
        ]

    @respx.mock
    def test_parent_of_a_test_fixture_is_the_pom_above_it(self, tmp_path: Path):
        # The fixture is no module of the project, whose POM has the same name.
        _write(tmp_path / "pom.xml", _pom(_coordinates("parent")))
        fixture = tmp_path / "src" / "it" / "sample"
        _write(
            fixture / "pom.xml",
            _pom(_coordinates("parent"), _managed(_dependency("lib", "1.0.0"))),
        )
        _write(
            fixture / "app" / "pom.xml",
            _pom(_parent_block() + "<artifactId>app</artifactId>", _depends(_dependency("lib"))),
        )
        _serve("lib@1.0.0")
        report = _scan(tmp_path, "--transitive")
        assert _found(report) == [("lib", "1.0.0", "prod", "src/it/sample/app/pom.xml")]
        assert _gap_reasons(report) == []


class TestModulesWithDifferentParents:
    @_MODES
    @respx.mock
    def test_each_declaration_goes_through_its_own_chain(self, tmp_path: Path, mode: str):
        for name, version in (("one", "1.0.0"), ("two", "2.0.0")):
            _write(
                tmp_path / name / "pom.xml",
                _pom(
                    _parent_block(f"base-{name}", "org.platform")
                    + f"<artifactId>{name}</artifactId>",
                    _depends(_dependency("lib"), _dependency("tool", "${tool.version}")),
                ),
            )
            _serve_pom(
                "org/platform",
                f"base-{name}",
                "1.0.0",
                _pom(
                    _coordinates(f"base-{name}", "org.platform"),
                    _property("tool.version", version) + _managed(_dependency("lib", version)),
                ),
            )
        _serve("lib@1.0.0", "lib@2.0.0", "tool@1.0.0", "tool@2.0.0")
        assert _found(_scan(tmp_path, mode)) == [
            ("lib", "1.0.0", "prod", "one/pom.xml"),
            ("lib", "2.0.0", "prod", "two/pom.xml"),
            ("tool", "1.0.0", "prod", "one/pom.xml"),
            ("tool", "2.0.0", "prod", "two/pom.xml"),
        ]

    def test_discovery_keeps_both(self, tmp_path: Path):
        for name in ("one", "two"):
            _write(
                tmp_path / name / "pom.xml",
                _pom(
                    _parent_block(f"base-{name}") + f"<artifactId>{name}</artifactId>",
                    _depends(_dependency("lib"), _dependency("stated", "1.0.0")),
                ),
            )
        # A Gradle build settles its versions in another way again.
        _write(tmp_path / "build.gradle", "dependencies { api 'com.example:lib' }\n")
        direct, _ = discover_all_dependencies(tmp_path)
        assert [(d.name, d.source) for d in direct] == [
            ("com.example:lib", "one/pom.xml"),
            ("com.example:stated", "one/pom.xml"),
            ("com.example:lib", "two/pom.xml"),
            ("com.example:lib", "build.gradle"),
        ]
