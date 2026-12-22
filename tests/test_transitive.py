"""Tests for the transitive dependency orchestrator (`licenseal.transitive`)."""

from __future__ import annotations

import json
import re
import textwrap
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
import respx

from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import collect_read_diagnostics
from licenseal.models import Dependency, DependencyGroup, Ecosystem
from licenseal.resolvers.http import RegistryCache, fetch_registry_json
from licenseal.resolvers.maven_central import _MAX_PARENT_DEPTH
from licenseal.transitive import (
    _MAX_BOM_DEPTH,
    _dedupe,
    _resolve_java_transitive,
    _resolve_version,
    _walk_registry,
    resolve_transitive,
)
from tests._helpers import _check_json, _file_diagnostics, _java_dep, _resolve


def _seed(name: str, ecosystem: Ecosystem, version: str = "") -> Dependency:
    return Dependency(
        name=name,
        version_constraint=f"=={version}" if version else "",
        ecosystem=ecosystem,
        group=DependencyGroup.PROD,
    )


def _go_direct(name: str, version: str = "v1.0.0") -> Dependency:
    """A direct Go requirement as discovery emits it: go.mod's version, verbatim."""
    return Dependency(name=name, version_constraint=version, ecosystem=Ecosystem.GO)


# ----------------------------------------------------------------------- helpers


def _pypi_version(name: str, version: str, requires_dist: list[str] | None = None) -> dict:
    return {
        "info": {
            "name": name,
            "version": version,
            "license": "MIT",
            "classifiers": [],
            "requires_dist": requires_dist or [],
        }
    }


def _pypi_project(name: str, latest: str) -> dict:
    return {
        "info": {"name": name, "version": latest, "classifiers": []},
        "releases": {latest: [{}]},
    }


def _npm_version(
    name: str,
    version: str,
    dependencies: dict | None = None,
    peer: dict | None = None,
    optional: dict | None = None,
) -> dict:
    payload = {"name": name, "version": version, "license": "MIT"}
    if dependencies:
        payload["dependencies"] = dependencies
    if peer:
        payload["peerDependencies"] = peer
    if optional:
        payload["optionalDependencies"] = optional
    return payload


# --------------------------------------------------------------------- lockfile path


class TestLockfileFirstPath:
    def test_uses_python_lockfile_when_present(self, tmp_path):
        (tmp_path / "uv.lock").write_text(
            textwrap.dedent(
                """\
                version = 1

                [[package]]
                name = "click"
                version = "8.3.3"
                dependencies = [
                    { name = "colorama" },
                ]

                [[package]]
                name = "colorama"
                version = "0.4.6"
                """
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("click", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"click", "colorama"}
        # No registry calls were needed — lockfile was the source.

    @respx.mock
    def test_yarn_classic_optional_only_subtree_resolved_from_lockfile(self, tmp_path):
        # From files on disk: the direct dependency reaches its platform
        # build only through `optionalDependencies:`, and that build has a
        # dependency of its own. The lockfile covers the root, so nothing is
        # fetched; the optional subtree must come out of the lockfile.
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "dependencies": {"bundler": "^1.0.0"}})
        )
        (tmp_path / "yarn.lock").write_text(
            textwrap.dedent(
                """\
                # yarn lockfile v1

                bundler@^1.0.0:
                  version "1.0.0"
                  optionalDependencies:
                    bundler-native "1.0.0"

                bundler-native@1.0.0:
                  version "1.0.0"
                  dependencies:
                    native-helper "^2.0.0"

                native-helper@^2.0.0:
                  version "2.3.0"
                """
            )
        )
        direct, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct, tmp_path, include_dev=False, max_depth=50, client=client
            )
        assert {(d.name, d.version_constraint, d.depth) for d in deps} == {
            ("bundler", "==1.0.0", 0),
            ("bundler-native", "==1.0.0", 1),
            ("native-helper", "==2.3.0", 1),
        }
        assert {d.direct_ancestors for d in deps if d.depth} == {("bundler",)}

    @respx.mock
    def test_pnpm_alias_target_resolved_from_lockfile(self, tmp_path):
        # From files on disk, in the v9 and v6 layouts: a transitive is
        # installed under an alias, so the dependency map names it by value.
        (tmp_path / "package.json").write_text(
            json.dumps({"name": "app", "dependencies": {"parent": "^1.0.0"}})
        )
        layouts = {
            "v9": """\
                lockfileVersion: '9.0'
                packages:
                  parent@1.0.0:
                    resolution: {integrity: sha512-fake==}
                  realchild@1.0.0:
                    resolution: {integrity: sha512-fake==}
                  '@scope/real@2.0.0':
                    resolution: {integrity: sha512-fake==}
                snapshots:
                  parent@1.0.0:
                    dependencies:
                      aliaschild: realchild@1.0.0
                  realchild@1.0.0:
                    dependencies:
                      scopedalias: '@scope/real@2.0.0'
                  '@scope/real@2.0.0': {}
                """,
            "v6": """\
                lockfileVersion: '6.0'
                packages:
                  /parent@1.0.0:
                    resolution: {integrity: sha512-fake==}
                    dependencies:
                      aliaschild: /realchild@1.0.0
                  /realchild@1.0.0:
                    resolution: {integrity: sha512-fake==}
                    dependencies:
                      scopedalias: /@scope/real@2.0.0
                  /@scope/real@2.0.0:
                    resolution: {integrity: sha512-fake==}
                """,
        }
        for layout in layouts.values():
            (tmp_path / "pnpm-lock.yaml").write_text(textwrap.dedent(layout))
            direct, _ = discover_all_dependencies(tmp_path)
            with httpx.Client() as client:
                deps = resolve_transitive(
                    direct, tmp_path, include_dev=False, max_depth=50, client=client
                )
            assert {(d.name, d.version_constraint, d.depth) for d in deps} == {
                ("parent", "==1.0.0", 0),
                ("realchild", "==1.0.0", 1),
                ("@scope/real", "==2.0.0", 1),
            }

    def test_uses_php_lockfile_when_present(self, tmp_path):
        # composer.lock embeds the full edge graph + explicit dev flag —
        # the PHP transitive path uses it without any registry calls.
        (tmp_path / "composer.json").write_text(
            json.dumps(
                {
                    "require": {"acme/lib": "^1.0"},
                    "require-dev": {"acme/test-tool": "^2.0"},
                }
            )
        )
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "acme/lib",
                            "version": "1.2.3",
                            "license": ["MIT"],
                            "require": {"acme/transitive": "^4.0"},
                        },
                        {
                            "name": "acme/transitive",
                            "version": "4.5.6",
                            "license": ["MIT"],
                        },
                    ],
                    "packages-dev": [
                        {
                            "name": "acme/test-tool",
                            "version": "2.0.0",
                            "license": ["MIT"],
                            "dev": True,
                        }
                    ],
                }
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    _seed("acme/lib", Ecosystem.PHP),
                    Dependency(
                        name="acme/test-tool",
                        version_constraint="",
                        ecosystem=Ecosystem.PHP,
                        group=DependencyGroup.DEV,
                    ),
                ],
                tmp_path,
                include_dev=True,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"acme/lib", "acme/transitive", "acme/test-tool"}
        # The transitive entry carries its ancestor attribution.
        transitive_dep = next(d for d in deps if d.name == "acme/transitive")
        assert transitive_dep.depth == 1
        assert transitive_dep.direct_ancestors == ("acme/lib",)
        # Test tool is DEV-attributed.
        test_tool = next(d for d in deps if d.name == "acme/test-tool")
        assert test_tool.group == DependencyGroup.DEV

    def test_php_lockfile_direct_dep_without_source_is_preserved(self, tmp_path):
        # When a direct PHP dep has no `source` attribute (e.g., comes from
        # a separate code path that didn't stamp it), the lockfile entry
        # still surfaces — we just don't overwrite the (empty) source.
        (tmp_path / "composer.json").write_text(json.dumps({"require": {"acme/lib": "^1.0"}}))
        (tmp_path / "composer.lock").write_text(
            json.dumps(
                {
                    "packages": [
                        {
                            "name": "acme/lib",
                            "version": "1.0.0",
                            "license": ["MIT"],
                        }
                    ]
                }
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    # Direct dep with no source — lockfile entry just passes
                    # through as-is (source stays empty).
                    Dependency(
                        name="acme/lib",
                        version_constraint="^1.0",
                        ecosystem=Ecosystem.PHP,
                        group=DependencyGroup.PROD,
                        source="",
                    )
                ],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"acme/lib"}
        lib = next(d for d in deps if d.name == "acme/lib")
        assert lib.source == ""

    @respx.mock
    def test_php_manifest_only_falls_back_to_packagist(self, tmp_path):
        # No composer.lock — the walker must hit Packagist for each direct
        # dep's transitive ``require`` map.
        (tmp_path / "composer.json").write_text(json.dumps({"require": {"acme/lib": "^1.0"}}))
        respx.get("https://repo.packagist.org/p2/acme/lib.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "packages": {
                        "acme/lib": [
                            {
                                "version": "1.2.3",
                                "license": ["MIT"],
                                "require": {
                                    "acme/transitive": "^4.0",
                                    "php": "^8.0",
                                },
                            }
                        ]
                    }
                },
            )
        )
        respx.get("https://repo.packagist.org/p2/acme/transitive.json").mock(
            return_value=httpx.Response(
                200,
                json={"packages": {"acme/transitive": [{"version": "4.5.6", "license": ["MIT"]}]}},
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    Dependency(
                        name="acme/lib",
                        version_constraint="^1.0",
                        ecosystem=Ecosystem.PHP,
                        group=DependencyGroup.PROD,
                    )
                ],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        # Manifest-only walker pulls the direct dep AND its transitive.
        assert names == {"acme/lib", "acme/transitive"}

    @respx.mock
    def test_php_registry_walk_follows_vendor_with_platform_prefix(self, tmp_path):
        # A child whose vendor starts with ``php-`` is a real package, not a
        # platform requirement: the walk must request it and report it.
        (tmp_path / "composer.json").write_text(json.dumps({"require": {"acme/lib": "^1.0"}}))
        respx.get("https://repo.packagist.org/p2/acme/lib.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "packages": {
                        "acme/lib": [
                            {
                                "version": "1.2.3",
                                "license": ["MIT"],
                                "require": {"php-vendor/client": "^2.0", "php-64bit": "*"},
                            }
                        ]
                    }
                },
            )
        )
        child_route = respx.get("https://repo.packagist.org/p2/php-vendor/client.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "packages": {"php-vendor/client": [{"version": "2.1.0", "license": ["MIT"]}]}
                },
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    Dependency(
                        name="acme/lib",
                        version_constraint="^1.0",
                        ecosystem=Ecosystem.PHP,
                        group=DependencyGroup.PROD,
                    )
                ],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        child = next(d for d in deps if d.name == "php-vendor/client")
        assert (child.depth, child.direct_ancestors) == (1, ("acme/lib",))
        assert child_route.called

    def test_uses_npm_lockfile_when_present(self, tmp_path):
        (tmp_path / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "node_modules/react": {
                            "version": "18.2.0",
                            "dependencies": {"scheduler": "^0.23.0"},
                        },
                        "node_modules/scheduler": {"version": "0.23.0"},
                    },
                }
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("react", Ecosystem.NPM)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"react", "scheduler"}


class TestLockfileCoveragePartial:
    """Direct deps declared in nested manifests that aren't covered by the
    root lockfile (e.g. ``container/agent-runner/package.json`` next to a
    root-only ``pnpm-lock.yaml``) used to be silently dropped: the lockfile
    parser only emits entries from the lockfile and the registry-walk
    fallback was skipped once ``handled.add(ecosystem)`` ran. After the fix,
    direct deps not covered by the lockfile get their own ``_walk_registry``
    BFS so their licenses and transitives are resolved.
    """

    @respx.mock
    def test_npm_lockfile_covers_some_directs_others_walked(self, tmp_path):
        # Lockfile covers `react` only; `zod` is a direct dep declared in a
        # nested package.json the lockfile never saw — must be walked.
        # Use empty version spec on `zod` (mirrors the existing npm-walker
        # test) so resolution goes through the ``/zod/latest`` path.
        (tmp_path / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "node_modules/react": {"version": "18.2.0"},
                    },
                }
            )
        )
        respx.get("https://registry.npmjs.org/zod/latest").mock(
            return_value=httpx.Response(200, json=_npm_version("zod", "3.22.0"))
        )
        respx.get("https://registry.npmjs.org/zod/3.22.0").mock(
            return_value=httpx.Response(
                200, json=_npm_version("zod", "3.22.0", dependencies={"tslib": "^2.0"})
            )
        )
        respx.get("https://registry.npmjs.org/tslib").mock(
            return_value=httpx.Response(
                200, json={"versions": {"2.6.0": _npm_version("tslib", "2.6.0")}}
            )
        )
        respx.get("https://registry.npmjs.org/tslib/2.6.0").mock(
            return_value=httpx.Response(200, json=_npm_version("tslib", "2.6.0"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("react", Ecosystem.NPM), _seed("zod", Ecosystem.NPM)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names_by_depth = {(d.name, d.depth) for d in deps}
        # react from lockfile (depth 0), zod from walk (depth 0), tslib walked
        # as zod's transitive child (depth >= 1) proves the supplemental walk
        # actually ran the BFS, not just stamped zod at depth 0.
        assert ("react", 0) in names_by_depth
        assert ("zod", 0) in names_by_depth
        assert any(name == "tslib" and depth >= 1 for name, depth in names_by_depth)

    @respx.mock
    def test_python_lockfile_covers_some_directs_others_walked(self, tmp_path):
        # uv.lock covers `click` only; `anyio` is declared in a nested
        # pyproject.toml the lockfile never saw.
        (tmp_path / "uv.lock").write_text(
            textwrap.dedent(
                """\
                version = 1

                [[package]]
                name = "click"
                version = "8.3.3"
                """
            )
        )
        respx.get("https://pypi.org/pypi/anyio/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "4.0.0", "classifiers": []},
                    "releases": {"4.0.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/anyio/4.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("anyio", "4.0.0", requires_dist=["sniffio>=1.0"])
            )
        )
        respx.get("https://pypi.org/pypi/sniffio/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.3.0", "classifiers": []},
                    "releases": {"1.3.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/sniffio/1.3.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("sniffio", "1.3.0"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("click", Ecosystem.PYTHON), _seed("anyio", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names_by_depth = {(d.name, d.depth) for d in deps}
        assert ("click", 0) in names_by_depth
        assert ("anyio", 0) in names_by_depth
        assert any(name == "sniffio" and depth >= 1 for name, depth in names_by_depth)

    def test_npm_multiple_nested_lockfiles_each_contribute(self, tmp_path):
        # Polyglot monorepo pattern: root has no lockfile, two subdirs each
        # carry their own. Each lockfile must be parsed; together they cover
        # all the discovered directs.
        (tmp_path / "apps" / "cli").mkdir(parents=True)
        (tmp_path / "apps" / "cli" / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"node_modules/react": {"version": "18.2.0"}},
                }
            )
        )
        (tmp_path / "apps" / "web").mkdir(parents=True)
        (tmp_path / "apps" / "web" / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"node_modules/zod": {"version": "3.22.0"}},
                }
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("react", Ecosystem.NPM), _seed("zod", Ecosystem.NPM)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names_by_depth = {(d.name, d.depth) for d in deps}
        assert ("react", 0) in names_by_depth
        assert ("zod", 0) in names_by_depth

    @respx.mock
    def test_exclude_paths_blocks_lockfile_discovery(self, tmp_path):
        # ``--exclude-dirs`` must be honored at all levels — including
        # lockfile discovery inside resolve_transitive. A lockfile inside an
        # excluded subtree must not contribute to the result.
        (tmp_path / "vendor-snapshot").mkdir()
        (tmp_path / "vendor-snapshot" / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"node_modules/excluded-pkg": {"version": "9.9.9"}},
                }
            )
        )
        # Stub the registry so the uncovered-walk on the seed gets a 404
        # (no version resolves; dep keeps its original spec). This isolates
        # the assertion to the exclude-paths behavior.
        respx.get("https://registry.npmjs.org/excluded-pkg/latest").mock(
            return_value=httpx.Response(404)
        )
        excluded = frozenset({(tmp_path / "vendor-snapshot").resolve()})
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("excluded-pkg", Ecosystem.NPM)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
                exclude_paths=excluded,
            )
        # If exclude_paths were ignored, the lockfile would pin ``excluded-pkg``
        # to ``==9.9.9``. Since the lockfile was correctly skipped, the dep
        # keeps its original empty spec (uncovered-walk got a 404 from the
        # mocked registry).
        assert not any(d.version_constraint == "==9.9.9" for d in deps)

    def test_rust_nested_cargo_lock_parsed(self, tmp_path):
        # Polyglot setup: Cargo.lock sits under ``tauri/src-tauri/``, not at
        # project root. Before multi-lockfile detection this scenario fell
        # through to the registry walk; now the nested lockfile is parsed.
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        (tmp_path / "tauri" / "src-tauri").mkdir(parents=True)
        (tmp_path / "tauri" / "src-tauri" / "Cargo.lock").write_text(
            textwrap.dedent(
                f"""\
                version = 3

                [[package]]
                name = "serde"
                version = "1.0.193"
                source = "{registry}"
                dependencies = [
                    "serde_derive",
                ]

                [[package]]
                name = "serde_derive"
                version = "1.0.193"
                source = "{registry}"
                """
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("serde", Ecosystem.RUST)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        # Nested lockfile drove resolution — no network calls needed for the
        # serde_derive transitive (no respx mock above).
        assert {d.name for d in deps} == {"serde", "serde_derive"}

    @respx.mock
    def test_rust_lockfile_covers_some_directs_others_walked(self, tmp_path):
        # Cargo.lock covers `serde` only; `tokio` declared in a nested
        # Cargo.toml the lockfile never saw.
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        (tmp_path / "Cargo.lock").write_text(
            textwrap.dedent(
                f"""\
                version = 3

                [[package]]
                name = "serde"
                version = "1.0.193"
                source = "{registry}"
                """
            )
        )
        respx.get("https://crates.io/api/v1/crates/tokio").mock(
            return_value=httpx.Response(200, json={"crate": {"max_stable_version": "1.35.0"}})
        )
        respx.get("https://crates.io/api/v1/crates/tokio/1.35.0/dependencies").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": [
                        {"crate_id": "pin-project-lite", "kind": "normal", "req": "^0.2"}
                    ]
                },
            )
        )
        respx.get("https://crates.io/api/v1/crates/pin-project-lite").mock(
            return_value=httpx.Response(200, json={"crate": {"max_stable_version": "0.2.13"}})
        )
        respx.get("https://crates.io/api/v1/crates/pin-project-lite/0.2.13/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": []})
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("serde", Ecosystem.RUST), _seed("tokio", Ecosystem.RUST, "^1.0")],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names_by_depth = {(d.name, d.depth) for d in deps}
        assert ("serde", 0) in names_by_depth
        assert ("tokio", 0) in names_by_depth
        assert any(name == "pin-project-lite" and depth >= 1 for name, depth in names_by_depth)


_CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

# One lockfile per supported format, each locking ``alpha`` (which depends on
# ``beta``) plus, where the format has its own dev marker, a dev-only package.
# Values: (relative path, content, production package names, dev package names).
_LOCK_ONLY_FIXTURES = {
    "uv.lock": (
        "uv.lock",
        """\
        version = 1

        [[package]]
        name = "alpha"
        version = "1.0.0"
        dependencies = [{ name = "beta" }]

        [[package]]
        name = "beta"
        version = "2.0.0"
        """,
        {"alpha", "beta"},
        set(),
    ),
    "poetry.lock": (
        "poetry.lock",
        """\
        [[package]]
        name = "alpha"
        version = "1.0.0"

        [package.dependencies]
        beta = ">=2"

        [[package]]
        name = "beta"
        version = "2.0.0"
        """,
        {"alpha", "beta"},
        set(),
    ),
    "Pipfile.lock": (
        "Pipfile.lock",
        json.dumps(
            {
                "default": {"alpha": {"version": "==1.0.0"}, "beta": {"version": "==2.0.0"}},
                "develop": {"devtool": {"version": "==3.0.0"}},
            }
        ),
        {"alpha", "beta"},
        {"devtool"},
    ),
    "package-lock.json": (
        "package-lock.json",
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app"},
                    "node_modules/alpha": {"version": "1.0.0", "dependencies": {"beta": "^2"}},
                    "node_modules/beta": {"version": "2.0.0"},
                },
            }
        ),
        {"alpha", "beta"},
        set(),
    ),
    "package-lock.json v1": (
        "package-lock.json",
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "alpha": {"version": "1.0.0", "requires": {"beta": "^2"}},
                    "beta": {"version": "2.0.0"},
                },
            }
        ),
        {"alpha", "beta"},
        set(),
    ),
    "pnpm-lock.yaml": (
        "pnpm-lock.yaml",
        """\
        lockfileVersion: '9.0'
        packages:
          alpha@1.0.0:
            resolution: {integrity: sha512-fake==}
          beta@2.0.0:
            resolution: {integrity: sha512-fake==}
        snapshots:
          alpha@1.0.0:
            dependencies:
              beta: 2.0.0
          beta@2.0.0: {}
        """,
        {"alpha", "beta"},
        set(),
    ),
    "yarn.lock classic": (
        "yarn.lock",
        """\
        # yarn lockfile v1

        alpha@^1.0.0:
          version "1.0.0"
          dependencies:
            beta "^2.0.0"

        beta@^2.0.0:
          version "2.0.0"
        """,
        {"alpha", "beta"},
        set(),
    ),
    "yarn.lock berry": (
        "yarn.lock",
        """\
        __metadata:
          version: 8

        "alpha@npm:^1.0.0":
          version: 1.0.0
          resolution: "alpha@npm:1.0.0"
          dependencies:
            beta: "npm:^2.0.0"
          languageName: node
          linkType: hard

        "beta@npm:^2.0.0":
          version: 2.0.0
          resolution: "beta@npm:2.0.0"
          languageName: node
          linkType: hard

        "app@workspace:.":
          version: 0.0.0-use.local
          resolution: "app@workspace:."
          dependencies:
            alpha: "npm:^1.0.0"
          languageName: unknown
          linkType: soft
        """,
        {"alpha", "beta"},
        set(),
    ),
    "bun.lock": (
        "bun.lock",
        """\
        {
          "lockfileVersion": 1,
          "workspaces": { "": { "name": "app" } },
          "packages": {
            "alpha": ["alpha@1.0.0", "", { "dependencies": { "beta": "^2.0.0" } }, "sha512-a"],
            "beta": ["beta@2.0.0", "", {}, "sha512-b"],
            "app": ["app@root:", {}],
          },
        }
        """,
        {"alpha", "beta"},
        set(),
    ),
    "Cargo.lock": (
        "Cargo.lock",
        f"""\
        version = 3

        [[package]]
        name = "app"
        version = "0.1.0"
        dependencies = ["alpha"]

        [[package]]
        name = "alpha"
        version = "1.0.0"
        source = "{_CRATES_IO}"
        dependencies = ["beta"]

        [[package]]
        name = "beta"
        version = "2.0.0"
        source = "{_CRATES_IO}"
        """,
        {"alpha", "beta"},
        set(),
    ),
    "go.sum": (
        "go.sum",
        "example.org/alpha v1.0.0 h1:a\n"
        "example.org/alpha v1.0.0/go.mod h1:a\n"
        "example.org/beta v2.0.0 h1:b\n"
        "example.org/beta v2.0.0/go.mod h1:b\n",
        {"example.org/alpha", "example.org/beta"},
        set(),
    ),
    "gradle.lockfile": (
        "gradle.lockfile",
        "# This is a Gradle generated file for dependency locking.\n"
        "org.example:alpha:1.0.0=compileClasspath,runtimeClasspath\n"
        "org.example:beta:2.0.0=runtimeClasspath\n"
        "org.example:devtool:3.0.0=testRuntimeClasspath\n"
        "empty=annotationProcessor\n",
        {"org.example:alpha", "org.example:beta"},
        {"org.example:devtool"},
    ),
    "packages.lock.json": (
        "packages.lock.json",
        json.dumps(
            {
                "version": 1,
                "dependencies": {
                    "net8.0": {
                        "Alpha": {
                            "type": "Direct",
                            "resolved": "1.0.0",
                            "dependencies": {"Beta": "2.0.0"},
                        },
                        "Beta": {"type": "Transitive", "resolved": "2.0.0"},
                    }
                },
            }
        ),
        {"Alpha", "Beta"},
        set(),
    ),
    "project.assets.json": (
        "obj/project.assets.json",
        json.dumps(
            {
                "version": 3,
                "targets": {
                    "net8.0": {
                        "Alpha/1.0.0": {"type": "package", "dependencies": {"Beta": "2.0.0"}},
                        "Beta/2.0.0": {"type": "package"},
                    }
                },
                "project": {"frameworks": {"net8.0": {"dependencies": {"Alpha": {}}}}},
            }
        ),
        {"Alpha", "Beta"},
        set(),
    ),
    "paket.lock": (
        "paket.lock",
        "NUGET\n"
        "  remote: https://api.nuget.org/v3/index.json\n"
        "    Alpha (1.0.0)\n"
        "    Beta (2.0.0)\n"
        "GROUP Test\n"
        "NUGET\n"
        "  remote: https://api.nuget.org/v3/index.json\n"
        "    DevTool (3.0.0)\n",
        {"Alpha", "Beta"},
        {"DevTool"},
    ),
    "composer.lock": (
        "composer.lock",
        json.dumps(
            {
                "packages": [
                    {"name": "acme/alpha", "version": "1.0.0", "require": {"acme/beta": "^2"}},
                    {"name": "acme/beta", "version": "2.0.0"},
                ],
                "packages-dev": [{"name": "acme/devtool", "version": "3.0.0"}],
            }
        ),
        {"acme/alpha", "acme/beta"},
        {"acme/devtool"},
    ),
    "Gemfile.lock": (
        "Gemfile.lock",
        "GEM\n"
        "  remote: https://rubygems.org/\n"
        "  specs:\n"
        "    alpha (1.0.0)\n"
        "      beta (>= 2)\n"
        "    beta (2.0.0)\n"
        "\n"
        "DEPENDENCIES\n"
        "  alpha\n"
        "\n",
        {"alpha", "beta"},
        set(),
    ),
    "mix.lock": (
        "mix.lock",
        "%{\n"
        '  "alpha": {:hex, :alpha, "1.0.0", "aaaa", [:mix], '
        '[{:beta, "~> 2.0", [hex: :beta, repo: "hexpm", optional: false]}], "hexpm", "bbbb"},\n'
        '  "beta": {:hex, :beta, "2.0.0", "cccc", [:mix], [], "hexpm", "dddd"},\n'
        "}\n",
        {"alpha", "beta"},
        set(),
    ),
    "rebar.lock": (
        "rebar.lock",
        '{"1.2.0",\n'
        '[{<<"alpha">>,{pkg,<<"alpha">>,<<"1.0.0">>},0},\n'
        ' {<<"beta">>,{pkg,<<"beta">>,<<"2.0.0">>},1}]}.\n'
        "[\n"
        "{pkg_hash,[\n"
        ' {<<"alpha">>, <<"AAAA">>},\n'
        ' {<<"beta">>, <<"BBBB">>}]}\n'
        "].\n",
        {"alpha", "beta"},
        set(),
    ),
}

# A manifest that declares no dependency, with the lockfile its package
# manager writes for it.
_NO_DEPENDENCY_PROJECTS = {
    "empty directory": {},
    "uv": {
        "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\ndependencies = []\n',
        "uv.lock": 'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n'
        'source = { virtual = "." }\n',
    },
    "poetry": {
        "pyproject.toml": '[tool.poetry]\nname = "app"\nversion = "0.1.0"\n',
        "poetry.lock": 'package = []\n\n[metadata]\nlock-version = "2.0"\n',
    },
    "pipenv": {
        "Pipfile": "[packages]\n\n[dev-packages]\n",
        "Pipfile.lock": json.dumps({"_meta": {}, "default": {}, "develop": {}}),
    },
    "npm": {
        "package.json": json.dumps({"name": "app", "version": "1.0.0"}),
        "package-lock.json": json.dumps(
            {"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app"}}}
        ),
    },
    "pnpm": {
        "package.json": json.dumps({"name": "app", "version": "1.0.0"}),
        "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n",
    },
    "yarn classic": {
        "package.json": json.dumps({"name": "app", "version": "1.0.0"}),
        "yarn.lock": "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n"
        "# yarn lockfile v1\n\n\n",
    },
    "yarn berry": {
        "package.json": json.dumps({"name": "app", "version": "1.0.0"}),
        "yarn.lock": "__metadata:\n  version: 8\n\n"
        '"app@workspace:.":\n  version: 0.0.0-use.local\n'
        '  resolution: "app@workspace:."\n  languageName: unknown\n  linkType: soft\n',
    },
    "bun": {
        "package.json": json.dumps({"name": "app", "version": "1.0.0"}),
        "bun.lock": '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "app" } },\n'
        '  "packages": {},\n}\n',
    },
    "cargo": {
        "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\n',
        "Cargo.lock": 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n',
    },
    "go": {
        "go.mod": "module example.com/app\n\ngo 1.22\n",
        "go.sum": "",
    },
    "gradle": {
        "build.gradle": "plugins {\n    id 'java'\n}\n",
        "gradle.lockfile": "# This is a Gradle generated file for dependency locking.\n"
        "empty=annotationProcessor,compileClasspath,runtimeClasspath\n",
    },
    "nuget": {
        "App.csproj": '<Project Sdk="Microsoft.NET.Sdk" />\n',
        "packages.lock.json": json.dumps({"version": 1, "dependencies": {"net8.0": {}}}),
        "obj/project.assets.json": json.dumps(
            {"version": 3, "targets": {"net8.0": {}}, "project": {"frameworks": {"net8.0": {}}}}
        ),
    },
    "paket": {
        "paket.dependencies": "source https://api.nuget.org/v3/index.json\n",
        "paket.lock": "\n",
    },
    "composer": {
        "composer.json": json.dumps({"name": "acme/app", "require": {}}),
        "composer.lock": json.dumps({"packages": [], "packages-dev": []}),
    },
    "bundler": {
        "Gemfile": 'source "https://rubygems.org"\n',
        "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n\n"
        "PLATFORMS\n  ruby\n\nDEPENDENCIES\n\nBUNDLED WITH\n   2.5.0\n",
    },
    "mix": {
        "mix.exs": "defmodule App.MixProject do\n  use Mix.Project\n\n"
        '  def project do\n    [app: :app, version: "0.1.0", deps: deps()]\n  end\n\n'
        "  defp deps do\n    []\n  end\nend\n",
        "mix.lock": "%{\n}\n",
    },
    "rebar": {
        "rebar.config": "{erl_opts, [debug_info]}.\n{deps, []}.\n",
        "rebar.lock": "[].\n",
    },
    # Lockfiles that list only the project's own packages.
    "uv workspace": {
        "pyproject.toml": '[project]\nname = "root"\nversion = "0.1.0"\ndependencies = []\n\n'
        '[tool.uv.workspace]\nmembers = ["packages/*"]\n',
        "packages/member/pyproject.toml": '[project]\nname = "member"\nversion = "0.1.0"\n',
        "uv.lock": 'version = 1\n\n[[package]]\nname = "root"\nversion = "0.1.0"\n'
        'source = { virtual = "." }\n\n[[package]]\nname = "member"\nversion = "0.1.0"\n'
        'source = { editable = "packages/member" }\n',
    },
    "npm workspaces": {
        "package.json": json.dumps({"name": "root", "workspaces": ["packages/*"]}),
        "packages/member/package.json": json.dumps({"name": "member", "version": "1.0.0"}),
        "package-lock.json": json.dumps(
            {
                "name": "root",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "root", "workspaces": ["packages/*"]},
                    "node_modules/member": {"resolved": "packages/member", "link": True},
                    "packages/member": {"name": "member", "version": "1.0.0"},
                },
            }
        ),
    },
    "cargo workspace": {
        "Cargo.toml": '[workspace]\nmembers = ["first", "second"]\n',
        "first/Cargo.toml": '[package]\nname = "first"\nversion = "0.1.0"\n\n'
        '[dependencies]\nsecond = { path = "../second" }\n',
        "second/Cargo.toml": '[package]\nname = "second"\nversion = "0.1.0"\n',
        "Cargo.lock": 'version = 3\n\n[[package]]\nname = "first"\nversion = "0.1.0"\n'
        'dependencies = ["second"]\n\n[[package]]\nname = "second"\nversion = "0.1.0"\n',
    },
    "nuget project reference": {
        "App/App.csproj": '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
        '    <ProjectReference Include="..\\Lib\\Lib.csproj" />\n  </ItemGroup>\n</Project>\n',
        "App/packages.lock.json": json.dumps(
            {"version": 1, "dependencies": {"net8.0": {"lib": {"type": "Project"}}}}
        ),
        "Lib/Lib.csproj": '<Project Sdk="Microsoft.NET.Sdk" />\n',
    },
    "bundler gem": {
        "Gemfile": 'source "https://rubygems.org"\ngemspec\n',
        "app.gemspec": 'Gem::Specification.new do |spec|\n  spec.name = "app"\n'
        '  spec.version = "0.1.0"\nend\n',
        "Gemfile.lock": "PATH\n  remote: .\n  specs:\n    app (0.1.0)\n\n"
        "GEM\n  remote: https://rubygems.org/\n  specs:\n\n"
        "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  app!\n\nBUNDLED WITH\n   2.5.0\n",
    },
}


class TestLockfileWithoutDirectDependencies:
    """A lockfile is read whenever it exists. When none of its packages is a
    direct dependency discovery found, they are reported as PROD rather than
    dropped."""

    @staticmethod
    def _write_tree(root, files: dict[str, str]) -> None:
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(content), encoding="utf-8")

    @staticmethod
    def _resolve(tmp_path, *, include_dev: bool) -> list[Dependency]:
        direct, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            return resolve_transitive(
                direct, tmp_path, include_dev=include_dev, max_depth=50, client=client
            )

    @respx.mock
    @pytest.mark.parametrize("fixture", list(_LOCK_ONLY_FIXTURES))
    def test_lockfile_alone_is_reported(self, tmp_path, fixture):
        # Nothing but the lockfile: no manifest, so no direct dependency.
        relative, content, prod_names, dev_names = _LOCK_ONLY_FIXTURES[fixture]
        self._write_tree(tmp_path, {relative: content})
        any_request = respx.route().mock(return_value=httpx.Response(500))
        assert discover_all_dependencies(tmp_path)[0] == []

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {d.name for d in prod_only} == prod_names
        assert {d.group for d in prod_only} == {DependencyGroup.PROD}

        with_dev = self._resolve(tmp_path, include_dev=True)
        assert _prod_names(with_dev) == prod_names
        assert {d.name for d in with_dev if d.group == DependencyGroup.DEV} == dev_names
        # Attributing a lockfile with no roots needs no registry.
        assert not any_request.called

    @pytest.mark.parametrize(
        "fixture",
        [
            "uv.lock",
            "poetry.lock",
            "package-lock.json",
            "package-lock.json v1",
            "pnpm-lock.yaml",
            "yarn.lock classic",
            "yarn.lock berry",
            "bun.lock",
            "Cargo.lock",
            "go.sum",
            "packages.lock.json",
            "project.assets.json",
        ],
    )
    def test_unattributable_packages_have_no_ancestors(self, tmp_path, fixture):
        # These formats take their roots from discovery only. With none in
        # the lockfile, every package is a transitive with no ancestors.
        relative, content, _prod_names, _dev_names = _LOCK_ONLY_FIXTURES[fixture]
        self._write_tree(tmp_path, {relative: content})
        deps = self._resolve(tmp_path, include_dev=False)
        assert {(d.depth, d.direct_ancestors, d.source) for d in deps} == {(1, (), "")}

    @respx.mock
    def test_lockfile_beside_a_manifest_that_names_none_of_its_packages(self, tmp_path):
        # Discovery does find direct dependencies for the ecosystem, but the
        # nested lockfile contains none of them: it is not dropped as orphans.
        self._write_tree(
            tmp_path,
            {
                "requirements.txt": "requests==2.31.0\n",
                "service/uv.lock": _LOCK_ONLY_FIXTURES["uv.lock"][1],
            },
        )
        respx.get("https://pypi.org/pypi/requests/2.31.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("requests", "2.31.0"))
        )
        deps = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.depth, d.group) for d in deps} == {
            ("requests", 0, DependencyGroup.PROD),
            ("alpha", 1, DependencyGroup.PROD),
            ("beta", 1, DependencyGroup.PROD),
        }

    def test_orphans_still_dropped_when_a_root_is_in_the_lockfile(self, tmp_path):
        # Control: the manifest names one of the lockfile's packages, so
        # reachability works and an unreachable package is dropped as before.
        self._write_tree(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "app"\ndependencies = ["alpha"]\n',
                "uv.lock": """\
                    version = 1

                    [[package]]
                    name = "alpha"
                    version = "1.0.0"
                    dependencies = [{ name = "beta" }]

                    [[package]]
                    name = "beta"
                    version = "2.0.0"

                    [[package]]
                    name = "stale"
                    version = "9.0.0"
                    """,
            },
        )
        deps = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.depth, d.direct_ancestors) for d in deps} == {
            ("alpha", 0, ()),
            ("beta", 1, ("alpha",)),
        }

    @respx.mock
    @pytest.mark.parametrize("project", list(_NO_DEPENDENCY_PROJECTS))
    def test_project_without_dependencies_stays_empty(self, tmp_path, project):
        # An empty directory, and a manifest with no dependencies next to the
        # lockfile its package manager writes for it: nothing is reported
        # and nothing is requested.
        self._write_tree(tmp_path, _NO_DEPENDENCY_PROJECTS[project])
        any_request = respx.route().mock(return_value=httpx.Response(500))
        with collect_read_diagnostics() as diagnostics:
            assert discover_all_dependencies(tmp_path)[0] == []
            for include_dev in (False, True):
                assert self._resolve(tmp_path, include_dev=include_dev) == []
        assert diagnostics == []
        assert not any_request.called


def _cargo_lock(*packages: tuple[str, str, str | None, list[str]]) -> str:
    """Cargo.lock text from ``(name, version, source, dependencies)`` packages.

    ``source`` is ``None`` for a crate with no ``source`` line: the scanned
    crate itself, or a ``path`` dependency.
    """
    blocks = []
    for name, version, source, dependencies in packages:
        lines = ["[[package]]", f'name = "{name}"', f'version = "{version}"']
        if source is not None:
            lines.append(f'source = "{source}"')
        if dependencies:
            lines.append(f"dependencies = {json.dumps(dependencies)}")
        blocks.append("\n".join(lines))
    return "version = 3\n\n" + "\n\n".join(blocks) + "\n"


_GIT_SOURCE = "git+https://example.org/forked.git#0123abc"


class TestCargoOffRegistryDependencyClosure:
    """A dependency declared with ``git`` or ``path`` has no row, but the
    crates.io crates Cargo.lock shows it pulling in are reported, attributed
    to it."""

    PROD = DependencyGroup.PROD
    DEV = DependencyGroup.DEV

    @staticmethod
    def _rows(deps: list[Dependency]) -> set[tuple[str, str, DependencyGroup, int, tuple, str]]:
        return {
            (d.name, d.version_constraint, d.group, d.depth, d.direct_ancestors, d.source)
            for d in deps
        }

    # The registry crates reached through ``forked``, which every declaration
    # form below must report.
    _CLOSURE = frozenset(
        {
            ("fork-dep-a", "==1.0.0", DependencyGroup.PROD, 1, ("forked",), ""),
            ("fork-dep-b", "==2.0.0", DependencyGroup.PROD, 1, ("forked",), ""),
            ("shared", "==3.0.0", DependencyGroup.PROD, 1, ("forked", "unrelated"), ""),
        }
    )
    _UNRELATED = ("unrelated", "==1.0.5", DependencyGroup.PROD, 0, (), "Cargo.toml")

    def _write_project(self, tmp_path, manifest: str, forked_source: str | None) -> None:
        (tmp_path / "Cargo.toml").write_text(textwrap.dedent(manifest), encoding="utf-8")
        (tmp_path / "Cargo.lock").write_text(
            _cargo_lock(
                ("myapp", "0.1.0", None, ["forked", "unrelated"]),
                ("forked", "0.3.0", forked_source, ["fork-dep-a", "shared"]),
                ("fork-dep-a", "1.0.0", _CRATES_IO, ["fork-dep-b"]),
                ("fork-dep-b", "2.0.0", _CRATES_IO, []),
                ("shared", "3.0.0", _CRATES_IO, []),
                ("unrelated", "1.0.5", _CRATES_IO, ["shared"]),
            ),
            encoding="utf-8",
        )

    @pytest.mark.parametrize(
        ("manifest", "forked_source"),
        [
            (
                """\
                [package]
                name = "myapp"
                version = "0.1.0"

                [dependencies]
                unrelated = "1.0"
                forked = { git = "https://example.org/forked.git" }
                """,
                _GIT_SOURCE,
            ),
            (
                """\
                [package]
                name = "myapp"
                version = "0.1.0"

                [dependencies]
                unrelated = "1.0"
                forked = { path = "../forked" }
                """,
                None,
            ),
            (
                """\
                [package]
                name = "myapp"
                version = "0.1.0"

                [workspace.dependencies]
                forked = { git = "https://example.org/forked.git" }

                [dependencies]
                unrelated = "1.0"
                forked = { workspace = true }
                """,
                _GIT_SOURCE,
            ),
        ],
        ids=["git", "path", "workspace-catalog-git"],
    )
    def test_closure_of_an_off_registry_dependency_is_reported(
        self, tmp_path, manifest, forked_source
    ):
        self._write_project(tmp_path, manifest, forked_source)
        direct, _ = discover_all_dependencies(tmp_path)
        assert sorted(d.name for d in direct) == ["forked", "unrelated"]

        # ``forked`` is a row of its own, at the locked version, beside what
        # it pulls in from crates.io.
        tree = _resolve_tree(tmp_path, include_dev=False)
        assert self._rows(tree) == {
            self._UNRELATED,
            ("forked", "==0.3.0", self.PROD, 0, (), "Cargo.toml"),
            *self._CLOSURE,
        }
        forked = next(d for d in tree if d.name == "forked")
        assert forked.origin == (
            "git+https://example.org/forked.git@0123abc" if forked_source else "../forked"
        )
        assert all(d.origin == "" for d in tree if d.name != "forked")

    def test_same_closure_as_a_registry_dependency(self, tmp_path):
        # Control: with ``forked`` taken from crates.io the same crates are
        # reported, plus ``forked`` itself.
        self._write_project(
            tmp_path,
            """\
            [package]
            name = "myapp"
            version = "0.1.0"

            [dependencies]
            unrelated = "1.0"
            forked = "0.3"
            """,
            _CRATES_IO,
        )
        assert self._rows(_resolve_tree(tmp_path, include_dev=False)) == {
            self._UNRELATED,
            ("forked", "==0.3.0", self.PROD, 0, (), "Cargo.toml"),
            *self._CLOSURE,
        }

    def test_closure_of_a_dev_git_dependency_is_dev(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text(
            textwrap.dedent("""\
                [package]
                name = "myapp"
                version = "0.1.0"

                [dependencies]
                runtime = "1.0"

                [dev-dependencies]
                test-fork = { git = "https://example.org/forked.git" }
            """),
            encoding="utf-8",
        )
        (tmp_path / "Cargo.lock").write_text(
            _cargo_lock(
                ("myapp", "0.1.0", None, ["runtime", "test-fork"]),
                ("test-fork", "0.3.0", _GIT_SOURCE, ["test-dep", "runtime-child"]),
                ("test-dep", "1.0.0", _CRATES_IO, []),
                ("runtime", "1.0.0", _CRATES_IO, ["runtime-child"]),
                ("runtime-child", "1.0.0", _CRATES_IO, []),
            ),
            encoding="utf-8",
        )
        runtime = ("runtime", "==1.0.0", self.PROD, 0, (), "Cargo.toml")
        assert self._rows(_resolve_tree(tmp_path, include_dev=False)) == {
            runtime,
            ("runtime-child", "==1.0.0", self.PROD, 1, ("runtime",), ""),
        }
        assert self._rows(_resolve_tree(tmp_path, include_dev=True)) == {
            runtime,
            ("runtime-child", "==1.0.0", self.PROD, 1, ("runtime", "test-fork"), ""),
            ("test-fork", "==0.3.0", self.DEV, 0, (), "Cargo.toml"),
            ("test-dep", "==1.0.0", self.DEV, 1, ("test-fork",), ""),
        }

    def test_only_dependency_is_a_git_dependency(self, tmp_path):
        # The git dependency is the lockfile's only root. Its closure is
        # attributed to it rather than kept unattributed.
        (tmp_path / "Cargo.toml").write_text(
            '[package]\nname = "myapp"\nversion = "0.1.0"\n\n'
            '[dependencies]\nforked = { git = "https://example.org/forked.git" }\n',
            encoding="utf-8",
        )
        (tmp_path / "Cargo.lock").write_text(
            _cargo_lock(
                ("myapp", "0.1.0", None, ["forked"]),
                ("forked", "0.3.0", _GIT_SOURCE, ["fork-dep"]),
                ("fork-dep", "1.0.0", _CRATES_IO, []),
            ),
            encoding="utf-8",
        )
        assert [d.name for d in discover_all_dependencies(tmp_path)[0]] == ["forked"]
        assert self._rows(_resolve_tree(tmp_path, include_dev=False)) == {
            ("forked", "==0.3.0", self.PROD, 0, (), "Cargo.toml"),
            ("fork-dep", "==1.0.0", self.PROD, 1, ("forked",), ""),
        }

    def test_path_dependency_on_a_workspace_member_is_not_a_root(self, tmp_path):
        # ``app`` depends on its sibling ``core`` by path. Cargo.lock lists
        # core's dev-dependency among core's dependencies; core's own
        # Cargo.toml says which of them is dev, and that is what counts.
        files = {
            "Cargo.toml": '[workspace]\nmembers = ["app", "core"]\n',
            "app/Cargo.toml": (
                '[package]\nname = "app"\nversion = "0.1.0"\n\n'
                '[dependencies]\ncore = { path = "../core" }\nruntime = "1.0"\n'
            ),
            "core/Cargo.toml": (
                '[package]\nname = "core"\nversion = "0.1.0"\n\n'
                '[dependencies]\ncore-dep = "1.0"\n\n'
                '[dev-dependencies]\ncore-test-tool = "1.0"\n'
            ),
            "Cargo.lock": _cargo_lock(
                ("app", "0.1.0", None, ["core", "runtime"]),
                ("core", "0.1.0", None, ["core-dep", "core-test-tool"]),
                ("core-dep", "1.0.0", _CRATES_IO, []),
                ("core-test-tool", "1.0.0", _CRATES_IO, []),
                ("runtime", "1.0.0", _CRATES_IO, []),
            ),
        }
        for relative, content in files.items():
            (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / relative).write_text(content, encoding="utf-8")

        production = {
            ("runtime", "==1.0.0", self.PROD, 0, (), "app/Cargo.toml"),
            ("core-dep", "==1.0.0", self.PROD, 0, (), "core/Cargo.toml"),
        }
        assert self._rows(_resolve_tree(tmp_path, include_dev=False)) == production
        assert self._rows(_resolve_tree(tmp_path, include_dev=True)) == {
            *production,
            ("core-test-tool", "==1.0.0", self.DEV, 0, (), "core/Cargo.toml"),
        }


# ------------------------------------------------------------------ recursion path


class TestRegistryRecursionPath:
    @respx.mock
    def test_walks_python_transitive_graph(self, tmp_path):
        respx.get("https://pypi.org/pypi/foo/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0", "classifiers": []},
                    "releases": {"1.0.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("foo", "1.0.0", requires_dist=["bar>=1.0"])
            )
        )
        respx.get("https://pypi.org/pypi/bar/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "2.0.0", "classifiers": []},
                    "releases": {"2.0.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/bar/2.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("bar", "2.0.0"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("foo", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"foo", "bar"}

    @respx.mock
    def test_walks_rust_transitive_graph(self, tmp_path):
        # serde (^1.0) → /serde for version selection, then /serde/1.0.193/dependencies
        respx.get("https://crates.io/api/v1/crates/serde").mock(
            return_value=httpx.Response(200, json={"crate": {"max_stable_version": "1.0.193"}})
        )
        respx.get("https://crates.io/api/v1/crates/serde/1.0.193/dependencies").mock(
            return_value=httpx.Response(
                200,
                json={
                    "dependencies": [{"crate_id": "serde_derive", "kind": "normal", "req": "^1.0"}]
                },
            )
        )
        respx.get("https://crates.io/api/v1/crates/serde_derive").mock(
            return_value=httpx.Response(200, json={"crate": {"max_stable_version": "1.0.193"}})
        )
        respx.get("https://crates.io/api/v1/crates/serde_derive/1.0.193/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": []})
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("serde", Ecosystem.RUST, "^1.0")],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"serde", "serde_derive"}

    @respx.mock
    def test_rust_pinned_skips_version_lookup(self, tmp_path):
        # `==1.0.193` (lockfile-style pin) bypasses the /crates/{name} lookup
        # and goes straight to the deps endpoint.
        respx.get("https://crates.io/api/v1/crates/serde/1.0.193/dependencies").mock(
            return_value=httpx.Response(200, json={"dependencies": []})
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("serde", Ecosystem.RUST, "1.0.193")],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert any(d.name == "serde" for d in deps)

    @respx.mock
    def test_rust_unresolvable_seed_kept(self, tmp_path):
        respx.get("https://crates.io/api/v1/crates/missing").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("missing", Ecosystem.RUST, "^1.0")],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert any(d.name == "missing" for d in deps)

    def test_uses_rust_lockfile_when_present(self, tmp_path):
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        (tmp_path / "Cargo.lock").write_text(
            textwrap.dedent(
                f"""\
                version = 3

                [[package]]
                name = "serde"
                version = "1.0.193"
                source = "{registry}"
                dependencies = [
                    "serde_derive",
                ]

                [[package]]
                name = "serde_derive"
                version = "1.0.193"
                source = "{registry}"
                """
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("serde", Ecosystem.RUST)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert {d.name for d in deps} == {"serde", "serde_derive"}

    @respx.mock
    def test_walks_npm_transitive_graph(self, tmp_path):
        # foo (empty spec) → fetches /foo/latest for version, then /foo/1.0.0 for deps
        respx.get("https://registry.npmjs.org/foo/latest").mock(
            return_value=httpx.Response(200, json=_npm_version("foo", "1.0.0"))
        )
        respx.get("https://registry.npmjs.org/foo/1.0.0").mock(
            return_value=httpx.Response(
                200, json=_npm_version("foo", "1.0.0", dependencies={"bar": "^1.0"})
            )
        )
        # bar (spec=^1.0) → /bar for version selection, then /bar/1.5.0 for deps
        respx.get("https://registry.npmjs.org/bar").mock(
            return_value=httpx.Response(
                200,
                json={"versions": {"1.5.0": _npm_version("bar", "1.5.0")}},
            )
        )
        respx.get("https://registry.npmjs.org/bar/1.5.0").mock(
            return_value=httpx.Response(200, json=_npm_version("bar", "1.5.0"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("foo", Ecosystem.NPM)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"foo", "bar"}

    @respx.mock
    def test_max_depth_caps_walk_and_warns(self, tmp_path, capsys):
        # Real chain a -> b -> c -> d. With max_depth=1, b's depth=1 hits the cap.
        for name in ("a", "b", "c", "d"):
            respx.get(f"https://pypi.org/pypi/{name}/json").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "info": {"version": "1.0.0", "classifiers": []},
                        "releases": {"1.0.0": [{}]},
                    },
                )
            )
        respx.get("https://pypi.org/pypi/a/1.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("a", "1.0.0", requires_dist=["b"]))
        )
        respx.get("https://pypi.org/pypi/b/1.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("b", "1.0.0", requires_dist=["c"]))
        )
        with httpx.Client() as client:
            resolve_transitive(
                [_seed("a", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=1,
                client=client,
            )
        captured = capsys.readouterr()
        assert "max-depth=1" in captured.err

    @respx.mock
    def test_cycle_dedupes_via_visited_set(self, tmp_path):
        # foo -> bar -> foo. Walker must terminate via visited set.
        respx.get("https://pypi.org/pypi/foo/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0", "classifiers": []},
                    "releases": {"1.0.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("foo", "1.0.0", requires_dist=["bar"])
            )
        )
        respx.get("https://pypi.org/pypi/bar/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.0.0", "classifiers": []},
                    "releases": {"1.0.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/bar/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("bar", "1.0.0", requires_dist=["foo"])
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("foo", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        # Both should appear once each.
        names = [d.name for d in deps]
        assert names.count("foo") == 1
        assert names.count("bar") == 1

    @respx.mock
    def test_unresolvable_dep_is_kept_as_seed(self, tmp_path):
        # Empty spec: walker queries /json for the version, registry says 404 →
        # _resolve_version returns "" → the dep is emitted unresolved.
        respx.get("https://pypi.org/pypi/notfound/json").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("notfound", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert any(d.name == "notfound" for d in deps)

    @respx.mock
    def test_preserves_version_multiplicity(self, tmp_path):
        """Two paths to the same name with specs that resolve to different
        versions must both appear in the output. Regression for the parallel
        walker's wave-dedup keying on name only, which silently dropped the
        second version. A license scanner needs to see all versions because
        the same package can ship under different licenses across majors."""
        # parent-a → shared@^4 → resolves to 4.5.0
        respx.get("https://pypi.org/pypi/parent-a/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent-a/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("parent-a", "1.0.0", requires_dist=["shared>=4,<5"])
            )
        )
        # parent-b → shared@^3 → resolves to 3.10.0
        respx.get("https://pypi.org/pypi/parent-b/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent-b/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("parent-b", "1.0.0", requires_dist=["shared>=3,<4"])
            )
        )
        # `shared` publishes both 4.5.0 and 3.10.0
        respx.get("https://pypi.org/pypi/shared/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "4.5.0", "classifiers": []},
                    "releases": {"3.10.0": [{}], "4.5.0": [{}]},
                },
            )
        )
        respx.get("https://pypi.org/pypi/shared/4.5.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("shared", "4.5.0"))
        )
        respx.get("https://pypi.org/pypi/shared/3.10.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("shared", "3.10.0"))
        )

        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("parent-a", Ecosystem.PYTHON), _seed("parent-b", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        shared_versions = sorted(d.version_constraint for d in deps if d.name == "shared")
        assert shared_versions == ["==3.10.0", "==4.5.0"], (
            f"both versions of shared must surface; got {shared_versions}"
        )

    @respx.mock
    def test_two_specs_resolving_to_same_version_emit_once(self, tmp_path):
        """Two different specs that happen to resolve to the same concrete
        version must not produce duplicate dep entries. The wave-dedup keys
        on (name, spec) so both specs survive into resolution; the visited
        set keys on (name, resolved_version) and short-circuits the second.
        """
        respx.get("https://pypi.org/pypi/parent-a/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent-a/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("parent-a", "1.0.0", requires_dist=["shared>=4,<5"])
            )
        )
        respx.get("https://pypi.org/pypi/parent-b/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent-b/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("parent-b", "1.0.0", requires_dist=["shared~=4.5.0"])
            )
        )
        # Different specs (^4 vs ~=4.5.0) but only one version published —
        # both resolve to 4.5.0.
        respx.get("https://pypi.org/pypi/shared/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "4.5.0", "classifiers": []}, "releases": {"4.5.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/shared/4.5.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("shared", "4.5.0"))
        )

        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("parent-a", Ecosystem.PYTHON), _seed("parent-b", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        shared_entries = [d for d in deps if d.name == "shared"]
        assert len(shared_entries) == 1
        assert shared_entries[0].version_constraint == "==4.5.0"


# ------------------------------------------------------------- direct-ancestor BFS


class TestAncestorAttribution:
    @respx.mock
    def test_single_ancestor_chain(self, tmp_path):
        # foo -> mid -> leaf. Both mid and leaf should attribute to foo.
        for name in ("foo", "mid", "leaf"):
            respx.get(f"https://pypi.org/pypi/{name}/json").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "info": {"version": "1.0.0", "classifiers": []},
                        "releases": {"1.0.0": [{}]},
                    },
                )
            )
        respx.get("https://pypi.org/pypi/foo/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("foo", "1.0.0", requires_dist=["mid"])
            )
        )
        respx.get("https://pypi.org/pypi/mid/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("mid", "1.0.0", requires_dist=["leaf"])
            )
        )
        respx.get("https://pypi.org/pypi/leaf/1.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("leaf", "1.0.0"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("foo", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        by_name = {d.name: d for d in deps}
        assert by_name["foo"].direct_ancestors == ()
        assert by_name["mid"].direct_ancestors == ("foo",)
        assert by_name["leaf"].direct_ancestors == ("foo",)

    @respx.mock
    def test_two_seeds_share_a_transitive(self, tmp_path):
        # a -> shared, b -> shared. shared.direct_ancestors == ("a", "b").
        for name in ("a", "b", "shared"):
            respx.get(f"https://pypi.org/pypi/{name}/json").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "info": {"version": "1.0.0", "classifiers": []},
                        "releases": {"1.0.0": [{}]},
                    },
                )
            )
        respx.get("https://pypi.org/pypi/a/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("a", "1.0.0", requires_dist=["shared"])
            )
        )
        respx.get("https://pypi.org/pypi/b/1.0.0/json").mock(
            return_value=httpx.Response(
                200, json=_pypi_version("b", "1.0.0", requires_dist=["shared"])
            )
        )
        respx.get("https://pypi.org/pypi/shared/1.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("shared", "1.0.0"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("a", Ecosystem.PYTHON), _seed("b", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        by_name = {d.name: d for d in deps}
        assert by_name["shared"].direct_ancestors == ("a", "b")


class TestTransitiveGroupAttribution:
    """Each transitive's group is decided by reachability, not BFS order.

    PROD wins over DEV when a dep is reachable through both — a copyleft
    transitive pulled in by a dev tool *and* a runtime dep is still a
    runtime risk.
    """

    @respx.mock
    def test_dev_only_transitive_inherits_dev(self, tmp_path):
        # A transitive reachable only from a dev seed must be marked dev.
        respx.get("https://registry.npmjs.org/runtime-lib").mock(
            return_value=httpx.Response(
                200, json={"versions": {"1.0.0": _npm_version("runtime-lib", "1.0.0")}}
            )
        )
        respx.get("https://registry.npmjs.org/runtime-lib/1.0.0").mock(
            return_value=httpx.Response(200, json=_npm_version("runtime-lib", "1.0.0"))
        )
        respx.get("https://registry.npmjs.org/dev-tool").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "1.0.0": _npm_version(
                            "dev-tool", "1.0.0", dependencies={"dev-only-pkg": "^1.0"}
                        )
                    }
                },
            )
        )
        respx.get("https://registry.npmjs.org/dev-tool/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json=_npm_version("dev-tool", "1.0.0", dependencies={"dev-only-pkg": "^1.0"}),
            )
        )
        respx.get("https://registry.npmjs.org/dev-only-pkg").mock(
            return_value=httpx.Response(
                200, json={"versions": {"1.0.0": _npm_version("dev-only-pkg", "1.0.0")}}
            )
        )
        respx.get("https://registry.npmjs.org/dev-only-pkg/1.0.0").mock(
            return_value=httpx.Response(200, json=_npm_version("dev-only-pkg", "1.0.0"))
        )
        prod_seed = Dependency(
            name="runtime-lib",
            version_constraint="^1.0.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.PROD,
        )
        dev_seed = Dependency(
            name="dev-tool",
            version_constraint="^1.0.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.DEV,
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [prod_seed, dev_seed],
                tmp_path,
                include_dev=True,
                max_depth=50,
                client=client,
            )
        by_name = {d.name: d for d in deps}
        assert by_name["dev-only-pkg"].group == DependencyGroup.DEV

    @respx.mock
    def test_shared_transitive_attributed_prod(self, tmp_path):
        # `shared` is reached via both a prod chain and a dev chain. The walk
        # must classify it as PROD — being reachable from a prod root means
        # it ships, even if a dev path also pulls it.
        respx.get("https://registry.npmjs.org/prod-root").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "1.0.0": _npm_version("prod-root", "1.0.0", dependencies={"shared": "^1.0"})
                    }
                },
            )
        )
        respx.get("https://registry.npmjs.org/prod-root/1.0.0").mock(
            return_value=httpx.Response(
                200, json=_npm_version("prod-root", "1.0.0", dependencies={"shared": "^1.0"})
            )
        )
        respx.get("https://registry.npmjs.org/dev-root").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "1.0.0": _npm_version("dev-root", "1.0.0", dependencies={"shared": "^1.0"})
                    }
                },
            )
        )
        respx.get("https://registry.npmjs.org/dev-root/1.0.0").mock(
            return_value=httpx.Response(
                200, json=_npm_version("dev-root", "1.0.0", dependencies={"shared": "^1.0"})
            )
        )
        respx.get("https://registry.npmjs.org/shared").mock(
            return_value=httpx.Response(
                200, json={"versions": {"1.0.0": _npm_version("shared", "1.0.0")}}
            )
        )
        respx.get("https://registry.npmjs.org/shared/1.0.0").mock(
            return_value=httpx.Response(200, json=_npm_version("shared", "1.0.0"))
        )
        prod_seed = Dependency(
            name="prod-root",
            version_constraint="^1.0.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.PROD,
        )
        dev_seed = Dependency(
            name="dev-root",
            version_constraint="^1.0.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.DEV,
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [prod_seed, dev_seed],
                tmp_path,
                include_dev=True,
                max_depth=50,
                client=client,
            )
        by_name = {d.name: d for d in deps}
        assert by_name["shared"].group == DependencyGroup.PROD

    @respx.mock
    def test_npm_alias_resolves_through_target(self, tmp_path):
        # A parent declares ``<alias>: npm:<target>@<spec>``. Without
        # unpacking the walker hits ``/<alias>`` (404) and the dep surfaces
        # UNKNOWN. The alias must rewrite to ``/<target>`` so the actual
        # license resolves.
        respx.get("https://registry.npmjs.org/parent").mock(
            return_value=httpx.Response(
                200,
                json={
                    "versions": {
                        "1.0.0": _npm_version(
                            "parent",
                            "1.0.0",
                            dependencies={"react-is-18": "npm:react-is@^18"},
                        )
                    }
                },
            )
        )
        respx.get("https://registry.npmjs.org/parent/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json=_npm_version(
                    "parent",
                    "1.0.0",
                    dependencies={"react-is-18": "npm:react-is@^18"},
                ),
            )
        )
        respx.get("https://registry.npmjs.org/react-is").mock(
            return_value=httpx.Response(
                200, json={"versions": {"18.2.0": _npm_version("react-is", "18.2.0")}}
            )
        )
        respx.get("https://registry.npmjs.org/react-is/18.2.0").mock(
            return_value=httpx.Response(200, json=_npm_version("react-is", "18.2.0"))
        )
        # Guard: this URL must NOT be hit — failure here proves the alias is
        # being unpacked at emit time.
        respx.get("https://registry.npmjs.org/react-is-18").mock(return_value=httpx.Response(404))
        seed = Dependency(
            name="parent",
            version_constraint="^1.0.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.PROD,
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [seed], tmp_path, include_dev=False, max_depth=50, client=client
            )
        names = {d.name for d in deps}
        assert "react-is" in names
        assert "react-is-18" not in names


def _prod_names(deps: list[Dependency]) -> set[str]:
    return {d.name for d in deps if d.group == DependencyGroup.PROD}


class TestProductionPrecedence:
    """A package that is a dev dependency and is also reached from a
    production dependency ships, so it is PROD: on the registry walk, when
    two lockfiles disagree, and in the Go module graph. Including dev
    dependencies never turns a PROD package into a DEV one."""

    @staticmethod
    def _mock_npm_package(name: str, dependencies: dict | None = None) -> None:
        payload = _npm_version(name, "1.0.0", dependencies=dependencies)
        respx.get(f"https://registry.npmjs.org/{name}").mock(
            return_value=httpx.Response(200, json={"versions": {"1.0.0": payload}})
        )
        respx.get(f"https://registry.npmjs.org/{name}/1.0.0").mock(
            return_value=httpx.Response(200, json=payload)
        )

    @staticmethod
    def _resolve(tmp_path, *, include_dev: bool) -> list[Dependency]:
        direct, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            return resolve_transitive(
                direct, tmp_path, include_dev=include_dev, max_depth=50, client=client
            )

    @respx.mock
    def test_registry_walk_dev_direct_reached_from_prod_is_prod(self, tmp_path):
        # No lockfile. ``shared-lib`` is declared under devDependencies and is
        # also a dependency of the production ``runtime-lib``.
        (tmp_path / "package.json").write_text(
            json.dumps(
                {
                    "name": "app",
                    "dependencies": {"runtime-lib": "^1.0.0"},
                    "devDependencies": {"shared-lib": "^1.0.0", "dev-tool": "^1.0.0"},
                }
            )
        )
        self._mock_npm_package("runtime-lib", {"shared-lib": "^1.0.0"})
        self._mock_npm_package("shared-lib", {"shared-child": "^1.0.0"})
        self._mock_npm_package("shared-child")
        self._mock_npm_package("dev-tool", {"dev-child": "^1.0.0"})
        self._mock_npm_package("dev-child")

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.group, d.depth) for d in prod_only} == {
            ("runtime-lib", DependencyGroup.PROD, 0),
            ("shared-lib", DependencyGroup.PROD, 1),
            ("shared-child", DependencyGroup.PROD, 2),
        }

        with_dev = self._resolve(tmp_path, include_dev=True)
        by_name = {d.name: d for d in with_dev}
        # The walk emits shared-lib once, as the dev seed; it is PROD because
        # runtime-lib reaches it, and so is everything below it.
        assert by_name["shared-lib"].group == DependencyGroup.PROD
        assert by_name["shared-lib"].depth == 0
        assert by_name["shared-lib"].direct_ancestors == ()
        assert by_name["shared-child"].group == DependencyGroup.PROD
        assert by_name["shared-child"].direct_ancestors == ("runtime-lib", "shared-lib")
        assert _prod_names(prod_only) <= _prod_names(with_dev)
        # Control: nothing production reaches dev-tool, so its chain stays DEV.
        assert by_name["dev-tool"].group == DependencyGroup.DEV
        assert by_name["dev-child"].group == DependencyGroup.DEV

    @respx.mock
    def test_registry_walk_unresolved_dev_direct_reached_from_prod_is_prod(self, tmp_path):
        # Same shape, but the registry has no record of shared-lib, so the
        # seed is emitted with its spec unresolved. It is still PROD.
        (tmp_path / "package.json").write_text(
            json.dumps(
                {
                    "name": "app",
                    "dependencies": {"runtime-lib": "^1.0.0"},
                    "devDependencies": {"shared-lib": "^1.0.0"},
                }
            )
        )
        self._mock_npm_package("runtime-lib", {"shared-lib": "^1.0.0"})
        respx.get("https://registry.npmjs.org/shared-lib").mock(return_value=httpx.Response(404))

        prod_only = self._resolve(tmp_path, include_dev=False)
        with_dev = self._resolve(tmp_path, include_dev=True)
        for deps in (prod_only, with_dev):
            (shared,) = [d for d in deps if d.name == "shared-lib"]
            assert shared.group == DependencyGroup.PROD
            assert shared.version_constraint == "^1.0.0"

    @staticmethod
    def _write_locked_npm_project(directory, section: str, root: str) -> None:
        """An npm project whose only direct dep ``root`` depends on ``shared-lib``."""
        directory.mkdir()
        (directory / "package.json").write_text(
            json.dumps({"name": directory.name, section: {root: "1.0.0"}})
        )
        (directory / "package-lock.json").write_text(
            json.dumps(
                {
                    "name": directory.name,
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": directory.name, section: {root: "1.0.0"}},
                        f"node_modules/{root}": {
                            "version": "1.0.0",
                            "dependencies": {"shared-lib": "^1.0.0"},
                        },
                        "node_modules/shared-lib": {"version": "1.0.0"},
                    },
                }
            )
        )

    @pytest.mark.parametrize(
        ("tools_dir", "app_dir"),
        # Lockfiles are read in directory order: dev-only first, then PROD first.
        [("a-tools", "b-app"), ("b-tools", "a-app")],
    )
    def test_shared_transitive_across_lockfiles_is_prod_in_either_order(
        self, tmp_path, tools_dir, app_dir
    ):
        # shared-lib is reached only from a dev tool in one subproject's
        # lockfile and from a production dependency in the other's.
        self._write_locked_npm_project(tmp_path / tools_dir, "devDependencies", "dev-tool")
        self._write_locked_npm_project(tmp_path / app_dir, "dependencies", "runtime-lib")

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.group) for d in prod_only} == {
            ("runtime-lib", DependencyGroup.PROD),
            ("shared-lib", DependencyGroup.PROD),
        }

        with_dev = self._resolve(tmp_path, include_dev=True)
        by_name = {d.name: d for d in with_dev}
        assert len(with_dev) == 3
        assert by_name["shared-lib"].group == DependencyGroup.PROD
        assert by_name["shared-lib"].direct_ancestors == ("dev-tool", "runtime-lib")
        assert by_name["dev-tool"].group == DependencyGroup.DEV
        assert _prod_names(prod_only) <= _prod_names(with_dev)

    @respx.mock
    def test_go_tool_module_required_by_production_module_is_prod(self, tmp_path):
        # gen-tool and lint-tool are both ``tool`` modules (DEV directs). The
        # production runtime-lib requires gen-tool in its own go.mod; nothing
        # production requires lint-tool.
        (tmp_path / "go.mod").write_text(
            "module example.com/myproject\n\n"
            "go 1.24\n\n"
            "require (\n"
            "\texample.org/runtime-lib v1.0.0\n"
            "\texample.org/gen-tool v1.0.0\n"
            "\texample.org/lint-tool v1.0.0\n"
            ")\n\n"
            "tool (\n"
            "\texample.org/gen-tool/cmd/gen\n"
            "\texample.org/lint-tool/cmd/lint\n"
            ")\n",
            encoding="utf-8",
        )
        requires = {
            "runtime-lib": "gen-tool",
            "gen-tool": "gen-dep",
            "gen-dep": None,
            "lint-tool": "lint-dep",
            "lint-dep": None,
        }
        (tmp_path / "go.sum").write_text(
            "".join(
                f"example.org/{name} v1.0.0 h1:h\nexample.org/{name} v1.0.0/go.mod h1:h\n"
                for name in requires
            ),
            encoding="utf-8",
        )
        for name, child in requires.items():
            text = f"module example.org/{name}\n"
            if child:
                text += f"require example.org/{child} v1.0.0\n"
            respx.get(f"https://proxy.golang.org/example.org/{name}/@v/v1.0.0.mod").mock(
                return_value=httpx.Response(200, text=text)
            )
        direct, _ = discover_all_dependencies(tmp_path)
        assert {d.name for d in direct if d.group == DependencyGroup.DEV} == {
            "example.org/gen-tool",
            "example.org/lint-tool",
        }

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.group, d.depth, d.direct_ancestors) for d in prod_only} == {
            ("example.org/runtime-lib", DependencyGroup.PROD, 0, ()),
            ("example.org/gen-tool", DependencyGroup.PROD, 0, ()),
            (
                "example.org/gen-dep",
                DependencyGroup.PROD,
                1,
                ("example.org/gen-tool", "example.org/runtime-lib"),
            ),
        }

        with_dev = self._resolve(tmp_path, include_dev=True)
        assert _prod_names(prod_only) == _prod_names(with_dev)
        # Control: the tool no production module requires stays DEV.
        assert {
            (d.name, d.direct_ancestors) for d in with_dev if d.group == DependencyGroup.DEV
        } == {
            ("example.org/lint-tool", ()),
            ("example.org/lint-dep", ("example.org/lint-tool",)),
        }

    @respx.mock
    def test_maven_walk_test_scoped_direct_reached_from_compile_is_prod(self, tmp_path):
        # No lockfile: the graph comes from deps.dev. shared-lib is declared
        # with test scope and is also a dependency of the compile-scope
        # runtime-lib; test-tool is test scope only.
        (tmp_path / "pom.xml").write_text(
            textwrap.dedent("""\
            <?xml version="1.0" encoding="UTF-8"?>
            <project xmlns="http://maven.apache.org/POM/4.0.0">
                <groupId>com.example</groupId>
                <artifactId>myapp</artifactId>
                <version>1.0.0</version>
                <dependencies>
                    <dependency>
                        <groupId>org.example</groupId>
                        <artifactId>runtime-lib</artifactId>
                        <version>1.0</version>
                    </dependency>
                    <dependency>
                        <groupId>org.example</groupId>
                        <artifactId>shared-lib</artifactId>
                        <version>1.0</version>
                        <scope>test</scope>
                    </dependency>
                    <dependency>
                        <groupId>org.example</groupId>
                        <artifactId>test-tool</artifactId>
                        <version>1.0</version>
                        <scope>test</scope>
                    </dependency>
                </dependencies>
            </project>
            """),
            encoding="utf-8",
        )
        # Each direct's resolved subgraph, root first.
        subgraphs = {
            "runtime-lib": ["runtime-lib", "shared-lib", "shared-child"],
            "shared-lib": ["shared-lib", "shared-child"],
            "test-tool": ["test-tool", "test-child"],
        }
        for root, chain in subgraphs.items():
            respx.get(
                "https://api.deps.dev/v3/systems/MAVEN/packages/"
                f"org.example%3A{root}/versions/1.0:dependencies"
            ).mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "nodes": [
                            {
                                "versionKey": {
                                    "system": "MAVEN",
                                    "name": f"org.example:{name}",
                                    "version": "1.0",
                                },
                                "relation": "SELF" if index == 0 else "INDIRECT",
                            }
                            for index, name in enumerate(chain)
                        ],
                        "edges": [
                            {"fromNode": index, "toNode": index + 1}
                            for index in range(len(chain) - 1)
                        ],
                    },
                )
            )

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.group, d.depth) for d in prod_only} == {
            ("org.example:runtime-lib", DependencyGroup.PROD, 0),
            ("org.example:shared-lib", DependencyGroup.PROD, 1),
            ("org.example:shared-child", DependencyGroup.PROD, 1),
        }

        with_dev = {d.name: d for d in self._resolve(tmp_path, include_dev=True)}
        shared = with_dev["org.example:shared-lib"]
        assert (shared.group, shared.depth, shared.source) == (DependencyGroup.PROD, 0, "pom.xml")
        assert with_dev["org.example:shared-child"].group == DependencyGroup.PROD
        assert _prod_names(prod_only) <= _prod_names(list(with_dev.values()))
        # Control: nothing compile-scope reaches test-tool, so its chain stays DEV.
        assert with_dev["org.example:test-tool"].group == DependencyGroup.DEV
        assert with_dev["org.example:test-child"].group == DependencyGroup.DEV

    @respx.mock
    def test_nuget_walk_dev_direct_reached_from_prod_is_prod(self, tmp_path):
        # No lockfile: the graph comes from the packages' .nuspec files.
        # SharedLib is a PrivateAssets="all" reference and also a dependency
        # of the production ProdLib; DevTool is a dev reference only.
        _write(
            tmp_path / "App.csproj",
            _csproj(
                ("ProdLib", "1.0.0", False),
                ("SharedLib", "1.0.0", True),
                ("DevTool", "1.0.0", True),
            ),
        )
        children = {
            "ProdLib": "SharedLib",
            "SharedLib": "SharedChild",
            "SharedChild": None,
            "DevTool": "DevChild",
            "DevChild": None,
        }
        for name, child in children.items():
            dependency = f'<dependency id="{child}" version="1.0.0" />' if child else ""
            lower = name.lower()
            respx.get(f"https://api.nuget.org/v3-flatcontainer/{lower}/1.0.0/{lower}.nuspec").mock(
                return_value=httpx.Response(
                    200,
                    text=(
                        '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                        f"<metadata><id>{name}</id><version>1.0.0</version>"
                        f"<dependencies>{dependency}</dependencies></metadata></package>"
                    ),
                )
            )

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.group, d.depth) for d in prod_only} == {
            ("ProdLib", DependencyGroup.PROD, 0),
            ("SharedLib", DependencyGroup.PROD, 1),
            ("SharedChild", DependencyGroup.PROD, 1),
        }

        with_dev = {d.name: d for d in self._resolve(tmp_path, include_dev=True)}
        shared = with_dev["SharedLib"]
        assert (shared.group, shared.depth, shared.source) == (
            DependencyGroup.PROD,
            0,
            "App.csproj",
        )
        assert with_dev["SharedChild"].group == DependencyGroup.PROD
        assert _prod_names(prod_only) <= _prod_names(list(with_dev.values()))
        # Control: nothing production reaches DevTool, so its chain stays DEV.
        assert with_dev["DevTool"].group == DependencyGroup.DEV
        assert with_dev["DevChild"].group == DependencyGroup.DEV

    @pytest.mark.parametrize(
        "shape", ["paket-dev-first", "paket-prod-first", "nuget-lock-dev-then-paket-prod"]
    )
    def test_paket_production_group_wins_over_an_earlier_dev_entry(self, tmp_path, shape):
        # Shared is pinned at one version in two lockfiles: DEV in the first
        # (a Paket Test group, or reached only from a dev reference in a
        # NuGet lockfile) and in a Paket production group in the one read
        # later. That is one row, and it ships. TestOnly is in a Test group
        # only.
        nuget = "NUGET\n  remote: https://api.nuget.org/v3/index.json\n"
        files = {
            "paket-dev-first": {
                "a-tools/paket.lock": f"GROUP Test\n{nuget}    Shared (1.0.0)\n",
                "b-app/paket.lock": f"{nuget}    Shared (1.0.0)\n",
            },
            "paket-prod-first": {
                "a-app/paket.lock": f"{nuget}    Shared (1.0.0)\n",
                "b-tools/paket.lock": f"GROUP Test\n{nuget}    Shared (1.0.0)\n",
            },
            "nuget-lock-dev-then-paket-prod": {
                "App.csproj": _csproj(("DevTool", "2.0.0", True)),
                "packages.lock.json": _nuget_lock(
                    {
                        "DevTool": ("Direct", "2.0.0", ["Shared"]),
                        "Shared": ("Transitive", "1.0.0", []),
                    }
                ),
                "paket.lock": f"{nuget}    Shared (1.0.0)\n",
            },
        }[shape]
        files["z-tests/paket.lock"] = f"GROUP Test\n{nuget}    TestOnly (3.0.0)\n"
        for relative, content in files.items():
            _write(tmp_path / relative, content)

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert [(d.name, d.group) for d in prod_only] == [("Shared", DependencyGroup.PROD)]

        with_dev = {d.name: d.group for d in self._resolve(tmp_path, include_dev=True)}
        assert with_dev["Shared"] == DependencyGroup.PROD
        # Control: nothing puts TestOnly in a production group.
        assert with_dev["TestOnly"] == DependencyGroup.DEV


def _versions(deps: list[Dependency], group: DependencyGroup | None = None) -> set[tuple[str, str]]:
    """``(name, version)`` of the rows in ``group``, or of every row."""
    return {(d.name, d.version_constraint) for d in deps if group in (None, d.group)}


class TestDevScanKeepsProductionRows:
    """Without a lockfile, the PROD rows of a scan that includes dev
    dependencies are the rows of the scan that leaves them out. A version of
    a production package that only a dev dependency pulls in is DEV, and each
    version carries the ancestors of that version."""

    PROD = DependencyGroup.PROD
    DEV = DependencyGroup.DEV

    @staticmethod
    def _mock_npm_versions(name: str, versions: dict[str, dict | None]) -> None:
        """Publish ``name`` at each version, with that version's dependencies."""
        payloads = {
            version: _npm_version(name, version, dependencies=dependencies)
            for version, dependencies in versions.items()
        }
        respx.get(f"https://registry.npmjs.org/{name}").mock(
            return_value=httpx.Response(200, json={"versions": payloads})
        )
        for version, payload in payloads.items():
            respx.get(f"https://registry.npmjs.org/{name}/{version}").mock(
                return_value=httpx.Response(200, json=payload)
            )

    @respx.mock
    def test_npm_version_reached_only_through_a_dev_dependency_is_dev(self, tmp_path):
        # Production uses shared@1; the dev tool pulls in shared@2, which has
        # a dependency of its own. ``both`` is required at one version by
        # the two sides.
        (tmp_path / "package.json").write_text(
            json.dumps(
                {
                    "name": "app",
                    "dependencies": {"runtime-lib": "^1.0.0"},
                    "devDependencies": {"dev-tool": "^1.0.0"},
                }
            ),
            encoding="utf-8",
        )
        self._mock_npm_versions("runtime-lib", {"1.0.0": {"shared": "^1.0.0", "both": "^1.0.0"}})
        self._mock_npm_versions("dev-tool", {"1.0.0": {"shared": "^2.0.0", "both": "^1.0.0"}})
        self._mock_npm_versions("shared", {"1.0.0": None, "2.0.0": {"only-two": "^1.0.0"}})
        self._mock_npm_versions("both", {"1.0.0": None})
        self._mock_npm_versions("only-two", {"1.0.0": None})

        prod_only = _resolve_tree(tmp_path, include_dev=False)
        assert _versions(prod_only) == {
            ("runtime-lib", "==1.0.0"),
            ("shared", "==1.0.0"),
            ("both", "==1.0.0"),
        }

        with_dev = _resolve_tree(tmp_path, include_dev=True)
        assert _versions(with_dev, self.PROD) == _versions(prod_only)
        assert _versions(with_dev, self.DEV) == {
            ("dev-tool", "==1.0.0"),
            ("shared", "==2.0.0"),
            ("only-two", "==1.0.0"),
        }
        ancestors = {(d.name, d.version_constraint): d.direct_ancestors for d in with_dev}
        assert ancestors["shared", "==1.0.0"] == ("runtime-lib",)
        assert ancestors["shared", "==2.0.0"] == ("dev-tool",)
        assert ancestors["only-two", "==1.0.0"] == ("dev-tool",)
        # Control: the version both sides pull in is PROD and names both.
        assert ancestors["both", "==1.0.0"] == ("dev-tool", "runtime-lib")

    @respx.mock
    def test_dev_direct_pinned_to_another_version_than_production_uses(self, tmp_path):
        # shared is a dev dependency at 2.x and a dependency of the
        # production runtime-lib at 1.x: two rows, one of each group.
        (tmp_path / "package.json").write_text(
            json.dumps(
                {
                    "name": "app",
                    "dependencies": {"runtime-lib": "^1.0.0"},
                    "devDependencies": {"shared": "^2.0.0"},
                }
            ),
            encoding="utf-8",
        )
        self._mock_npm_versions("runtime-lib", {"1.0.0": {"shared": "^1.0.0"}})
        self._mock_npm_versions("shared", {"1.0.0": None, "2.0.0": None})

        prod_only = _resolve_tree(tmp_path, include_dev=False)
        assert _versions(prod_only) == {("runtime-lib", "==1.0.0"), ("shared", "==1.0.0")}

        with_dev = _resolve_tree(tmp_path, include_dev=True)
        assert _versions(with_dev, self.PROD) == _versions(prod_only)
        assert {
            (d.name, d.version_constraint, d.depth) for d in with_dev if d.group == self.DEV
        } == {("shared", "==2.0.0", 0)}

    @respx.mock
    def test_prod_and_dev_seeds_resolving_to_one_version_are_prod(self, tmp_path):
        # Discovery keeps one direct dep per name, so two seeds for one
        # package do not come from a manifest today; the walk still must
        # not report a package production declares as DEV.
        self._mock_npm_versions("lib", {"1.0.0": None})
        seeds = [
            Dependency("lib", "^1.0.0", Ecosystem.NPM, group=self.DEV),
            Dependency("lib", "~1.0.0", Ecosystem.NPM, group=self.PROD),
        ]
        with httpx.Client() as client:
            deps = resolve_transitive(
                seeds, tmp_path, include_dev=True, max_depth=50, client=client
            )
        assert [(d.name, d.version_constraint, d.group) for d in deps] == [
            ("lib", "==1.0.0", self.PROD)
        ]

    @staticmethod
    def _mock_maven_subgraph(root: str, version: str, nodes: list[tuple[str, str]]) -> None:
        """deps.dev's resolved subgraph for ``root``: itself, then ``nodes`` in a chain."""
        chain = [(root, version), *nodes]
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            f"org.example%3A{root}/versions/{version}:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {
                                "system": "MAVEN",
                                "name": f"org.example:{name}",
                                "version": node_version,
                            },
                            "relation": "SELF" if index == 0 else "INDIRECT",
                        }
                        for index, (name, node_version) in enumerate(chain)
                    ],
                    "edges": [
                        {"fromNode": index, "toNode": index + 1} for index in range(len(chain) - 1)
                    ],
                },
            )
        )

    @staticmethod
    def _write_pom(tmp_path, dependencies: list[tuple[str, str, str]]) -> None:
        """A pom.xml declaring ``(artifact, version, scope)`` dependencies."""
        declared = "".join(
            "<dependency><groupId>org.example</groupId>"
            f"<artifactId>{artifact}</artifactId><version>{version}</version>"
            f"<scope>{scope}</scope></dependency>"
            for artifact, version, scope in dependencies
        )
        (tmp_path / "pom.xml").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<project xmlns="http://maven.apache.org/POM/4.0.0">'
            "<groupId>com.example</groupId><artifactId>myapp</artifactId><version>1.0.0</version>"
            f"<dependencies>{declared}</dependencies></project>\n",
            encoding="utf-8",
        )

    @respx.mock
    def test_maven_version_reached_only_through_a_test_dependency_is_dev(self, tmp_path):
        self._write_pom(tmp_path, [("runtime-lib", "1.0", "compile"), ("test-tool", "1.0", "test")])
        self._mock_maven_subgraph("runtime-lib", "1.0", [("shared", "1.0"), ("both", "1.0")])
        self._mock_maven_subgraph(
            "test-tool", "1.0", [("shared", "2.0"), ("only-two", "1.0"), ("both", "1.0")]
        )

        prod_only = _resolve_tree(tmp_path, include_dev=False)
        assert _versions(prod_only) == {
            ("org.example:runtime-lib", "==1.0"),
            ("org.example:shared", "==1.0"),
            ("org.example:both", "==1.0"),
        }

        with_dev = _resolve_tree(tmp_path, include_dev=True)
        assert _versions(with_dev, self.PROD) == _versions(prod_only)
        assert _versions(with_dev, self.DEV) == {
            ("org.example:test-tool", "==1.0"),
            ("org.example:shared", "==2.0"),
            ("org.example:only-two", "==1.0"),
        }
        ancestors = {(d.name, d.version_constraint): d.direct_ancestors for d in with_dev}
        assert ancestors["org.example:shared", "==1.0"] == ("org.example:runtime-lib",)
        assert ancestors["org.example:shared", "==2.0"] == ("org.example:test-tool",)
        assert ancestors["org.example:only-two", "==1.0"] == ("org.example:test-tool",)
        # Control: the version both subgraphs list is PROD, and names both.
        assert ancestors["org.example:both", "==1.0"] == (
            "org.example:runtime-lib",
            "org.example:test-tool",
        )

    @respx.mock
    def test_maven_test_direct_at_another_version_than_production_pulls_in(self, tmp_path):
        # shared is declared with test scope at 2.0; the compile-scope
        # runtime-lib pulls in shared 1.0. other-test's subgraph lists a
        # third version, which only test dependencies reach.
        self._write_pom(
            tmp_path,
            [
                ("runtime-lib", "1.0", "compile"),
                ("shared", "2.0", "test"),
                ("other-test", "1.0", "test"),
            ],
        )
        self._mock_maven_subgraph("runtime-lib", "1.0", [("shared", "1.0")])
        self._mock_maven_subgraph("shared", "2.0", [])
        self._mock_maven_subgraph("other-test", "1.0", [("shared", "3.0")])

        prod_only = _resolve_tree(tmp_path, include_dev=False)
        assert _versions(prod_only) == {
            ("org.example:runtime-lib", "==1.0"),
            ("org.example:shared", "==1.0"),
        }

        with_dev = _resolve_tree(tmp_path, include_dev=True)
        assert _versions(with_dev, self.PROD) == _versions(prod_only)
        # The declared test version keeps its own DEV row. The version only
        # another test dependency lists is not a further row.
        assert {
            (d.name, d.version_constraint, d.depth) for d in with_dev if d.group == self.DEV
        } == {
            ("org.example:shared", "==2.0", 0),
            ("org.example:other-test", "==1.0", 0),
        }


class TestRegistrySeedFiltering:
    def test_skips_ecosystem_when_only_dev_seeds_and_no_dev(self, tmp_path):
        # Only a dev dep in this ecosystem; with include_dev=False, registry walk
        # is skipped entirely (no seeds → no walk, no calls).
        dev_seed = Dependency(
            name="ruff",
            version_constraint="==0.1.0",
            ecosystem=Ecosystem.PYTHON,
            group=DependencyGroup.DEV,
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [dev_seed],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert deps == []


# ----------------------------------------------------------------------- _dedupe


class TestResolveVersion:
    """Cover the per-spec branches of `_resolve_version` not exercised elsewhere."""

    @respx.mock
    def test_python_pinned_skips_registry_lookup(self, tmp_path):
        # Pinned spec → version is extracted without hitting /json. Only the
        # version-specific deps URL is needed.
        respx.get("https://pypi.org/pypi/click/8.3.3/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("click", "8.3.3"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    Dependency(
                        name="click",
                        version_constraint="==8.3.3",
                        ecosystem=Ecosystem.PYTHON,
                    )
                ],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert any(d.name == "click" for d in deps)

    @respx.mock
    def test_python_range_query_returns_empty_when_404(self, tmp_path):
        respx.get("https://pypi.org/pypi/missing/json").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    Dependency(
                        name="missing",
                        version_constraint=">=1.0",
                        ecosystem=Ecosystem.PYTHON,
                    )
                ],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        # Unresolvable seed kept for downstream license resolver.
        assert any(d.name == "missing" for d in deps)

    @respx.mock
    def test_npm_pinned_skips_registry_lookup(self, tmp_path):
        # Pinned version (npm uses bare "X.Y.Z", no `==` prefix) → version
        # extraction succeeds and skips the lookup; only the deps fetch happens.
        respx.get("https://registry.npmjs.org/lodash/4.17.21").mock(
            return_value=httpx.Response(200, json=_npm_version("lodash", "4.17.21"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    Dependency(
                        name="lodash",
                        version_constraint="4.17.21",
                        ecosystem=Ecosystem.NPM,
                    )
                ],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert any(d.name == "lodash" for d in deps)

    @respx.mock
    def test_npm_empty_spec_returns_empty_when_404(self, tmp_path):
        respx.get("https://registry.npmjs.org/missing/latest").mock(
            return_value=httpx.Response(404)
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("missing", Ecosystem.NPM)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert any(d.name == "missing" for d in deps)

    @respx.mock
    def test_npm_range_returns_empty_when_404(self, tmp_path):
        respx.get("https://registry.npmjs.org/missing").mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            deps = resolve_transitive(
                [
                    Dependency(
                        name="missing",
                        version_constraint="^1.0",
                        ecosystem=Ecosystem.NPM,
                    )
                ],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert any(d.name == "missing" for d in deps)


class TestDedupe:
    def test_keeps_lowest_depth_for_duplicates(self):
        d_direct = Dependency(
            name="foo",
            version_constraint="==1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=0,
        )
        d_trans = Dependency(
            name="foo",
            version_constraint="==1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=2,
            direct_ancestors=("bar",),
        )
        # Direct must win regardless of order.
        for order in ([d_trans, d_direct], [d_direct, d_trans]):
            result = _dedupe(order)
            assert len(result) == 1
            assert result[0].depth == 0
            assert result[0].direct_ancestors == ()

    def test_merges_ancestors_for_transitive_duplicates(self):
        d_a = Dependency(
            name="shared",
            version_constraint="==1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=2,
            direct_ancestors=("a",),
        )
        d_b = Dependency(
            name="shared",
            version_constraint="==1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=3,
            direct_ancestors=("b",),
        )
        result = _dedupe([d_a, d_b])
        assert len(result) == 1
        assert result[0].depth == 2
        assert result[0].direct_ancestors == ("a", "b")

    def test_keeps_distinct_versions(self):
        d1 = Dependency(name="x", version_constraint="==1.0", ecosystem=Ecosystem.NPM)
        d2 = Dependency(name="x", version_constraint="==2.0", ecosystem=Ecosystem.NPM)
        result = _dedupe([d1, d2])
        assert {d.version_constraint for d in result} == {"==1.0", "==2.0"}

    def test_prod_duplicate_wins_group_regardless_of_order(self):
        dev = Dependency(
            name="shared",
            version_constraint="==1.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.DEV,
            depth=1,
            direct_ancestors=("dev-tool",),
        )
        prod = Dependency(
            name="shared",
            version_constraint="==1.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.PROD,
            depth=1,
            direct_ancestors=("runtime-lib",),
        )
        for order in ([dev, prod], [prod, dev]):
            (result,) = _dedupe(order)
            assert result.group == DependencyGroup.PROD
            assert result.direct_ancestors == ("dev-tool", "runtime-lib")

    def test_prod_transitive_duplicate_promotes_dev_direct(self):
        # The direct entry wins on depth and stays direct; a PROD duplicate
        # of the same package still makes it PROD.
        dev_direct = Dependency(
            name="shared",
            version_constraint="==1.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.DEV,
            depth=0,
            source="tools/package.json",
        )
        prod_transitive = Dependency(
            name="shared",
            version_constraint="==1.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.PROD,
            depth=1,
            direct_ancestors=("runtime-lib",),
        )
        for order in ([dev_direct, prod_transitive], [prod_transitive, dev_direct]):
            (result,) = _dedupe(order)
            assert result.group == DependencyGroup.PROD
            assert result.depth == 0
            assert result.source == "tools/package.json"
            assert result.direct_ancestors == ()

    def test_dev_only_duplicates_stay_dev(self):
        # Control: no PROD duplicate, nothing to promote.
        dev_a = Dependency(
            name="shared",
            version_constraint="==1.0",
            ecosystem=Ecosystem.NPM,
            group=DependencyGroup.DEV,
            depth=1,
            direct_ancestors=("a",),
        )
        dev_b = replace(dev_a, direct_ancestors=("b",))
        (result,) = _dedupe([dev_a, dev_b])
        assert result.group == DependencyGroup.DEV

    def test_python_pep503_name_normalization_folds_dash_underscore(self):
        # PEP 503 folds dash/underscore/dot variants of the same Python
        # distribution name. Discovery may surface either spelling depending
        # on which manifest the dep came from; dedupe must fold them so the
        # report doesn't double-count and the unresolved spelling collides
        # with the lockfile-pinned spelling for phantom-drop.
        d_dash = Dependency(
            name="mypy-extensions",
            version_constraint="==1.1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=0,
        )
        d_under = Dependency(
            name="mypy_extensions",
            version_constraint="==1.1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=2,
            direct_ancestors=("transitive-parent",),
        )
        result = _dedupe([d_under, d_dash])
        assert len(result) == 1
        # Direct wins; its original spelling is preserved.
        assert result[0].depth == 0

    def test_python_pep503_drops_phantom_when_pinned_spelling_differs(self):
        # An unresolved requirement spelled with an underscore must be
        # dropped when another path resolved the same distribution spelled
        # with a dash (and vice versa) — PEP 503 folds them.
        unresolved = Dependency(
            name="mypy_extensions",
            version_constraint=">=1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=1,
        )
        pinned = Dependency(
            name="mypy-extensions",
            version_constraint="==1.1.0",
            ecosystem=Ecosystem.PYTHON,
            depth=0,
        )
        result = _dedupe([unresolved, pinned])
        assert len(result) == 1
        assert result[0].version_constraint == "==1.1.0"

    def test_npm_name_normalization_does_not_fold_dash_underscore(self):
        # npm names are case-insensitive but underscore vs dash are different
        # packages. Don't apply PEP 503 to non-Python.
        d1 = Dependency(name="my-pkg", version_constraint="==1.0", ecosystem=Ecosystem.NPM)
        d2 = Dependency(name="my_pkg", version_constraint="==1.0", ecosystem=Ecosystem.NPM)
        result = _dedupe([d1, d2])
        assert len(result) == 2

    def test_drops_phantom_unresolved_when_resolved_exists(self):
        """When the walker resolves one path of `express` but fails another
        (e.g. ^4 || ^5 from a peerDep returns 404), the unresolved entry is
        a phantom of the resolved one and must be dropped — not rendered as
        a separate UNKNOWN row in the report."""
        resolved = Dependency(
            name="express",
            version_constraint="==5.2.1",
            ecosystem=Ecosystem.NPM,
            depth=1,
            direct_ancestors=("my-app",),
        )
        phantom = Dependency(
            name="express",
            version_constraint="^4 || ^5",  # unresolved, raw spec
            ecosystem=Ecosystem.NPM,
            depth=2,
            direct_ancestors=("express-rate-limit",),
        )
        result = _dedupe([resolved, phantom])
        assert len(result) == 1
        assert result[0].version_constraint == "==5.2.1"
        # Ancestors from the phantom entry are merged into the resolved one
        # so the user can still see *every* direct dep that pulls express in.
        assert set(result[0].direct_ancestors) == {"my-app", "express-rate-limit"}

    def test_keeps_all_unresolved_when_no_resolved_exists(self):
        """If no entry for the name resolves, keep them all (best effort)."""
        a = Dependency(name="mystery", version_constraint="^4", ecosystem=Ecosystem.NPM, depth=1)
        b = Dependency(name="mystery", version_constraint="^5", ecosystem=Ecosystem.NPM, depth=1)
        result = _dedupe([a, b])
        assert len(result) == 2
        assert {d.version_constraint for d in result} == {"^4", "^5"}


class TestWalkProgressCallback:
    """`on_wave` is called once per BFS level with the cumulative count of
    distinct deps resolved so far. The CLI uses it to drive an in-place
    progress indicator during long walks."""

    @respx.mock
    def test_on_wave_callback_fires_per_bfs_level(self, tmp_path):
        # parent → child chain across two waves.
        respx.get("https://pypi.org/pypi/parent/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json=_pypi_version("parent", "1.0.0", requires_dist=["child"]),
            )
        )
        respx.get("https://pypi.org/pypi/child/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "2.0.0", "classifiers": []}, "releases": {"2.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/child/2.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("child", "2.0.0"))
        )

        wave_counts: list[int] = []

        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("parent", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
                on_wave=wave_counts.append,
            )
        # Two waves: parent resolved (count 1), then child resolved (count 2).
        assert wave_counts == [1, 2]
        assert {d.name for d in deps} == {"parent", "child"}

    def test_no_callback_works_unchanged(self, tmp_path):
        # Callback is optional — omitting it must not break the walk.
        with httpx.Client() as client:
            deps = resolve_transitive([], tmp_path, include_dev=False, max_depth=50, client=client)
        assert deps == []

    @respx.mock
    def test_on_wave_cumulative_count_across_levels(self, tmp_path):
        # Tree: parent → [child_a, child_b], child_a → grandchild. Verifies
        # the callback fires once per BFS level with the cumulative resolved
        # count: 1 after the parent wave, 3 after the two-children wave,
        # 4 after the grandchild wave. (A streaming variant of the walker
        # would yield 4 fires of [1,2,3,4]; we measured streaming to be
        # slower on real registries due to rate-limit pressure and reverted.)
        for name, version, requires in [
            ("parent", "1.0.0", ["child_a", "child_b"]),
            ("child_a", "1.0.0", ["grandchild"]),
            ("child_b", "1.0.0", []),
            ("grandchild", "1.0.0", []),
        ]:
            respx.get(f"https://pypi.org/pypi/{name}/json").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "info": {"version": version, "classifiers": []},
                        "releases": {version: [{}]},
                    },
                )
            )
            respx.get(f"https://pypi.org/pypi/{name}/{version}/json").mock(
                return_value=httpx.Response(
                    200, json=_pypi_version(name, version, requires_dist=requires)
                )
            )

        wave_counts: list[int] = []
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("parent", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
                on_wave=wave_counts.append,
            )
        assert {d.name for d in deps} == {
            "parent",
            "child_a",
            "child_b",
            "grandchild",
        }
        assert wave_counts == [1, 3, 4]


class TestPythonExtrasPropagation:
    """End-to-end: walker propagates per-edge extras requests through the
    BFS, so a `pkg[feature]` direct dep activates `pkg`'s feature-gated
    transitives while a bare `pkg` doesn't."""

    @respx.mock
    def test_requirement_of_a_package_on_itself_brings_in_no_other_release(self, tmp_path):
        # Release 1.0.0 is the one selected. The latest has other requirements.
        releases = {
            "1.0.0": ['parent[http2]; extra == "all"', 'h2-old; extra == "HTTP2"'],
            "2.0.0": ['h2-new; extra == "http2"'],
        }
        for version, requires_dist in releases.items():
            payload = _pypi_version("parent", version, requires_dist)
            payload["releases"] = {release: [{}] for release in releases}
            for path in ("parent", f"parent/{version}"):
                respx.get(f"https://pypi.org/pypi/{path}/json").mock(
                    return_value=httpx.Response(200, json=payload)
                )
        for name in ("h2-old", "h2-new"):
            payload = _pypi_version(name, "1.0.0") | {"releases": {"1.0.0": [{}]}}
            for path in (name, f"{name}/1.0.0"):
                respx.get(f"https://pypi.org/pypi/{path}/json").mock(
                    return_value=httpx.Response(200, json=payload)
                )
        (tmp_path / "requirements.txt").write_text("parent[All]<2\n", encoding="utf-8")
        _, data = _check_json(tmp_path)
        assert sorted((d["name"], d["resolved_version"]) for d in data["dependencies"]) == [
            ("h2-old", "1.0.0"),
            ("parent", "1.0.0"),
        ]

    @respx.mock
    def test_default_install_skips_extras_gated_transitives(self, tmp_path):
        # parent has a benign runtime dep and a noisy extras-only dep.
        # Default install (no extras) → only the runtime dep walked.
        respx.get("https://pypi.org/pypi/parent/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license_expression": "MIT",
                        "requires_dist": [
                            "runtime-child>=1",
                            "dev-child; extra == 'dev'",
                            "test-child; extra == 'test'",
                            "docs-child; extra == 'docs'",
                        ],
                        "classifiers": [],
                    }
                },
            )
        )
        respx.get("https://pypi.org/pypi/runtime-child/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/runtime-child/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json=_pypi_version("runtime-child", "1.0.0"),
            )
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("parent", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        # parent and its sole runtime child; dev/test/docs extras filtered.
        assert names == {"parent", "runtime-child"}
        assert "dev-child" not in names
        assert "test-child" not in names
        assert "docs-child" not in names

    @respx.mock
    def test_explicit_extras_activates_gated_transitives(self, tmp_path):
        # When the project requests `parent[socks]`, parent's
        # `pysocks; extra == 'socks'` requires_dist entry activates.
        respx.get("https://pypi.org/pypi/parent/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license_expression": "MIT",
                        "requires_dist": [
                            "runtime-child>=1",
                            "pysocks; extra == 'socks'",
                            "dev-child; extra == 'dev'",
                        ],
                        "classifiers": [],
                    }
                },
            )
        )
        for name in ["runtime-child", "pysocks"]:
            respx.get(f"https://pypi.org/pypi/{name}/json").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "info": {"version": "1.0.0", "classifiers": []},
                        "releases": {"1.0.0": [{}]},
                    },
                )
            )
            respx.get(f"https://pypi.org/pypi/{name}/1.0.0/json").mock(
                return_value=httpx.Response(200, json=_pypi_version(name, "1.0.0"))
            )

        parent_with_socks = Dependency(
            name="parent",
            version_constraint="",
            ecosystem=Ecosystem.PYTHON,
            group=DependencyGroup.PROD,
            extras=frozenset({"socks"}),
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [parent_with_socks],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps}
        assert names == {"parent", "runtime-child", "pysocks"}
        assert "dev-child" not in names  # 'dev' extra wasn't requested

    @respx.mock
    def test_per_edge_extras_propagate_to_grandchildren(self, tmp_path):
        # `parent` requires `child[feature]>=1`. Walker resolves child with
        # extras={"feature"}, so child's `grandchild; extra == 'feature'`
        # activates. Without per-edge extras propagation, grandchild would
        # be missed.
        respx.get("https://pypi.org/pypi/parent/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/parent/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license_expression": "MIT",
                        "requires_dist": ["child[feature]>=1"],
                        "classifiers": [],
                    }
                },
            )
        )
        respx.get("https://pypi.org/pypi/child/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/child/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license_expression": "MIT",
                        "requires_dist": ["grandchild; extra == 'feature'"],
                        "classifiers": [],
                    }
                },
            )
        )
        respx.get("https://pypi.org/pypi/grandchild/json").mock(
            return_value=httpx.Response(
                200,
                json={"info": {"version": "1.0.0", "classifiers": []}, "releases": {"1.0.0": [{}]}},
            )
        )
        respx.get("https://pypi.org/pypi/grandchild/1.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("grandchild", "1.0.0"))
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("parent", Ecosystem.PYTHON)],
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        assert {d.name for d in deps} == {"parent", "child", "grandchild"}


class TestAttributedGroupAncestorFallback:
    @respx.mock
    def test_falls_back_to_bfs_group_when_ancestors_missing(self, monkeypatch, tmp_path):
        # _attributed_group's defensive branch: when compute_direct_ancestors
        # returns an empty map (cycle artifacts, disconnected sub-graph), the
        # BFS-assigned group must be preserved rather than silently demoted
        # to DEV. Patching the symbol to return {} for every dep forces
        # the closure to take the `return transitive.group` path.
        import licenseal.transitive as transitive_mod

        monkeypatch.setattr(transitive_mod, "compute_direct_ancestors", lambda edges, roots: {})

        respx.get("https://pypi.org/pypi/parent/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json=_pypi_version("parent", "1.0.0", requires_dist=["child>=1"]),
            )
        )
        respx.get("https://pypi.org/pypi/parent/json").mock(
            return_value=httpx.Response(200, json=_pypi_project("parent", "1.0.0"))
        )
        respx.get("https://pypi.org/pypi/child/json").mock(
            return_value=httpx.Response(200, json=_pypi_project("child", "1.0.0"))
        )
        respx.get("https://pypi.org/pypi/child/1.0.0/json").mock(
            return_value=httpx.Response(200, json=_pypi_version("child", "1.0.0"))
        )

        with httpx.Client() as client:
            deps = resolve_transitive(
                [_seed("parent", Ecosystem.PYTHON, version="1.0.0")],
                tmp_path,
                include_dev=True,
                client=client,
                max_depth=3,
            )
        # The child transitive must still carry the BFS-assigned PROD group,
        # not be silently demoted because ancestor info was missing.
        child_groups = [d.group for d in deps if d.name == "child"]
        assert child_groups
        assert all(g == DependencyGroup.PROD for g in child_groups)


class TestGoEdgeAwareResolution:
    """Go transitive resolution: parse go.sum for the pinned-module universe,
    fetch each module's go.mod from proxy.golang.org concurrently to build
    the edge graph, then reverse-BFS for direct_ancestors + reachability-based
    PROD/DEV attribution (the ``tool`` directive marks direct deps as DEV).
    """

    @staticmethod
    def _go_mod_fetcher(graph: dict[str, dict[str, str]]):
        """Build a stub go-mod fetcher returning text from a `{module: go.mod-text}` map.

        Production calls ``fetch_go_mod_text`` directly; the test injects a
        stub via ``_resolve_go_transitive``'s ``go_mod_fetcher`` kwarg.
        """

        def fetcher(url, _client):
            # URL shape: https://proxy.golang.org/<encoded-module>/@v/<version>.mod
            # Reverse-extract the module path (lowercase form already since the
            # case-encoding is `!<lc>`; tests use lowercase paths to avoid that).
            tail = url.split("/@v/", 1)[0]
            module_path = tail.split("https://proxy.golang.org/", 1)[1]
            text = graph.get(module_path)
            if text is None:
                return None
            return {"text": text}

        return fetcher

    def test_full_edge_attribution_via_proxy(self, tmp_path):
        # cobra (direct) requires pflag and mousetrap (both transitives).
        # Stubbed proxy fetcher provides the edge data; reverse-BFS attributes
        # both transitives to cobra.
        (tmp_path / "go.sum").write_text(
            "github.com/spf13/cobra v1.10.1 h1:h\n"
            "github.com/spf13/cobra v1.10.1/go.mod h1:h\n"
            "github.com/spf13/pflag v1.0.9 h1:h\n"
            "github.com/spf13/pflag v1.0.9/go.mod h1:h\n"
            "github.com/inconshreveable/mousetrap v1.1.0 h1:h\n"
            "github.com/inconshreveable/mousetrap v1.1.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        graph = {
            "github.com/spf13/cobra": (
                "module github.com/spf13/cobra\n"
                "go 1.15\n"
                "require (\n"
                "    github.com/spf13/pflag v1.0.9\n"
                "    github.com/inconshreveable/mousetrap v1.1.0\n"
                ")\n"
            ),
            "github.com/spf13/pflag": "module github.com/spf13/pflag\n",
            "github.com/inconshreveable/mousetrap": "module github.com/inconshreveable/mousetrap\n",
        }
        seed = Dependency(
            name="github.com/spf13/cobra",
            version_constraint="v1.10.1",
            ecosystem=Ecosystem.GO,
            group=DependencyGroup.PROD,
        )
        with httpx.Client() as client:
            from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

            deps = _resolve_go_transitive(
                direct_go_deps=[seed],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,  # JSON fetcher unused for Go
                go_mod_fetcher=self._go_mod_fetcher(graph),
            )
        by_name = {d.name: d for d in deps}
        assert by_name["github.com/spf13/cobra"].depth == 0
        assert by_name["github.com/spf13/cobra"].direct_ancestors == ()
        assert by_name["github.com/spf13/pflag"].depth == 1
        assert by_name["github.com/spf13/pflag"].direct_ancestors == ("github.com/spf13/cobra",)
        assert by_name["github.com/inconshreveable/mousetrap"].depth == 1
        assert by_name["github.com/inconshreveable/mousetrap"].direct_ancestors == (
            "github.com/spf13/cobra",
        )

    def test_tool_dep_dev_attribution_and_filtering(self, tmp_path):
        # A direct tool dep (stringer) is marked DEV by discovery. Its
        # transitives are reachable only from stringer → also DEV.
        # --no-dev (include_dev=False) drops the whole dev chain.
        (tmp_path / "go.sum").write_text(
            "golang.org/x/tools v0.20.0 h1:h\n"
            "golang.org/x/tools v0.20.0/go.mod h1:h\n"
            "golang.org/x/mod v0.17.0 h1:h\n"
            "golang.org/x/mod v0.17.0/go.mod h1:h\n"
            "github.com/runtime/dep v1.0.0 h1:h\n"
            "github.com/runtime/dep v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        graph = {
            "golang.org/x/tools": ("module golang.org/x/tools\nrequire golang.org/x/mod v0.17.0\n"),
            "golang.org/x/mod": "module golang.org/x/mod\n",
            "github.com/runtime/dep": "module github.com/runtime/dep\n",
        }
        direct = [
            Dependency(
                name="golang.org/x/tools",
                version_constraint="v0.20.0",
                ecosystem=Ecosystem.GO,
                group=DependencyGroup.DEV,  # marked by tool directive at discovery
            ),
            Dependency(
                name="github.com/runtime/dep",
                version_constraint="v1.0.0",
                ecosystem=Ecosystem.GO,
                group=DependencyGroup.PROD,
            ),
        ]
        with httpx.Client() as client:
            from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

            deps_dev = _resolve_go_transitive(
                direct_go_deps=direct,
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher(graph),
            )
            deps_nodev = _resolve_go_transitive(
                direct_go_deps=direct,
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher(graph),
            )

        names_dev = {d.name: d for d in deps_dev}
        names_nodev = {d.name for d in deps_nodev}

        # include_dev=True: all three present, tool and its transitive are DEV.
        assert names_dev["golang.org/x/tools"].group == DependencyGroup.DEV
        assert names_dev["golang.org/x/mod"].group == DependencyGroup.DEV
        assert names_dev["golang.org/x/mod"].direct_ancestors == ("golang.org/x/tools",)
        assert names_dev["github.com/runtime/dep"].group == DependencyGroup.PROD
        # include_dev=False: tool + its transitive dropped; only runtime dep.
        assert names_nodev == {"github.com/runtime/dep"}

    def test_orphan_module_fallback_to_prod(self, tmp_path):
        # If a transitive's parent's go.mod fetch fails (returns None), the
        # transitive becomes unreachable from any root → falls back to PROD
        # rather than being dropped. Conservative: don't silently lose deps
        # on a partial proxy fetch.
        (tmp_path / "go.sum").write_text(
            "github.com/parent v1.0.0 h1:h\n"
            "github.com/parent v1.0.0/go.mod h1:h\n"
            "github.com/orphan v1.0.0 h1:h\n"
            "github.com/orphan v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        # parent's fetch fails → no edges → orphan has no ancestor.
        graph: dict[str, str] = {}
        with httpx.Client() as client:
            from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

            deps = _resolve_go_transitive(
                direct_go_deps=[_go_direct("github.com/parent")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher(graph),
            )
        by_name = {d.name: d for d in deps}
        assert by_name["github.com/orphan"].group == DependencyGroup.PROD
        assert by_name["github.com/orphan"].direct_ancestors == ()

    def test_no_go_sum_emits_direct_deps_only(self, tmp_path):
        # No go.sum present. Direct deps come back as-is.
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[_go_direct("github.com/direct")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher({"github.com/direct": ""}),
            )
        assert [d.name for d in deps] == ["github.com/direct"]
        assert deps[0].depth == 0

    def test_no_entries_at_all_returns_empty(self, tmp_path):
        # No go.sum AND no direct deps — defensive return-empty.
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher({}),
            )
        assert deps == []

    def test_replace_in_a_dependency_go_mod_is_not_applied(self, tmp_path):
        # Go honours ``replace`` only in the main module. A dependency whose
        # own go.mod replaces one of its requirements still depends, in this
        # build, on the module it requires.
        (tmp_path / "go.sum").write_text(
            "github.com/parent v1.0.0 h1:h\n"
            "github.com/parent v1.0.0/go.mod h1:h\n"
            "github.com/old/x v1.0.0 h1:h\n"
            "github.com/old/x v1.0.0/go.mod h1:h\n"
            "github.com/new/target v2.0.0 h1:h\n"
            "github.com/new/target v2.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        graph = {
            "github.com/parent": (
                "module github.com/parent\n"
                "require github.com/old/x v1.0.0\n"
                "replace github.com/old/x v1.0.0 => github.com/new/target v2.0.0\n"
            ),
            "github.com/old/x": "",
            "github.com/new/target": "",
        }
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[_go_direct("github.com/parent")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher(graph),
            )
        by_name = {d.name: d for d in deps}
        assert by_name["github.com/old/x"].direct_ancestors == ("github.com/parent",)
        # The replacement target is in go.sum for some other reason; nothing
        # here requires it, so it is an orphan.
        assert by_name["github.com/new/target"].direct_ancestors == ()
        assert by_name["github.com/new/target"].group == DependencyGroup.PROD

    def test_proxy_fetch_returning_non_dict_treated_as_no_edges(self, tmp_path):
        # Defensive: go_mod_fetcher returning a non-dict (e.g. None on
        # transport failure) → treat as leaf, no edges contributed.
        (tmp_path / "go.sum").write_text(
            "github.com/x v1.0.0 h1:h\ngithub.com/x v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )

        def fetcher_returns_none(_url, _client):
            return None

        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[_go_direct("github.com/x")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=fetcher_returns_none,
            )
        assert [d.name for d in deps] == ["github.com/x"]

    def test_proxy_fetch_returning_dict_with_non_string_text(self, tmp_path):
        # Defensive: dict but ``text`` is not a string (corrupt response).
        (tmp_path / "go.sum").write_text(
            "github.com/x v1.0.0 h1:h\ngithub.com/x v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )

        def fetcher_bad_text(_url, _client):
            return {"text": 12345}  # not a string

        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[_go_direct("github.com/x")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=fetcher_bad_text,
            )
        assert [d.name for d in deps] == ["github.com/x"]

    def test_direct_dep_source_preserved(self, tmp_path):
        # The walker stamps the manifest-source onto depth-0 entries from
        # the matching direct-dep input. Verify it works for Go.
        (tmp_path / "go.sum").write_text(
            "github.com/direct v1.0.0 h1:h\ngithub.com/direct v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        seed = Dependency(
            name="github.com/direct",
            version_constraint="v1.0.0",
            ecosystem=Ecosystem.GO,
            group=DependencyGroup.PROD,
            source="cli/go.mod",
        )
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[seed],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher({"github.com/direct": ""}),
            )
        assert deps[0].source == "cli/go.mod"

    def test_duplicate_entries_across_nested_go_sums_deduped(self, tmp_path):
        # A monorepo with nested go.mod modules may list the same (module,
        # version) in multiple go.sum files. The walker dedupes by
        # (module_path, version) to avoid double-fetching and double-counting.
        (tmp_path / "go.sum").write_text(
            "github.com/shared v1.0.0 h1:h\ngithub.com/shared v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        (tmp_path / "cli").mkdir()
        (tmp_path / "cli" / "go.sum").write_text(
            "github.com/shared v1.0.0 h1:h\ngithub.com/shared v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher({"github.com/shared": ""}),
            )
        # Exactly one entry — duplicates collapsed.
        assert [d.name for d in deps] == ["github.com/shared"]

    def test_direct_deps_dedupe_against_go_sum_when_no_lockfile(self, tmp_path):
        # No go.sum, but direct_go_deps has the same (module, version) twice
        # (e.g. nested go.mod files declaring the same dep). The fallback path
        # dedupes via the same ``seen_entries`` set.
        seed_a = _go_direct("github.com/dup")
        seed_b = _go_direct("github.com/dup")
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[seed_a, seed_b],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher({"github.com/dup": ""}),
            )
        assert [d.name for d in deps] == ["github.com/dup"]

    def test_local_path_replace_in_a_dependency_go_mod_is_not_applied(self, tmp_path):
        # A dependency's go.mod can include ``replace ... => ../local`` (no
        # version). That path exists only in the dependency's own checkout;
        # in this build the requirement is met by the published module.
        (tmp_path / "go.sum").write_text(
            "github.com/parent v1.0.0 h1:h\n"
            "github.com/parent v1.0.0/go.mod h1:h\n"
            "github.com/swapped v1.0.0 h1:h\n"
            "github.com/swapped v1.0.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        graph = {
            "github.com/parent": (
                "module github.com/parent\n"
                "require github.com/swapped v1.0.0\n"
                "replace github.com/swapped v1.0.0 => ../localdir\n"
            ),
        }
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[_go_direct("github.com/parent")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher(graph),
            )
        by_name = {d.name: d for d in deps}
        assert set(by_name) == {"github.com/parent", "github.com/swapped"}
        assert by_name["github.com/swapped"].direct_ancestors == ("github.com/parent",)

    def test_workspace_local_modules_filtered_from_go_sum(self, tmp_path):
        # Multi-module workspaces (go.work + per-directory go.mod) leave
        # entries in go.sum for sibling modules because the toolchain
        # populated them while resolving cross-module requires before the
        # workspace was set up — or because one sibling imports another via
        # a versioned require. The discovery side already filters these
        # workspace-local module paths from direct-dep emission; the
        # transitive walker must apply the same filter when iterating
        # go.sum, otherwise the leaked entries get registry-resolved as
        # though they were public modules (404s, wasted requests, and noise
        # in the report). Real-world observation: the go.sum of a large Go
        # monorepo contains entries for its own ``apps/<name>`` modules,
        # which are workspace-local; without this filter they
        # leak into the report and get UNKNOWN-classified.
        (tmp_path / "go.mod").write_text(
            "module example.com/root\ngo 1.22\nrequire example.com/extdep v1.0.0\n",
            encoding="utf-8",
        )
        # go.work `use` directives point at workspace-internal directories.
        (tmp_path / "go.work").write_text(
            "go 1.22\nuse (\n    .\n    ./apps/dashboard\n)\n",
            encoding="utf-8",
        )
        (tmp_path / "apps").mkdir()
        (tmp_path / "apps" / "dashboard").mkdir()
        (tmp_path / "apps" / "dashboard" / "go.mod").write_text(
            "module example.com/root/apps/dashboard\ngo 1.22\n",
            encoding="utf-8",
        )
        # go.sum contains entries for BOTH the external require AND for the
        # workspace-internal sibling — mirroring the go.sum shape of a
        # real multi-module workspace. The workspace-local entry must be filtered out.
        (tmp_path / "go.sum").write_text(
            "example.com/extdep v1.0.0 h1:h\n"
            "example.com/extdep v1.0.0/go.mod h1:h\n"
            "example.com/root/apps/dashboard v0.0.1 h1:h\n"
            "example.com/root/apps/dashboard v0.0.1/go.mod h1:h\n",
            encoding="utf-8",
        )
        graph = {
            "example.com/extdep": "module example.com/extdep\n",
        }
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[
                    _go_direct("example.com/extdep"),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher(graph),
            )
        names = [d.name for d in deps]
        # The external dep survives. The workspace-local sibling
        # (example.com/root/apps/dashboard) MUST NOT appear in the output.
        assert "example.com/extdep" in names
        assert "example.com/root/apps/dashboard" not in names

    def test_workspace_local_filter_on_no_lockfile_path(self, tmp_path):
        # Symmetric: when there's no go.sum and the walker falls back to the
        # direct-deps universe, the workspace-local filter must still apply
        # so direct deps named after workspace-local modules don't slip
        # through. (Discovery normally drops these before they reach the
        # transitive walker, but defense-in-depth: the walker itself filters.)
        (tmp_path / "go.mod").write_text(
            "module example.com/root\ngo 1.22\n",
            encoding="utf-8",
        )
        (tmp_path / "go.work").write_text(
            "go 1.22\nuse (\n    .\n    ./apps/dashboard\n)\n",
            encoding="utf-8",
        )
        (tmp_path / "apps").mkdir()
        (tmp_path / "apps" / "dashboard").mkdir()
        (tmp_path / "apps" / "dashboard" / "go.mod").write_text(
            "module example.com/root/apps/dashboard\ngo 1.22\n",
            encoding="utf-8",
        )
        # No go.sum — walker falls back to direct deps.
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[
                    _go_direct("example.com/root/apps/dashboard", "v0.0.1"),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=self._go_mod_fetcher({}),
            )
        # The workspace-local dep is filtered out → empty output.
        assert deps == []


def _go_sum(*modules: tuple[str, str]) -> str:
    """``go.sum`` text with the usual two rows for each ``(module, version)``."""
    return "".join(
        f"{module} {version} h1:h\n{module} {version}/go.mod h1:h\n" for module, version in modules
    )


def _mock_go_proxy(go_mods: dict[tuple[str, str], str]) -> None:
    """Serve each ``(module, version)``'s go.mod body from the module proxy."""
    for (module, version), requires in go_mods.items():
        respx.get(f"https://proxy.golang.org/{module}/@v/{version}.mod").mock(
            return_value=httpx.Response(200, text=f"module {module}\n{requires}")
        )


def _resolve_tree(tmp_path, *, include_dev: bool) -> list[Dependency]:
    """Discover the tree's direct deps and expand them, as ``check`` does."""
    direct, _ = discover_all_dependencies(tmp_path)
    with httpx.Client() as client:
        return resolve_transitive(
            direct, tmp_path, include_dev=include_dev, max_depth=50, client=client
        )


class TestGoReplaceDirectives:
    """``replace`` in the main module's go.mod, in both forms and with an
    old-version qualifier, decides which module a requirement is scanned as.
    A ``replace`` in a dependency's go.mod does not."""

    @respx.mock
    @pytest.mark.parametrize(
        "replace_directives",
        [
            "replace example.org/original => example.org/fork v1.2.1\n"
            "replace example.org/local => ../local\n",
            "replace (\n"
            "\texample.org/original => example.org/fork v1.2.1\n"
            "\texample.org/local => ../local\n"
            ")\n",
        ],
        ids=["single-line", "block"],
    )
    def test_replacement_is_the_direct_dependency(self, tmp_path, replace_directives):
        # go.sum records the replacement module, not the one it replaces. The
        # single-line form is the control: the block form must scan the same.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\n"
            "go 1.22\n\n"
            "require (\n"
            "\texample.org/original v1.2.0\n"
            "\texample.org/local v0.1.0\n"
            "\texample.org/plain v1.0.0\n"
            ")\n\n" + replace_directives,
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(
                ("example.org/fork", "v1.2.1"),
                ("example.org/fork-child", "v1.0.0"),
                ("example.org/plain", "v1.0.0"),
            ),
            encoding="utf-8",
        )
        _mock_go_proxy(
            {
                ("example.org/fork", "v1.2.1"): "require example.org/fork-child v1.0.0\n",
                ("example.org/fork-child", "v1.0.0"): "",
                ("example.org/plain", "v1.0.0"): "",
            }
        )

        deps = _resolve_tree(tmp_path, include_dev=False)
        assert {
            (d.name, d.version_constraint, d.depth, d.direct_ancestors, d.source) for d in deps
        } == {
            ("example.org/fork", "v1.2.1", 0, (), "go.mod"),
            ("example.org/fork-child", "v1.0.0", 1, ("example.org/fork",), ""),
            # Replaced by a path outside the scan: a row of its own, and the
            # proxy mock, which does not serve it, is not asked.
            ("example.org/local", "", 0, (), "go.mod"),
            ("example.org/plain", "v1.0.0", 0, (), "go.mod"),
        }
        assert {d.name: d.origin for d in deps if d.origin} == {"example.org/local": "../local"}

    @respx.mock
    def test_old_version_qualifier_with_go_sum(self, tmp_path):
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\n"
            "go 1.22\n\n"
            "require (\n"
            "\texample.org/pinned v1.0.0\n"
            "\texample.org/moved-on v1.2.0\n"
            ")\n\n"
            "replace example.org/pinned v1.0.0 => example.org/pinned-fork v1.0.1\n"
            "replace example.org/moved-on v1.0.0 => example.org/moved-on-fork v1.0.1\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(("example.org/pinned-fork", "v1.0.1"), ("example.org/moved-on", "v1.2.0")),
            encoding="utf-8",
        )
        _mock_go_proxy(
            {
                ("example.org/pinned-fork", "v1.0.1"): "",
                ("example.org/moved-on", "v1.2.0"): "",
            }
        )

        deps = _resolve_tree(tmp_path, include_dev=False)
        assert {(d.name, d.version_constraint, d.depth, d.source) for d in deps} == {
            # The directive names the required version.
            ("example.org/pinned-fork", "v1.0.1", 0, "go.mod"),
            # The directive names v1.0.0 and v1.2.0 is required: not replaced,
            # so the required module is the direct dependency.
            ("example.org/moved-on", "v1.2.0", 0, "go.mod"),
        }

    @respx.mock
    @pytest.mark.parametrize(
        "dependency_replace",
        [
            "replace example.org/shared => ../shared\n",
            "replace example.org/shared => example.org/elsewhere v9.9.9\n",
            "replace (\n\texample.org/shared v1.0.0 => ../shared\n)\n",
        ],
        ids=["local-path", "other-module", "block"],
    )
    def test_dependency_replace_does_not_hide_a_production_module(
        self, tmp_path, dependency_replace
    ):
        # runtime-lib and the dev tool gen-tool both require shared. The
        # go.mod runtime-lib published also replaces shared, which Go ignores
        # here: shared ships with production.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\n"
            "go 1.24\n\n"
            "require (\n"
            "\texample.org/runtime-lib v1.0.0\n"
            "\texample.org/gen-tool v1.0.0\n"
            ")\n\n"
            "tool example.org/gen-tool/cmd/gen\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(
                ("example.org/runtime-lib", "v1.0.0"),
                ("example.org/gen-tool", "v1.0.0"),
                ("example.org/shared", "v1.0.0"),
                ("example.org/gen-dep", "v1.0.0"),
            ),
            encoding="utf-8",
        )
        _mock_go_proxy(
            {
                ("example.org/runtime-lib", "v1.0.0"): (
                    "require example.org/shared v1.0.0\n" + dependency_replace
                ),
                ("example.org/gen-tool", "v1.0.0"): (
                    "require (\n\texample.org/shared v1.0.0\n\texample.org/gen-dep v1.0.0\n)\n"
                ),
                ("example.org/shared", "v1.0.0"): "",
                ("example.org/gen-dep", "v1.0.0"): "",
            }
        )

        prod_only = _resolve_tree(tmp_path, include_dev=False)
        assert {(d.name, d.group, d.depth, d.direct_ancestors) for d in prod_only} == {
            ("example.org/runtime-lib", DependencyGroup.PROD, 0, ()),
            ("example.org/shared", DependencyGroup.PROD, 1, ("example.org/runtime-lib",)),
        }

        with_dev = _resolve_tree(tmp_path, include_dev=True)
        assert _prod_names(with_dev) == _prod_names(prod_only)
        # Control: the module only the tool requires is DEV.
        assert {
            (d.name, d.direct_ancestors) for d in with_dev if d.group == DependencyGroup.DEV
        } == {
            ("example.org/gen-tool", ()),
            ("example.org/gen-dep", ("example.org/gen-tool",)),
        }


def _go_rows(deps: list[Dependency]) -> set[tuple[str, str, DependencyGroup, int, tuple, str]]:
    return {
        (d.name, d.version_constraint, d.group, d.depth, d.direct_ancestors, d.source) for d in deps
    }


class TestGoDirectRequirementsBesideGoSum:
    """Every requirement in go.mod is a row, at the version it requires,
    whatever go.sum holds. go.sum adds the modules it lists; it is never
    proof that a requirement is absent."""

    PROD = DependencyGroup.PROD
    DEV = DependencyGroup.DEV

    @respx.mock
    def test_requirement_go_sum_has_no_row_for(self, tmp_path):
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\ngo 1.22\n\nrequire example.org/needed v2.0.0\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(_go_sum(("example.org/stale", "v1.0.0")), encoding="utf-8")
        _mock_go_proxy({("example.org/needed", "v2.0.0"): "", ("example.org/stale", "v1.0.0"): ""})

        needed = ("example.org/needed", "v2.0.0", self.PROD, 0, (), "go.mod")
        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {
            needed,
            # Nothing requires it: kept as an orphan, as before.
            ("example.org/stale", "v1.0.0", self.PROD, 1, (), ""),
        }

        # Control: with no go.sum the requirement was always reported, and it
        # is reported the same way.
        (tmp_path / "go.sum").unlink()
        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {needed}

    @respx.mock
    def test_nested_module_without_a_go_sum_of_its_own(self, tmp_path):
        # The root module has a go.sum; the nested tools module does not.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\ngo 1.22\n\nrequire example.org/root-lib v1.0.0\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(("example.org/root-lib", "v1.0.0"), ("example.org/root-child", "v1.0.0")),
            encoding="utf-8",
        )
        (tmp_path / "tools").mkdir()
        (tmp_path / "tools" / "go.mod").write_text(
            "module example.com/app/tools\n\ngo 1.22\n\nrequire example.org/nested-lib v1.3.0\n",
            encoding="utf-8",
        )
        _mock_go_proxy(
            {
                ("example.org/root-lib", "v1.0.0"): "require example.org/root-child v1.0.0\n",
                ("example.org/root-child", "v1.0.0"): "",
                ("example.org/nested-lib", "v1.3.0"): "require example.org/nested-child v1.0.0\n",
            }
        )

        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {
            ("example.org/root-lib", "v1.0.0", self.PROD, 0, (), "go.mod"),
            ("example.org/root-child", "v1.0.0", self.PROD, 1, ("example.org/root-lib",), ""),
            ("example.org/nested-lib", "v1.3.0", self.PROD, 0, (), "tools/go.mod"),
            # nested-child is in no go.sum, so it is not a row: modules are
            # never added from a go.mod fetched from the proxy.
        }

    @respx.mock
    def test_requirement_listed_only_as_a_go_mod_row(self, tmp_path):
        # go.sum has the module's ``/go.mod`` hash but not its archive hash.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\n"
            "go 1.22\n\n"
            "require (\n"
            "\texample.org/built v1.0.0\n"
            "\texample.org/graph-only v1.4.0\n"
            ")\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(("example.org/built", "v1.0.0"))
            + "example.org/graph-only v1.4.0/go.mod h1:h\n",
            encoding="utf-8",
        )
        _mock_go_proxy(
            {("example.org/built", "v1.0.0"): "", ("example.org/graph-only", "v1.4.0"): ""}
        )

        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {
            # Control: the requirement with both rows is unchanged.
            ("example.org/built", "v1.0.0", self.PROD, 0, (), "go.mod"),
            ("example.org/graph-only", "v1.4.0", self.PROD, 0, (), "go.mod"),
        }

    @respx.mock
    def test_required_version_is_the_direct_dependency(self, tmp_path):
        # go.mod requires v2.0.0; go.sum pins v1.9.0. Each version's go.mod
        # requires a different child, and go.sum lists both children.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\ngo 1.22\n\nrequire example.org/needed v2.0.0\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(
                ("example.org/needed", "v1.9.0"),
                ("example.org/new-child", "v1.0.0"),
                ("example.org/old-child", "v1.0.0"),
            ),
            encoding="utf-8",
        )
        _mock_go_proxy(
            {
                ("example.org/needed", "v1.9.0"): "require example.org/old-child v1.0.0\n",
                ("example.org/needed", "v2.0.0"): "require example.org/new-child v1.0.0\n",
                ("example.org/new-child", "v1.0.0"): "",
                ("example.org/old-child", "v1.0.0"): "",
            }
        )

        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {
            ("example.org/needed", "v2.0.0", self.PROD, 0, (), "go.mod"),
            # No version is selected among go.sum rows: the other version
            # stays, but it is not the direct dependency.
            ("example.org/needed", "v1.9.0", self.PROD, 1, (), ""),
            # The required version's go.mod supplies the module's edges.
            ("example.org/new-child", "v1.0.0", self.PROD, 1, ("example.org/needed",), ""),
            ("example.org/old-child", "v1.0.0", self.PROD, 1, (), ""),
        }

    @respx.mock
    @pytest.mark.parametrize("other", ["v1.9.0", "v2.5.0"], ids=["listed-before", "listed-after"])
    def test_required_version_supplies_the_edges_when_go_sum_holds_two(self, tmp_path, other):
        # go.sum holds the required v2.0.0 and one more version of the module,
        # on either side of it. Each version's go.mod requires another child.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\ngo 1.22\n\nrequire example.org/needed v2.0.0\n",
            encoding="utf-8",
        )
        versions = sorted(["v2.0.0", other])
        (tmp_path / "go.sum").write_text(
            _go_sum(
                *(("example.org/needed", version) for version in versions),
                ("example.org/other-child", "v1.0.0"),
                ("example.org/required-child", "v1.0.0"),
            ),
            encoding="utf-8",
        )
        _mock_go_proxy(
            {
                ("example.org/needed", "v2.0.0"): "require example.org/required-child v1.0.0\n",
                ("example.org/needed", other): "require example.org/other-child v1.0.0\n",
                ("example.org/other-child", "v1.0.0"): "",
                ("example.org/required-child", "v1.0.0"): "",
            }
        )

        needed = "example.org/needed"
        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {
            (needed, "v2.0.0", self.PROD, 0, (), "go.mod"),
            # The other row stays, as a transitive, whichever side it is on.
            (needed, other, self.PROD, 1, (), ""),
            # What the required version requires is attributed to the module.
            ("example.org/required-child", "v1.0.0", self.PROD, 1, (needed,), ""),
            # What only the other version requires is reached by no requirement.
            ("example.org/other-child", "v1.0.0", self.PROD, 1, (), ""),
        }

    @respx.mock
    def test_child_of_the_other_version_is_not_given_the_requirement_s_group(self, tmp_path):
        # The module is a ``tool`` requirement (dev) at v2.0.0. go.sum also
        # lists v2.5.0 after it, whose go.mod requires a module the required
        # version does not. That module is no tool dependency: it is kept as
        # production, with no ancestor, and stays in a scan without ``--dev``.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\n"
            "go 1.24\n\n"
            "require example.org/gen-tool v2.0.0\n\n"
            "tool example.org/gen-tool/cmd/gen\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(
                ("example.org/gen-tool", "v2.0.0"),
                ("example.org/gen-tool", "v2.5.0"),
                ("example.org/other-child", "v1.0.0"),
                ("example.org/tool-child", "v1.0.0"),
            ),
            encoding="utf-8",
        )
        _mock_go_proxy(
            {
                ("example.org/gen-tool", "v2.0.0"): "require example.org/tool-child v1.0.0\n",
                ("example.org/gen-tool", "v2.5.0"): "require example.org/other-child v1.0.0\n",
                ("example.org/other-child", "v1.0.0"): "",
                ("example.org/tool-child", "v1.0.0"): "",
            }
        )

        tool = "example.org/gen-tool"
        orphan = ("example.org/other-child", "v1.0.0", self.PROD, 1, (), "")
        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {orphan}
        assert _go_rows(_resolve_tree(tmp_path, include_dev=True)) == {
            orphan,
            (tool, "v2.0.0", self.DEV, 0, (), "go.mod"),
            (tool, "v2.5.0", self.DEV, 1, (), ""),
            ("example.org/tool-child", "v1.0.0", self.DEV, 1, (tool,), ""),
        }

    @respx.mock
    def test_two_modules_requiring_two_versions_each_supply_edges(self, tmp_path):
        # Two go.mod files of one tree require different versions of a module,
        # and each has its own go.sum. Both versions are requirements, so the
        # children of both are attributed to the module.
        for directory, version, child in (("a", "v1.0.0", "child-a"), ("b", "v2.0.0", "child-b")):
            (tmp_path / directory).mkdir()
            (tmp_path / directory / "go.mod").write_text(
                f"module example.com/{directory}\n\ngo 1.22\n\n"
                f"require example.org/shared {version}\n",
                encoding="utf-8",
            )
            (tmp_path / directory / "go.sum").write_text(
                _go_sum(("example.org/shared", version), (f"example.org/{child}", "v1.0.0")),
                encoding="utf-8",
            )
        _mock_go_proxy(
            {
                ("example.org/shared", "v1.0.0"): "require example.org/child-a v1.0.0\n",
                ("example.org/shared", "v2.0.0"): "require example.org/child-b v1.0.0\n",
                ("example.org/child-a", "v1.0.0"): "",
                ("example.org/child-b", "v1.0.0"): "",
            }
        )

        shared = "example.org/shared"
        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {
            (shared, "v1.0.0", self.PROD, 0, (), "a/go.mod"),
            (shared, "v2.0.0", self.PROD, 0, (), "b/go.mod"),
            ("example.org/child-a", "v1.0.0", self.PROD, 1, (shared,), ""),
            ("example.org/child-b", "v1.0.0", self.PROD, 1, (shared,), ""),
        }

    @respx.mock
    @pytest.mark.parametrize(
        "go_sum_modules",
        [
            [("example.org/plain", "v1.0.0")],
            [("example.org/plain", "v1.0.0"), ("example.org/fork", "v1.2.1")],
        ],
        ids=["replacement-not-in-go.sum", "replacement-in-go.sum"],
    )
    def test_replaced_requirement_is_not_added_under_its_original_path(
        self, tmp_path, go_sum_modules
    ):
        # Only the replacement and the unreplaced module are served by the
        # proxy mock: a request for example.org/original or example.org/local
        # would fail the test.
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\n"
            "go 1.22\n\n"
            "require (\n"
            "\texample.org/original v1.2.0\n"
            "\texample.org/local v0.1.0\n"
            "\texample.org/plain v1.0.0\n"
            ")\n\n"
            "replace (\n"
            "\texample.org/original => example.org/fork v1.2.1\n"
            "\texample.org/local => ../local\n"
            ")\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(_go_sum(*go_sum_modules), encoding="utf-8")
        _mock_go_proxy({("example.org/fork", "v1.2.1"): "", ("example.org/plain", "v1.0.0"): ""})

        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {
            ("example.org/fork", "v1.2.1", self.PROD, 0, (), "go.mod"),
            ("example.org/local", "", self.PROD, 0, (), "go.mod"),
            ("example.org/plain", "v1.0.0", self.PROD, 0, (), "go.mod"),
        }

    @respx.mock
    def test_tool_requirement_missing_from_go_sum_is_dev(self, tmp_path):
        (tmp_path / "go.mod").write_text(
            "module example.com/app\n\n"
            "go 1.24\n\n"
            "require (\n"
            "\texample.org/runtime-lib v1.0.0\n"
            "\texample.org/gen-tool v1.0.0\n"
            ")\n\n"
            "tool example.org/gen-tool/cmd/gen\n",
            encoding="utf-8",
        )
        (tmp_path / "go.sum").write_text(
            _go_sum(("example.org/runtime-lib", "v1.0.0")), encoding="utf-8"
        )
        _mock_go_proxy(
            {("example.org/runtime-lib", "v1.0.0"): "", ("example.org/gen-tool", "v1.0.0"): ""}
        )

        runtime = ("example.org/runtime-lib", "v1.0.0", self.PROD, 0, (), "go.mod")
        assert _go_rows(_resolve_tree(tmp_path, include_dev=False)) == {runtime}
        assert _go_rows(_resolve_tree(tmp_path, include_dev=True)) == {
            runtime,
            ("example.org/gen-tool", "v1.0.0", self.DEV, 0, (), "go.mod"),
        }

    def test_workspace_local_direct_beside_go_sum_is_not_a_row_or_a_root(self, tmp_path):
        # Discovery filters workspace-local requirements before they get
        # here; the resolver filters again, so one is neither added beside
        # the go.sum rows nor used as a root.
        (tmp_path / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
        (tmp_path / "sibling").mkdir()
        (tmp_path / "sibling" / "go.mod").write_text(
            "module example.com/app/sibling\n", encoding="utf-8"
        )
        (tmp_path / "go.sum").write_text(_go_sum(("example.org/lib", "v1.0.0")), encoding="utf-8")
        from licenseal.transitive import _resolve_go_transitive  # noqa: PLC2701

        with httpx.Client() as client:
            deps = _resolve_go_transitive(
                direct_go_deps=[_go_direct("example.com/app/sibling", "v0.1.0")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                go_mod_fetcher=lambda u, c: None,
            )
        assert _go_rows(deps) == {("example.org/lib", "v1.0.0", self.PROD, 1, (), "")}


class TestJavaTransitiveResolution:
    """Java transitive resolution: lockfile-first (Gradle), else deps.dev
    ``:dependencies`` walk per direct Maven/Gradle dep, with
    reachability-based PROD/DEV attribution and a multi-module
    workspace-local filter."""

    @staticmethod
    def _stub_deps_fetcher(
        graph: dict[tuple[str, str], tuple[list[tuple[str, str]], list[tuple[str, str, str, str]]]],
    ):
        """Build a stub ``(name, version) -> (nodes, edges, unread)`` fetcher.

        ``graph`` maps each ``(direct_name, direct_version)`` to the
        deps.dev :dependencies response shape — the list of (name,
        version) child nodes plus the list of edge tuples
        ``(from_name, from_version, to_name, to_version)``. Every graph is
        read in full: nothing is ever unread.
        """

        def fetcher(name: str, version: str, _client: httpx.Client, **_kwargs):
            nodes, edges = graph.get((name, version), ([], []))
            return nodes, edges, []

        return fetcher

    def test_gradle_lockfile_path_used_when_present(self, tmp_path):
        # gradle.lockfile entries are emitted as depth=0 with
        # classpath-based group attribution. No deps.dev calls for
        # lockfile-covered deps.
        (tmp_path / "gradle.lockfile").write_text(
            "org.springframework:spring-core:5.3.20=compileClasspath,runtimeClasspath\n"
            "junit:junit:4.13.2=testCompileClasspath,testRuntimeClasspath\n",
            encoding="utf-8",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[
                    _java_dep("org.springframework:spring-core", "5.3.20"),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        names = {d.name for d in deps}
        assert names == {"org.springframework:spring-core", "junit:junit"}
        spring = next(d for d in deps if d.name == "org.springframework:spring-core")
        junit = next(d for d in deps if d.name == "junit:junit")
        assert spring.group == DependencyGroup.PROD
        assert junit.group == DependencyGroup.DEV
        # ``==X.Y.Z`` form lets ``_drop_phantom_unresolved`` collapse
        # any discovery-side phantom unresolved entries against these.
        assert spring.version_constraint == "==5.3.20"

    def test_gradle_lockfile_no_dev_drops_test_classpaths(self, tmp_path):
        (tmp_path / "gradle.lockfile").write_text(
            "junit:junit:4.13.2=testCompileClasspath,testRuntimeClasspath\n",
            encoding="utf-8",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        # Lockfile entry is DEV-only; --no-dev drops it.
        assert deps == []

    def test_deps_dev_path_walks_uncovered_direct_deps(self, tmp_path):
        # No Gradle lockfile → all direct deps go through deps.dev.
        # Direct dep pulls in a transitive via the deps.dev graph.
        graph = {
            ("org.springframework:spring-core", "5.3.20"): (
                [("org.springframework:spring-jcl", "5.3.20")],
                [
                    (
                        "org.springframework:spring-core",
                        "5.3.20",
                        "org.springframework:spring-jcl",
                        "5.3.20",
                    )
                ],
            )
        }
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[
                    _java_dep(
                        "org.springframework:spring-core",
                        "5.3.20",
                        source="pom.xml",
                    ),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
        by_name = {d.name: d for d in deps}
        assert "org.springframework:spring-core" in by_name
        assert "org.springframework:spring-jcl" in by_name
        # Direct is depth=0, ancestors empty.
        spring_core = by_name["org.springframework:spring-core"]
        assert spring_core.depth == 0
        assert spring_core.version_constraint == "==5.3.20"
        assert spring_core.source == "pom.xml"
        # Transitive is depth=1, reaches via the direct dep.
        spring_jcl = by_name["org.springframework:spring-jcl"]
        assert spring_jcl.depth == 1
        assert spring_jcl.direct_ancestors == ("org.springframework:spring-core",)
        assert spring_jcl.group == DependencyGroup.PROD

    def test_node_without_an_edge_belongs_to_the_direct_that_lists_it(self, tmp_path):
        # A node deps.dev returns in a direct's subgraph is attributed to
        # that direct whether or not the response's edges connect it.
        graph = {
            ("g:a", "1.0"): (
                [("g:transitive", "1.0"), ("g:orphan", "2.0")],
                # Edge only from a→transitive, not a→orphan.
                [("g:a", "1.0", "g:transitive", "1.0")],
            )
        }
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[_java_dep("g:a", "1.0")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
        orphan = next(d for d in deps if d.name == "g:orphan")
        assert orphan.group == DependencyGroup.PROD
        assert orphan.direct_ancestors == ("g:a",)

    def test_dev_root_transitive_inherits_dev_filtered_by_no_dev(self, tmp_path):
        # A DEV direct dep pulling in a transitive — the transitive
        # inherits DEV by reachability. --no-dev drops it.
        graph = {
            ("g:test-only", "1.0"): (
                [("g:test-utils", "1.0")],
                [("g:test-only", "1.0", "g:test-utils", "1.0")],
            )
        }
        with httpx.Client() as client:
            deps_with_dev = _resolve_java_transitive(
                direct_java_deps=[_java_dep("g:test-only", "1.0", group=DependencyGroup.DEV)],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
            deps_no_dev = _resolve_java_transitive(
                direct_java_deps=[_java_dep("g:test-only", "1.0", group=DependencyGroup.DEV)],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
        # With --dev: both DEV deps surface.
        names_dev = {d.name for d in deps_with_dev}
        assert names_dev == {"g:test-only", "g:test-utils"}
        for d in deps_with_dev:
            assert d.group == DependencyGroup.DEV
        # --no-dev: direct DEV dep is excluded before walking, transitive
        # never gets reached.
        assert deps_no_dev == []

    def test_unparseable_version_passes_through_unchanged(self, tmp_path):
        # A direct dep whose version expression names no single version
        # (range syntax) gets emitted as-is so the license resolver still
        # sees it. No deps.dev walk attempted.
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[_java_dep("g:a", "[1.0,2.0)")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        assert len(deps) == 1
        # Version preserved unchanged — the license resolver will route
        # this to UNKNOWN itself.
        assert deps[0].version_constraint == "[1.0,2.0)"

    def test_workspace_local_artifact_filtered_from_transitive_output(self, tmp_path):
        # Multi-module Maven project: ``com.example:parent`` declares
        # ``<modules>core</modules>`` and the ``core`` submodule has its
        # own pom.xml. A transitive sweep that surfaces ``com.example:core``
        # must NOT include it (in-tree, not published to Central).
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0.0</version>
    <modules>
        <module>core</module>
    </modules>
</project>
""",
            encoding="utf-8",
        )
        (tmp_path / "core").mkdir()
        (tmp_path / "core" / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.example</groupId>
        <artifactId>parent</artifactId>
        <version>1.0.0</version>
    </parent>
    <artifactId>core</artifactId>
</project>
""",
            encoding="utf-8",
        )
        # deps.dev returns the workspace-local artifact as a transitive
        # (in a real scan this would come up because the artifact is
        # published — but in our in-tree multi-module case it's a
        # sibling, not a real dep). The filter must drop it.
        graph = {
            ("org.external:lib", "1.0"): (
                [("com.example:core", "1.0.0")],
                [("org.external:lib", "1.0", "com.example:core", "1.0.0")],
            )
        }
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[_java_dep("org.external:lib", "1.0")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
        names = {d.name for d in deps}
        assert "org.external:lib" in names
        assert "com.example:core" not in names

    def test_workspace_local_direct_dep_filtered(self, tmp_path):
        # Symmetric: a discovery-side direct dep matching a workspace-
        # local artifact MUST NOT slip through the transitive walker.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0.0</version>
</project>
""",
            encoding="utf-8",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[_java_dep("com.example:parent", "1.0.0")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        assert deps == []

    def test_mixed_lockfile_and_deps_dev_path(self, tmp_path):
        # gradle.lockfile covers one direct dep; the other direct
        # (Maven-side) goes through deps.dev. Both surface in the
        # output, neither double-emitted.
        (tmp_path / "gradle.lockfile").write_text(
            "org.gradle:from-lockfile:1.0=compileClasspath\n",
            encoding="utf-8",
        )
        graph = {
            ("com.example:from-pom", "2.0"): (
                [("com.example:from-pom-dep", "3.0")],
                [
                    (
                        "com.example:from-pom",
                        "2.0",
                        "com.example:from-pom-dep",
                        "3.0",
                    )
                ],
            )
        }
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[
                    _java_dep("org.gradle:from-lockfile", "1.0"),
                    _java_dep("com.example:from-pom", "2.0"),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
        names = {d.name for d in deps}
        # All three (lockfile dep + pom-side direct + its transitive).
        assert "org.gradle:from-lockfile" in names
        assert "com.example:from-pom" in names
        assert "com.example:from-pom-dep" in names

    def test_no_direct_no_lockfile_returns_empty(self, tmp_path):
        # Defensive: no Java deps, no lockfile → empty output without
        # any deps.dev calls.
        called: list[tuple[str, str]] = []

        def tracking_fetcher(name: str, version: str, _client: httpx.Client, **_kwargs):
            called.append((name, version))
            return ([], [], [])

        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=tracking_fetcher,
            )
        assert deps == []
        assert called == []

    def test_gradle_lockfile_entry_with_the_coordinate_of_an_own_module_is_a_row(self, tmp_path):
        # Gradle locks no project dependency: the entry is the published
        # module, which another build of the repository uses.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.example</groupId>
    <artifactId>core</artifactId>
    <version>1.0.0</version>
</project>
""",
            encoding="utf-8",
        )
        (tmp_path / "gradle.lockfile").write_text(
            "com.example:core:1.0.0=compileClasspath\norg.real:lib:2.0.0=compileClasspath\n",
            encoding="utf-8",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        assert {d.name for d in deps} == {"com.example:core", "org.real:lib"}

    def test_deps_dev_node_matching_direct_not_double_emitted(self, tmp_path):
        # deps.dev's :dependencies response includes the SELF root by
        # convention; we already strip that in ``fetch_maven_dependencies``.
        # But a real-world response can ALSO list the same artifact as
        # a non-SELF node when it appears in a diamond shape (e.g.
        # another direct dep depends on it). The walker must not
        # double-emit it at depth=1 — the depth=0 emission is canonical.
        graph = {
            ("g:a", "1.0"): (
                # Includes g:b which is ALSO a direct (next entry).
                [("g:b", "2.0")],
                [("g:a", "1.0", "g:b", "2.0")],
            ),
            ("g:b", "2.0"): ([], []),
        }
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[
                    _java_dep("g:a", "1.0"),
                    _java_dep("g:b", "2.0"),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
        b_entries = [d for d in deps if d.name == "g:b"]
        # ``g:b`` appears once (the depth=0 direct), not twice.
        assert len(b_entries) == 1
        assert b_entries[0].depth == 0

    def test_orphan_node_filtered_when_dev_disabled(self, tmp_path):
        # An orphan node that the conservative fallback would assign
        # PROD is emitted regardless of ``include_dev``. But a transitive
        # whose only reachability is via a DEV root, with include_dev=False,
        # must be dropped before the emit. Construct a scenario where a
        # transitive's ancestors are exclusively DEV roots.
        graph = {
            # PROD root with no transitives.
            ("g:prod-root", "1.0"): ([], []),
            # DEV root pulling in one transitive.
            ("g:dev-root", "1.0"): (
                [("g:dev-transitive", "1.0")],
                [("g:dev-root", "1.0", "g:dev-transitive", "1.0")],
            ),
        }
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[
                    _java_dep("g:prod-root", "1.0"),
                    _java_dep("g:dev-root", "1.0", group=DependencyGroup.DEV),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,  # drop DEV
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(graph),
            )
        names = {d.name for d in deps}
        # DEV root and its DEV transitive both filtered.
        assert "g:dev-root" not in names
        assert "g:dev-transitive" not in names
        assert "g:prod-root" in names

    def test_parent_chain_dm_resolves_version(self, tmp_path):
        # BOM-consumer pattern: child POM declares a dep without version;
        # the parent POM's <dependencyManagement> supplies it. The
        # transitive walker should fetch the parent POM (via Maven
        # Central) and surface the managed version, then walk the
        # transitive graph for the resolved dep.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.parent</groupId>
        <artifactId>parent-bom</artifactId>
        <version>1.0.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        # Stub pom_fetcher: returns the parent POM that declares the
        # managed version for the dep.
        def pom_fetcher(url, _client):
            if "com/parent/parent-bom/1.0.0/parent-bom-1.0.0.pom" in url:
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.parent</groupId>
    <artifactId>parent-bom</artifactId>
    <version>1.0.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>5.0.0</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        # Direct dep declared without version (would normally be UNKNOWN).
        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "5.0.0"): ([], []),
                    }
                ),
            )
        # Parent DM resolved the version; the dep is emitted at the
        # resolved version, ready for license lookup.
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==5.0.0"

    def test_parent_chain_dm_via_bom_import(self, tmp_path):
        # BOM-import pattern: parent's <dependencyManagement> imports
        # another BOM (<scope>import</scope>); the imported BOM holds
        # the managed version. Standard ``-dependencies`` BOM pattern.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.bom</groupId>
                <artifactId>my-bom</artifactId>
                <version>2.0.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/bom/my-bom/2.0.0/my-bom-2.0.0.pom" in url:
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.bom</groupId>
    <artifactId>my-bom</artifactId>
    <version>2.0.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>7.7.7</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "7.7.7"): ([], []),
                    }
                ),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==7.7.7"

    def test_dm_walk_bom_of_bom_recurses_to_find_coord(self, tmp_path):
        # BOM-of-BOM pattern: source's DM imports an outer BOM whose own
        # DM imports an inner BOM that holds the managed version. The
        # walker MUST recurse past depth 1 to find it. Cap is
        # _MAX_BOM_DEPTH; here we exercise depth 2 with success.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.bom</groupId>
                <artifactId>outer-bom</artifactId>
                <version>1.0.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/bom/outer-bom/1.0.0/outer-bom-1.0.0.pom" in url:
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.bom</groupId>
    <artifactId>outer-bom</artifactId>
    <version>1.0.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.bom</groupId>
                <artifactId>inner-bom</artifactId>
                <version>1.5.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            if "com/bom/inner-bom/1.5.0/inner-bom-1.5.0.pom" in url:
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.bom</groupId>
    <artifactId>inner-bom</artifactId>
    <version>1.5.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>9.9.9</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "9.9.9"): ([], []),
                    }
                ),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==9.9.9"

    def test_dm_walk_bom_chain_exhausts_max_depth(self, tmp_path):
        # BOM-of-BOM chain longer than _MAX_BOM_DEPTH: the walker stops
        # recursing and the coord stays unresolved. Counterpart to the
        # success-path BOM-of-BOM test above; this proves the cap fires.
        # Build N nested BOMs (N > _MAX_BOM_DEPTH); each imports the
        # next; the LAST holds the coord. Source POM imports BOM 0.
        bom_count = _MAX_BOM_DEPTH + 2
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.bom</groupId>
                <artifactId>b0</artifactId>
                <version>1.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            for i in range(bom_count):
                if f"com/bom/b{i}/1.0/b{i}-1.0.pom" in url:
                    if i == bom_count - 1:
                        return {
                            "text": f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.bom</groupId>
    <artifactId>b{i}</artifactId>
    <version>1.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>5.5.5</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                        }
                    return {
                        "text": f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.bom</groupId>
    <artifactId>b{i}</artifactId>
    <version>1.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.bom</groupId>
                <artifactId>b{i + 1}</artifactId>
                <version>1.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                    }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        # Cap exhausted before reaching the last BOM with the coord.
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == ""

    def test_dm_walk_parent_property_inherited_for_dep_version(self, tmp_path):
        # Parent-property inheritance for DEP VERSIONS: grandparent's
        # <properties> defines ``lib.ver``; parent's DM uses
        # ``<version>${lib.ver}</version>``; child omits version. The
        # walker must walk grandparent → parent to compute the
        # property dict that resolves parent's DM-version-token.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>p1</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/x/p1/1.0/p1-1.0.pom" in url:
                # Parent: DM references ${lib.ver} but does NOT define it.
                # The property lives in p2 (grandparent).
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>p2</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>p1</artifactId>
    <version>1.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>${lib.ver}</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            if "com/x/p2/1.0/p2-1.0.pom" in url:
                # Grandparent: defines the property used by p1's DM
                # version token. Walker must inherit it into p1's
                # property dict for the version to resolve.
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>p2</artifactId>
    <version>1.0</version>
    <properties>
        <lib.ver>4.4.4</lib.ver>
    </properties>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "4.4.4"): ([], []),
                    }
                ),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==4.4.4"

    def test_property_token_in_dep_version_resolves_via_parent(self, tmp_path):
        # Pattern B: source POM declares <version>${some.version}</version>
        # but the property is defined in the parent's <properties> block,
        # not the child's. Discovery's local-only expansion leaves the
        # literal in place; the walker must accumulate parent properties
        # and re-expand.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>p</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
            <version>${some.version}</version>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/x/p/1.0/p-1.0.pom" in url:
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>p</artifactId>
    <version>1.0</version>
    <properties>
        <some.version>9.9.9</some.version>
    </properties>
</project>
"""
                }
            return None

        prop_token_dep = Dependency(
            name="com.example:lib",
            version_constraint="${some.version}",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[prop_token_dep],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "9.9.9"): ([], []),
                    }
                ),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==9.9.9"

    def test_property_token_resolves_via_grandparent(self, tmp_path):
        # Pattern B at depth 2: ${revision} defined in grandparent, not
        # in the immediate parent. The walk must traverse multiple levels.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>p1</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
            <version>${revision}</version>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/x/p1/1.0/p1-1.0.pom" in url:
                # Mid parent — no properties of its own, just chains to p2.
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>p2</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>p1</artifactId>
    <version>1.0</version>
</project>
"""
                }
            if "com/x/p2/1.0/p2-1.0.pom" in url:
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>p2</artifactId>
    <version>1.0</version>
    <properties>
        <revision>7.7.7</revision>
    </properties>
</project>
"""
                }
            return None

        dep = Dependency(
            name="com.example:lib",
            version_constraint="${revision}",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[dep],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "7.7.7"): ([], []),
                    }
                ),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==7.7.7"

    def test_property_token_unreadable_source_pom_keeps_dep_versionless(self, tmp_path):
        # Defensive: source pom path doesn't exist (typo, deleted between
        # discovery and resolution). The dep flows through with the literal
        # token intact.
        dep = Dependency(
            name="com.example:lib",
            version_constraint="${some.version}",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="missing/pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[dep],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "${some.version}"

    def test_property_token_unresolvable_keeps_dep_versionless(self, tmp_path):
        # Pattern B failure path: ${unknown.prop} not defined anywhere in
        # the parent chain. The dep should flow through with the literal
        # token untouched — license resolver will UNKNOWN it (correct
        # signal: we couldn't determine which version applies).
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
            <version>${unknown.prop}</version>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        dep = Dependency(
            name="com.example:lib",
            version_constraint="${unknown.prop}",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[dep],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        # Literal token preserved — no fake version invented from thin air.
        assert lib.version_constraint == "${unknown.prop}"

    def test_property_token_project_version_resolves_locally(self, tmp_path):
        # Pattern B with the special ${project.version} token: refers to
        # the local POM's own version. _project_properties exposes it,
        # so the resolution doesn't even need to fetch parent POMs.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>3.5.2</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
            <version>${project.version}</version>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        dep = Dependency(
            name="com.example:lib",
            version_constraint="${project.version}",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )

        # Asserting no pom_fetcher calls would over-specify (the helper
        # is allowed to walk for parent properties even when not needed);
        # the key invariant is that ${project.version} resolves to the
        # local pom's version without external fetches required for
        # this case.
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[dep],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "3.5.2"): ([], []),
                    }
                ),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==3.5.2"

    def test_concrete_version_passes_through_unchanged(self, tmp_path):
        # Defensive: a dep with a concrete version (no ${...} and not
        # empty) of a POM without a parent needs no request.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>1.0</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
            <version>2.5.0</version>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )
        called: list[str] = []

        def pom_fetcher(url, _client):
            called.append(url)
            return None

        dep = Dependency(
            name="com.example:lib",
            version_constraint="2.5.0",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[dep],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher(
                    {
                        ("com.example:lib", "2.5.0"): ([], []),
                    }
                ),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==2.5.0"
        # No pom_fetcher calls — concrete version short-circuits both
        # the DM walk (Pattern A) and the property-token walk (Pattern B).
        assert called == []

    def test_parent_dm_walk_failure_passes_through_versionless(self, tmp_path):
        # When the parent chain is unreachable / no DM match found,
        # the dep flows through with empty version (current UNKNOWN
        # behavior). Defense: no crash, no infinite walk.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.missing</groupId>
        <artifactId>missing-parent</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(_url, _client):
            return None  # All parent fetches fail

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        # The version-less dep flows through untouched.
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == ""

    def test_dm_resolution_skipped_when_source_missing(self, tmp_path):
        # Defensive: if a dep has no source field (e.g., synthesized
        # somewhere upstream), the DM walk has no anchor POM to start
        # from. Pass through unchanged.
        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="",  # no source
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        assert len(deps) == 1
        assert deps[0].version_constraint == ""

    def test_dm_walk_unreadable_source_pom_returns_empty(self, tmp_path):
        # When the dep's source file can't be read (typo, deleted,
        # encoding issue), the dep passes through unchanged.
        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="missing/pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        assert deps[0].version_constraint == ""

    def test_dm_walk_unresolved_parent_version_stops(self, tmp_path):
        # If a parent's <version> is itself ${...} and the property
        # isn't defined locally, we can't fetch the parent POM —
        # stop the walk cleanly, dep passes through unresolved.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>parent</artifactId>
        <version>${revision}</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )
        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,  # not called
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        assert deps[0].version_constraint == ""

    def test_dm_walk_skips_dm_entry_with_empty_coords(self, tmp_path):
        # Malformed DM entries (missing groupId or artifactId) must be
        # skipped silently; they shouldn't poison the lookup or crash.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId></groupId>
                <artifactId>orphan</artifactId>
                <version>1.0</version>
            </dependency>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>3.0.0</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )
        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({("com.example:lib", "3.0.0"): ([], [])}),
            )
        # The orphan is skipped and the second entry matches.
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==3.0.0"

    def test_dm_walk_dm_entry_with_unresolved_property_skipped(self, tmp_path):
        # An entry whose version is an unresolved ${...} gives no version,
        # not a literal "${revision}".
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.parent</groupId>
        <artifactId>parent</artifactId>
        <version>1.0.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/parent/parent/1.0.0/parent-1.0.0.pom" in url:
                # Parent declares the dep but with unresolved ${revision}.
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.parent</groupId>
    <artifactId>parent</artifactId>
    <version>1.0.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>${revision}</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        # Unresolved ${revision} → no match → dep stays version-less.
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == ""

    def test_dm_walk_bom_fetch_failure_continues_to_parent(self, tmp_path):
        # When a BOM import fetch fails, the walker continues to the
        # parent chain rather than crashing or stopping.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.parent</groupId>
        <artifactId>parent</artifactId>
        <version>2.0.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.unreachable</groupId>
                <artifactId>missing-bom</artifactId>
                <version>1.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "missing-bom" in url:
                return None  # BOM fetch fails
            if "com/parent/parent/2.0.0/parent-2.0.0.pom" in url:
                return {
                    "text": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.parent</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>9.0.0</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({("com.example:lib", "9.0.0"): ([], [])}),
            )
        # BOM fetch failed → walker proceeded to parent → resolved.
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==9.0.0"

    def test_dm_walk_bom_returns_no_match_continues_to_parent(self, tmp_path):
        # BOM POM fetched successfully but doesn't contain the coord.
        # Walker should keep going to the parent chain.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.parent</groupId>
        <artifactId>parent</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.unrelated</groupId>
                <artifactId>unrelated-bom</artifactId>
                <version>1.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "unrelated-bom" in url:
                return {
                    "text": """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.unrelated</groupId>
    <artifactId>unrelated-bom</artifactId>
    <version>1.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.other</groupId>
                <artifactId>other</artifactId>
                <version>9.9</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            if "com/parent/parent/1.0/parent-1.0.pom" in url:
                return {
                    "text": """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.parent</groupId>
    <artifactId>parent</artifactId>
    <version>1.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>4.4.4</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({("com.example:lib", "4.4.4"): ([], [])}),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==4.4.4"

    def test_dm_walk_parent_dm_property_expands_to_empty(self, tmp_path):
        # Edge case: a parent POM's DM entry references a property
        # that's defined as an empty string. _parse_pom keeps the entry
        # (non-empty literal ${...} input), but _expand_properties
        # collapses it to "" — the guard at line 484 of transitive.py
        # then drops the entry instead of yielding a coord-less search.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.parent</groupId>
        <artifactId>parent</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/parent/parent/1.0/parent-1.0.pom" in url:
                # The DM has one entry whose groupId is ``${empty.prop}``
                # AND the parent defines that property as the empty
                # string. Expansion produces "" → guard skip. The
                # second entry resolves the coord normally.
                return {
                    "text": """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.parent</groupId>
    <artifactId>parent</artifactId>
    <version>1.0</version>
    <properties>
        <empty.prop></empty.prop>
    </properties>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>${empty.prop}</groupId>
                <artifactId>collapsed</artifactId>
                <version>1.0</version>
            </dependency>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>5.5</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({("com.example:lib", "5.5"): ([], [])}),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==5.5"

    def test_dm_walk_parent_with_malformed_dm_entries(self, tmp_path):
        # Parent POM's DM contains malformed entries (empty groupId, a
        # mixed import-and-regular pair). The walker must skip them and
        # find the real coord further down the list. This exercises the
        # _search_dm_for_coord paths that discovery's local-DM
        # short-circuit can hide.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.parent</groupId>
        <artifactId>parent</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/parent/parent/1.0/parent-1.0.pom" in url:
                # Parent POM: orphan first (empty group → skipped),
                # then a BOM-import entry (sets has_bom=True), then the
                # real coord (returned with has_bom flag preserved).
                return {
                    "text": """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.parent</groupId>
    <artifactId>parent</artifactId>
    <version>1.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId></groupId>
                <artifactId>orphan</artifactId>
                <version>1.0</version>
            </dependency>
            <dependency>
                <groupId>com.bom</groupId>
                <artifactId>side-bom</artifactId>
                <version>1.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>6.6.6</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({("com.example:lib", "6.6.6"): ([], [])}),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==6.6.6"

    def test_dm_walk_iter_bom_imports_skips_non_imports_and_malformed(self, tmp_path):
        # _iter_bom_imports must skip both non-import DM entries (so it
        # yields only ``<scope>import</scope>`` shaped entries) AND
        # import entries with malformed coords (empty fields, unresolved
        # ${…} in version). Set up a parent POM whose DM contains:
        # 1. A non-import entry (skipped)
        # 2. An import with unresolved ${version} (skipped)
        # 3. A valid import that resolves the coord.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.parent</groupId>
        <artifactId>parent</artifactId>
        <version>1.0</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        def pom_fetcher(url, _client):
            if "com/parent/parent/1.0/parent-1.0.pom" in url:
                # Parent has NO direct match for com.example:lib, but
                # has BOM imports — forcing _iter_bom_imports to be
                # called. The first entry is non-import (skipped); the
                # second is an import with unresolved ${...} (skipped);
                # the third is a valid import.
                return {
                    "text": """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.parent</groupId>
    <artifactId>parent</artifactId>
    <version>1.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.unrelated</groupId>
                <artifactId>plain-dep</artifactId>
                <version>1.0</version>
            </dependency>
            <dependency>
                <groupId>com.junk</groupId>
                <artifactId>junk-bom</artifactId>
                <version>${unresolved}</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
            <dependency>
                <groupId>com.real</groupId>
                <artifactId>real-bom</artifactId>
                <version>2.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            if "com/real/real-bom/2.0/real-bom-2.0.pom" in url:
                return {
                    "text": """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.real</groupId>
    <artifactId>real-bom</artifactId>
    <version>2.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>8.0</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({("com.example:lib", "8.0"): ([], [])}),
            )
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == "==8.0"

    def test_dm_walk_exhausts_max_depth(self, tmp_path):
        # Construct a parent chain longer than _MAX_PARENT_DEPTH; the
        # walker stops and returns empty for the coord.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>p0</artifactId>
        <version>1</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )
        # Build a chain of N parents (N > _MAX_PARENT_DEPTH); each
        # points to the next; the LAST has the coord. Walker should
        # exhaust depth before reaching the last.
        chain = [f"p{i}" for i in range(_MAX_PARENT_DEPTH + 3)]

        def pom_fetcher(url, _client):
            for i, name in enumerate(chain):
                if f"com/x/{name}/1/{name}-1.pom" in url:
                    if i == len(chain) - 1:
                        return {
                            "text": f"""<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>{name}</artifactId>
    <version>1</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>lib</artifactId>
                <version>2.0</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
"""
                        }
                    return {
                        "text": f"""<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>{chain[i + 1]}</artifactId>
        <version>1</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>{name}</artifactId>
    <version>1</version>
</project>
"""
                    }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        # Max depth exhausted; version stays empty.
        lib = next(d for d in deps if d.name == "com.example:lib")
        assert lib.version_constraint == ""

    def test_dm_walk_parent_depth_cap_bounds_fetch_count(self, tmp_path):
        # The depth cap must actually bound network traffic — without an
        # explicit fetch-count assertion, a regression that walks the
        # full chain but discards the late-arriving result would still
        # produce empty version and pass test_dm_walk_exhausts_max_depth.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>p0</artifactId>
        <version>1</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>child</artifactId>
    <version>0.1</version>
</project>
""",
            encoding="utf-8",
        )
        # Build a chain twice as deep as the cap. Late entries MUST NOT
        # be touched — that's what "the cap fires" actually means.
        chain = [f"p{i}" for i in range(_MAX_PARENT_DEPTH * 2 + 2)]
        fetched: set[str] = set()

        def pom_fetcher(url, _client):
            for i, name in enumerate(chain):
                if f"com/x/{name}/1/{name}-1.pom" in url:
                    fetched.add(name)
                    # Blank parent pointing onward; none holds the coord.
                    if i == len(chain) - 1:
                        return {
                            "text": f"""<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.x</groupId>
    <artifactId>{name}</artifactId>
    <version>1</version>
</project>
"""
                        }
                    return {
                        "text": f"""<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.x</groupId>
        <artifactId>{chain[i + 1]}</artifactId>
        <version>1</version>
    </parent>
    <groupId>com.x</groupId>
    <artifactId>{name}</artifactId>
    <version>1</version>
</project>
"""
                    }
            return None

        version_less = Dependency(
            name="com.example:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        # The walker may touch chain entries up to the parent + property-
        # accumulation cap (_MAX_PARENT_DEPTH per direction, applied at
        # each step of the outer parent walk that also caps at the same
        # depth). It MUST NOT touch entries past 2 * _MAX_PARENT_DEPTH —
        # a regression that walks the full chain would reach the final
        # entry. The boundary entry being unfetched is the cap-firing
        # invariant.
        late_entries = {chain[-1], chain[-2]}
        assert not (late_entries & fetched), (
            f"Walker touched late chain entries past the cap: {late_entries & fetched}"
        )

    def test_dm_walk_workspace_local_parent_read_from_disk(self, tmp_path):
        # The reactor-multi-module pattern: the submodule's <parent>
        # is the reactor root, which is itself a workspace-local POM
        # (NOT published to Maven Central). The walker must read the
        # parent from disk; trying to fetch it via the network would
        # 404. This is the common multi-module-reactor shape that was
        # the primary source of the ~30% no-version UNKNOWN rate
        # before this fix.
        # Reactor root: holds the DM block with the managed version.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.example</groupId>
    <artifactId>reactor</artifactId>
    <version>1.0.0</version>
    <packaging>pom</packaging>
    <modules>
        <module>submodule</module>
    </modules>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>org.external</groupId>
                <artifactId>extdep</artifactId>
                <version>7.7.7</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
""",
            encoding="utf-8",
        )
        # Submodule: declares extdep without version; parent is the
        # workspace-local reactor.
        (tmp_path / "submodule").mkdir()
        (tmp_path / "submodule" / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <parent>
        <groupId>com.example</groupId>
        <artifactId>reactor</artifactId>
        <version>1.0.0</version>
    </parent>
    <artifactId>submodule</artifactId>
    <dependencies>
        <dependency>
            <groupId>org.external</groupId>
            <artifactId>extdep</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )

        # pom_fetcher must NOT be called for the reactor root — it's
        # workspace-local. If the walker calls the network for it, we
        # flag that here.
        network_calls: list[str] = []

        def pom_fetcher(url, _client):
            network_calls.append(url)
            return None

        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        java_deps = [d for d in direct_deps if d.ecosystem == Ecosystem.JAVA]
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=java_deps,
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({("org.external:extdep", "7.7.7"): ([], [])}),
            )
        extdep = next(d for d in deps if d.name == "org.external:extdep")
        # Resolved via the on-disk reactor root.
        assert extdep.version_constraint == "==7.7.7"
        # No network fetch attempted for the workspace-local reactor.
        assert not any("com/example/reactor" in u for u in network_calls)

    def test_dm_walk_workspace_local_bom_read_from_disk(self, tmp_path):
        # Symmetric: a BOM import in a parent's DM may itself point at
        # a workspace-local artifact (a monorepo that publishes its own
        # BOM module). Read it from disk rather than try the network.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.example</groupId>
    <artifactId>app</artifactId>
    <version>1.0.0</version>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>com.example</groupId>
                <artifactId>internal-bom</artifactId>
                <version>1.0.0</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>org.external</groupId>
            <artifactId>extdep</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )
        (tmp_path / "bom" / "pom.xml").parent.mkdir(exist_ok=True)
        (tmp_path / "bom" / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.example</groupId>
    <artifactId>internal-bom</artifactId>
    <version>1.0.0</version>
    <packaging>pom</packaging>
    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>org.external</groupId>
                <artifactId>extdep</artifactId>
                <version>9.9.9</version>
            </dependency>
        </dependencies>
    </dependencyManagement>
</project>
""",
            encoding="utf-8",
        )

        network_calls: list[str] = []

        def pom_fetcher(url, _client):
            network_calls.append(url)
            return None

        version_less = Dependency(
            name="org.external:extdep",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=pom_fetcher,
                deps_fetcher=self._stub_deps_fetcher({("org.external:extdep", "9.9.9"): ([], [])}),
            )
        extdep = next(d for d in deps if d.name == "org.external:extdep")
        assert extdep.version_constraint == "==9.9.9"
        # No network fetch for the workspace-local BOM.
        assert not any("com/example/internal-bom" in u for u in network_calls)

    def test_dm_walk_parent_block_without_version_terminates(self, tmp_path):
        # Defensive: a <parent> block that declares groupId + artifactId
        # but omits <version>, AND the parent isn't workspace-local —
        # we can't fetch the parent without a version, so the walk
        # stops cleanly.
        (tmp_path / "pom.xml").write_text(
            """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <groupId>com.example</groupId>
    <artifactId>app</artifactId>
    <version>1.0.0</version>
    <parent>
        <groupId>org.somewhere</groupId>
        <artifactId>some-parent</artifactId>
    </parent>
    <dependencies>
        <dependency>
            <groupId>org.external</groupId>
            <artifactId>lib</artifactId>
        </dependency>
    </dependencies>
</project>
""",
            encoding="utf-8",
        )
        version_less = Dependency(
            name="org.external:lib",
            version_constraint="",
            ecosystem=Ecosystem.JAVA,
            group=DependencyGroup.PROD,
            source="pom.xml",
        )
        with httpx.Client() as client:
            deps = _resolve_java_transitive(
                direct_java_deps=[version_less],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda u, c: None,
                pom_fetcher=lambda u, c: None,
                deps_fetcher=self._stub_deps_fetcher({}),
            )
        # No version on parent, not workspace-local → can't fetch →
        # walk stops, dep unresolved.
        assert deps[0].version_constraint == ""

    def test_walk_through_resolve_transitive_uses_java_branch(self, tmp_path):
        # End-to-end through the public ``resolve_transitive`` entry
        # point: a Java direct dep → ``_resolve_java_transitive`` runs.
        # No lockfile so the deps.dev path fires.
        respx.start()
        try:
            respx.get(
                "https://api.deps.dev/v3/systems/MAVEN/packages/"
                "com.example%3Aa/versions/1.0:dependencies"
            ).mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "nodes": [
                            {
                                "versionKey": {
                                    "system": "MAVEN",
                                    "name": "com.example:a",
                                    "version": "1.0",
                                },
                                "relation": "SELF",
                            },
                            {
                                "versionKey": {
                                    "system": "MAVEN",
                                    "name": "com.example:b",
                                    "version": "2.0",
                                },
                                "relation": "DIRECT",
                            },
                        ],
                        "edges": [{"fromNode": 0, "toNode": 1}],
                    },
                )
            )
            with httpx.Client() as client:
                deps = resolve_transitive(
                    direct_deps=[_java_dep("com.example:a", "1.0")],
                    project_path=tmp_path,
                    include_dev=True,
                    max_depth=10,
                    client=client,
                )
            names = {d.name for d in deps}
            assert names == {"com.example:a", "com.example:b"}
        finally:
            respx.stop()

    @respx.mock
    def test_versionless_gradle_dependency_is_not_read_as_a_pom(self, tmp_path):
        # A Gradle coordinate without a concrete version has no POM whose
        # parent chain could supply one. With no registry listing the
        # artifact it stays as declared, and the build file is never parsed
        # as XML (which would surface as a gap on it): all that is recorded
        # on it is that it has no lockfile.
        (tmp_path / "build.gradle").write_text(
            "dependencies {\n"
            "    implementation 'org.example:managed'\n"
            "    implementation group: 'org.example', name: 'templated', version: '${libVersion}'\n"
            "}\n",
            encoding="utf-8",
        )
        for registry in (
            "https://repo.maven.apache.org/maven2",
            "https://dl.google.com/dl/android/maven2",
            "https://repo.jenkins-ci.org/public",
        ):
            respx.get(f"{registry}/org/example/managed/maven-metadata.xml").respond(404)
        with collect_read_diagnostics() as diags, httpx.Client() as client:
            direct, _ = discover_all_dependencies(tmp_path)
            deps = resolve_transitive(
                direct_deps=direct,
                project_path=tmp_path,
                include_dev=True,
                max_depth=10,
                client=client,
            )
        assert [(d.name, d.version_constraint, d.source) for d in deps] == [
            ("org.example:managed", "", "build.gradle"),
            ("org.example:templated", "${libVersion}", "build.gradle"),
        ]
        # The version with a placeholder is a gap as well.
        assert [(d.path, d.missing_lockfile) for d in diags] == [
            (tmp_path / "build.gradle", False),
            (tmp_path / "build.gradle", True),
        ]

    @respx.mock
    def test_versionless_gradle_dependency_pinned_by_lockfile(self, tmp_path):
        # With a gradle.lockfile, the resolved version of a bare
        # ``group:artifact`` declaration comes from the lockfile.
        (tmp_path / "build.gradle").write_text(
            "dependencies {\n    implementation 'org.example:managed'\n}\n",
            encoding="utf-8",
        )
        (tmp_path / "gradle.lockfile").write_text(
            "org.example:managed:3.1.0=compileClasspath,runtimeClasspath\n",
            encoding="utf-8",
        )
        with collect_read_diagnostics() as diags, httpx.Client() as client:
            direct, _ = discover_all_dependencies(tmp_path)
            deps = resolve_transitive(
                direct_deps=direct,
                project_path=tmp_path,
                include_dev=True,
                max_depth=10,
                client=client,
            )
        assert [(d.name, d.version_constraint, d.source) for d in deps] == [
            ("org.example:managed", "==3.1.0", "build.gradle")
        ]
        assert diags == []


# ===========================================================================
# .NET transitive walker
# ===========================================================================


def _dotnet_dep(
    name: str,
    version: str = "",
    *,
    group: DependencyGroup = DependencyGroup.PROD,
    source: str = "App.csproj",
) -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=Ecosystem.DOTNET,
        group=group,
        source=source,
    )


def _write(path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class TestResolveDotnetTransitive:
    """Direct tests of ``_resolve_dotnet_transitive`` via injected fetchers."""

    def test_nuget_lockfile_first_covers_direct(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "packages.lock.json",
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "Newtonsoft.Json": {
                                "type": "Direct",
                                "resolved": "13.0.1",
                            },
                            "System.Text.Json": {
                                "type": "Transitive",
                                "resolved": "8.0.0",
                                "dependencies": {},
                            },
                        }
                    },
                }
            ),
        )

        def deps_fetcher_unused(*args, **kwargs):
            raise AssertionError("Lockfile should cover direct deps")

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Newtonsoft.Json", "13.0.1")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=deps_fetcher_unused,
            )
        names = {d.name for d in out}
        assert "Newtonsoft.Json" in names
        assert "System.Text.Json" in names

    def test_package_that_a_project_outside_the_scan_requires(self, tmp_path):
        # The project reference is a row, named after its file. The lockfile
        # writes the project in lower case, and lists what it requires.
        _write(
            tmp_path / "App.csproj",
            '<Project><ItemGroup><ProjectReference Include="..\\Other\\Other.csproj" />'
            '<PackageReference Include="Tool" Version="1.0.0" PrivateAssets="all" />'
            "</ItemGroup></Project>",
        )
        _write(
            tmp_path / "packages.lock.json",
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "Tool": {
                                "type": "Direct",
                                "resolved": "1.0.0",
                                "dependencies": {"Deep": "3.0.0"},
                            },
                            "Deep": {"type": "Transitive", "resolved": "3.0.0"},
                            "other": {"type": "Project", "dependencies": {"Deep": "[3.0.0, )"}},
                        }
                    },
                }
            ),
        )
        direct, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            out = resolve_transitive(
                direct_deps=direct,
                project_path=tmp_path,
                include_dev=False,
                max_depth=10,
                client=client,
            )
        assert {(d.name, d.group, d.direct_ancestors) for d in out} == {
            ("Other", DependencyGroup.PROD, ()),
            ("Deep", DependencyGroup.PROD, ("Other",)),
        }

    def test_lockfile_dev_dep_filtered_when_no_dev(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "packages.lock.json",
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {"net8.0": {"xunit": {"type": "Direct", "resolved": "2.6.1"}}},
                }
            ),
        )
        # Direct dep marked DEV; lockfile entry matches by name.
        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("xunit", "2.6.1", group=DependencyGroup.DEV)],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        assert {d.name for d in out} == set()

    def test_paket_lockfile_path(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "paket.lock",
            "NUGET\n  remote: https://api.nuget.org/v3/index.json\n"
            "    Newtonsoft.Json (13.0.1)\n"
            "    Serilog (3.1.1)\n",
        )
        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Newtonsoft.Json", "13.0.1")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        names = {d.name for d in out}
        assert names == {"Newtonsoft.Json", "Serilog"}

    def test_paket_dev_filtered_when_no_dev(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "paket.lock",
            "NUGET\n  remote: https://api.nuget.org/v3/index.json\n"
            "    KeepMe (1.0)\n"
            "GROUP Test\n"
            "NUGET\n  remote: https://api.nuget.org/v3/index.json\n"
            "    TestOnly (2.0)\n",
        )
        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=False,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        names = {d.name for d in out}
        assert "KeepMe" in names
        assert "TestOnly" not in names

    def test_deps_dev_walk_for_uncovered_direct(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        # No lockfile present; deps.dev returns one transitive child.
        calls: list[tuple[str, str]] = []

        def deps_fetcher(name, version, client, *, fetcher):
            calls.append((name, version))
            return (
                [("System.Text.Json", "8.0.0")],
                [("Newtonsoft.Json", "13.0.1", "System.Text.Json", "8.0.0")],
                [],
            )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Newtonsoft.Json", "13.0.1")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=deps_fetcher,
            )
        assert calls == [("Newtonsoft.Json", "13.0.1")]
        names = {d.name for d in out}
        assert "Newtonsoft.Json" in names
        assert "System.Text.Json" in names
        # Transitive is at depth=1.
        trans = next(d for d in out if d.name == "System.Text.Json")
        assert trans.depth == 1
        # Reachability puts it under the prod root.
        assert trans.direct_ancestors == ("Newtonsoft.Json",)

    def test_unparseable_version_emitted_without_walk(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Lib", "$(NotResolved)")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: _unreachable(),
            )
        # Dep flows through with the literal version, no walk attempted.
        assert len(out) == 1
        assert out[0].version_constraint == "$(NotResolved)"

    def test_workspace_local_project_id_filtered(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        # An in-tree project shares its name with what would otherwise
        # be a NuGet PackageReference; the workspace-local filter drops it.
        _write(
            tmp_path / "Shared.Lib" / "Shared.Lib.csproj",
            """<Project Sdk="Microsoft.NET.Sdk" />""",
        )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Shared.Lib", "1.0.0")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        assert out == []

    def test_node_belongs_to_the_direct_whose_subgraph_lists_it(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        def deps_fetcher(name, version, client, *, fetcher):
            # A node of the direct's subgraph, with no edge leading to it:
            # the subgraph it came in decides, not the edges.
            return (
                [("OrphanDep", "9.0.0")],
                [],
                [],
            )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Newtonsoft.Json", "13.0.1")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=deps_fetcher,
            )
        orphan = next(d for d in out if d.name == "OrphanDep")
        assert orphan.group == DependencyGroup.PROD
        assert orphan.direct_ancestors == ("Newtonsoft.Json",)

    def test_no_walkable_direct_returns_no_extras(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        # All directs have unparseable versions; walkable list is empty.
        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[
                    _dotnet_dep("Lib1", "$(X)"),
                    _dotnet_dep("Lib2", ""),
                ],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: _unreachable(),
            )
        # Both directs flow through as-is.
        assert len(out) == 2
        assert all(d.depth == 0 for d in out)

    def test_workspace_local_node_in_subgraph_filtered(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "Local.Module" / "Local.Module.csproj",
            """<Project Sdk="Microsoft.NET.Sdk" />""",
        )

        def deps_fetcher(name, version, client, *, fetcher):
            return (
                [("Local.Module", "1.0"), ("RealDep", "2.0")],
                [
                    ("Newtonsoft.Json", "13.0.1", "Local.Module", "1.0"),
                    ("Newtonsoft.Json", "13.0.1", "RealDep", "2.0"),
                ],
                [],
            )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Newtonsoft.Json", "13.0.1")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=deps_fetcher,
            )
        names = {d.name for d in out}
        assert "Local.Module" not in names
        assert "RealDep" in names

    def test_paket_lockfile_entry_with_the_name_of_an_own_project_is_a_row(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "Local.Lib" / "Local.Lib.csproj",
            """<Project Sdk="Microsoft.NET.Sdk" />""",
        )
        _write(
            tmp_path / "paket.lock",
            "NUGET\n  remote: https://api.nuget.org/v3/index.json\n"
            "    Local.Lib (1.0)\n"
            "    Real.Lib (2.0)\n",
        )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        # Paket locks packages only.
        assert {d.name for d in out} == {"Local.Lib", "Real.Lib"}

    def test_lockfile_transitive_emitted_as_depth_one_prod(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "packages.lock.json",
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "TransitiveOnly": {
                                "type": "Transitive",
                                "resolved": "5.0.0",
                            }
                        }
                    },
                }
            ),
        )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        trans = next(d for d in out if d.name == "TransitiveOnly")
        assert trans.depth == 1
        assert trans.group == DependencyGroup.PROD


def _unreachable():
    raise AssertionError("deps_fetcher should not be called in this test")


class TestResolveDotnetTransitiveEdgeBranches:
    """Targeted tests for less-traveled branches in ``_resolve_dotnet_transitive``."""

    def test_nuget_lockfile_entry_with_the_name_of_an_own_project(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        # The lockfile says which entry is a project and which a package.
        for name in ("Shared.Lib", "Own.Lib"):
            _write(tmp_path / name / f"{name}.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
        _write(
            tmp_path / "packages.lock.json",
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "Shared.Lib": {"type": "Direct", "resolved": "1.0"},
                            "Own.Lib": {"type": "Project"},
                            "RealDep": {"type": "Transitive", "resolved": "2.0"},
                        }
                    },
                }
            ),
        )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        assert {d.name for d in out} == {"Shared.Lib", "RealDep"}

    def test_paket_entry_at_another_version_than_a_nuget_lockfile_entry(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        _write(
            tmp_path / "packages.lock.json",
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {"net8.0": {"Shared": {"type": "Direct", "resolved": "1.0"}}},
                }
            ),
        )
        # Paket lockfile also holds Shared, at another version: both
        # versions are rows.
        _write(
            tmp_path / "paket.lock",
            "NUGET\n  remote: https://api.nuget.org/v3/index.json\n"
            "    Shared (2.0)\n"
            "    OnlyPaket (3.0)\n",
        )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=lambda *a, **kw: ([], [], []),
            )
        assert {(d.name, d.version_constraint) for d in out} == {
            ("Shared", "==1.0"),
            ("Shared", "==2.0"),
            ("OnlyPaket", "==3.0"),
        }

    def test_subgraph_node_overlapping_direct_skipped(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        # deps.dev returns a node that's already a direct dep (self-edge
        # or back-reference). The walker already emitted the direct above,
        # so the merged-nodes loop must skip re-emitting at depth=1.
        def deps_fetcher(name, version, client, *, fetcher):
            return (
                [("Newtonsoft.Json", "13.0.1"), ("OtherDep", "5.0")],
                [("Newtonsoft.Json", "13.0.1", "OtherDep", "5.0")],
                [],
            )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("Newtonsoft.Json", "13.0.1")],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=deps_fetcher,
            )
        # Direct emitted once (at depth=0) + OtherDep transitive at depth=1.
        newtonsoft_entries = [d for d in out if d.name == "Newtonsoft.Json"]
        assert len(newtonsoft_entries) == 1
        assert newtonsoft_entries[0].depth == 0

    def test_dev_only_reachable_transitive_attributed_dev(self, tmp_path):
        from licenseal.transitive import _resolve_dotnet_transitive

        # Direct dep is DEV; its transitive subgraph carries a node not
        # reachable from any PROD root → dev_anc branch.
        def deps_fetcher(name, version, client, *, fetcher):
            return (
                [("DevTransitive", "1.0")],
                [("xunit", "2.6.1", "DevTransitive", "1.0")],
                [],
            )

        with httpx.Client() as client:
            out = _resolve_dotnet_transitive(
                direct_dotnet_deps=[_dotnet_dep("xunit", "2.6.1", group=DependencyGroup.DEV)],
                project_path=tmp_path,
                exclude_paths=frozenset(),
                include_dev=True,
                client=client,
                max_workers=4,
                fetcher=lambda url, c: None,
                deps_fetcher=deps_fetcher,
            )
        dev_trans = next(d for d in out if d.name == "DevTransitive")
        assert dev_trans.group == DependencyGroup.DEV
        assert dev_trans.direct_ancestors == ("xunit",)


class TestResolveTransitiveDotnetDispatch:
    """Verify resolve_transitive wires .NET deps through _resolve_dotnet_transitive."""

    def test_dispatch_routes_dotnet_deps(self, tmp_path):
        _write(
            tmp_path / "packages.lock.json",
            json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1"}}
                    },
                }
            ),
        )
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps=[_dotnet_dep("Newtonsoft.Json", "13.0.1")],
                project_path=tmp_path,
                include_dev=True,
                max_depth=10,
                client=client,
            )
        names = {d.name for d in deps if d.ecosystem == Ecosystem.DOTNET}
        assert "Newtonsoft.Json" in names


def _csproj(*references: tuple[str, str, bool]) -> str:
    """A project file with one ``(name, version, private_assets)`` reference each."""
    items = "".join(
        f'    <PackageReference Include="{name}" Version="{version}"'
        + (' PrivateAssets="all"' if private else "")
        + " />\n"
        for name, version, private in references
    )
    return f'<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n{items}  </ItemGroup>\n</Project>\n'


def _nuget_lock(*tfms: dict) -> str:
    """A ``packages.lock.json`` with one ``{name: (type, version, [children])}`` map per TFM."""
    return json.dumps(
        {
            "version": 1,
            "dependencies": {
                f"tfm{index}": {
                    name: {
                        "type": entry_type,
                        "resolved": version,
                        "dependencies": dict.fromkeys(children, "1.0.0"),
                    }
                    for name, (entry_type, version, children) in packages.items()
                }
                for index, packages in enumerate(tfms)
            },
        }
    )


class TestNugetLockfileGraph:
    """From files on disk: a NuGet lockfile's edges decide group and ancestors,
    rooted at the ``PackageReference`` items discovery found."""

    @staticmethod
    def _resolve(tmp_path, *, include_dev: bool) -> dict[str, Dependency]:
        direct, _ = discover_all_dependencies(tmp_path)

        def no_registry_walk(*args, **kwargs):
            raise AssertionError("the lockfile covers every direct dependency")

        with httpx.Client() as client:
            deps = resolve_transitive(
                direct,
                tmp_path,
                include_dev=include_dev,
                max_depth=50,
                client=client,
                pom_fetcher=no_registry_walk,
            )
        assert len({d.name for d in deps}) == len(deps)
        return {d.name: d for d in deps}

    def test_dev_only_chain_is_dev(self, tmp_path):
        # DevTool is a PrivateAssets="all" reference; DevChild is reached
        # only through it.
        _write(
            tmp_path / "App.csproj",
            _csproj(("ProdLib", "1.0.0", False), ("DevTool", "2.0.0", True)),
        )
        _write(
            tmp_path / "packages.lock.json",
            _nuget_lock(
                {
                    "ProdLib": ("Direct", "1.0.0", ["ProdChild"]),
                    "ProdChild": ("Transitive", "1.1.0", []),
                    "DevTool": ("Direct", "2.0.0", ["DevChild"]),
                    "DevChild": ("Transitive", "2.1.0", []),
                }
            ),
        )
        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {name: (d.group, d.depth, d.direct_ancestors) for name, d in prod_only.items()} == {
            "ProdLib": (DependencyGroup.PROD, 0, ()),
            "ProdChild": (DependencyGroup.PROD, 1, ("ProdLib",)),
        }

        with_dev = self._resolve(tmp_path, include_dev=True)
        assert {name: (d.group, d.depth, d.direct_ancestors) for name, d in with_dev.items()} == {
            "ProdLib": (DependencyGroup.PROD, 0, ()),
            "ProdChild": (DependencyGroup.PROD, 1, ("ProdLib",)),
            "DevTool": (DependencyGroup.DEV, 0, ()),
            "DevChild": (DependencyGroup.DEV, 1, ("DevTool",)),
        }
        assert with_dev["DevTool"].source == "App.csproj"

    def test_dev_direct_that_production_depends_on_is_prod(self, tmp_path):
        # SharedLib is a PrivateAssets="all" reference and also a dependency
        # of the production ProdLib, so it ships, and so does its own child.
        _write(
            tmp_path / "App.csproj",
            _csproj(("ProdLib", "1.0.0", False), ("SharedLib", "3.0.0", True)),
        )
        _write(
            tmp_path / "packages.lock.json",
            _nuget_lock(
                {
                    "ProdLib": ("Direct", "1.0.0", ["SharedLib"]),
                    "SharedLib": ("Direct", "3.0.0", ["SharedChild"]),
                    "SharedChild": ("Transitive", "3.1.0", []),
                }
            ),
        )
        expected = {
            "ProdLib": (DependencyGroup.PROD, 0, ()),
            "SharedLib": (DependencyGroup.PROD, 0, ()),
            "SharedChild": (DependencyGroup.PROD, 1, ("ProdLib", "SharedLib")),
        }
        for include_dev in (False, True):
            deps = self._resolve(tmp_path, include_dev=include_dev)
            assert {
                name: (d.group, d.depth, d.direct_ancestors) for name, d in deps.items()
            } == expected
            assert deps["SharedLib"].source == "App.csproj"

    def test_shared_transitive_across_target_frameworks(self, tmp_path):
        # Shared is reached only from the dev tool under one target framework
        # and from the production library under the other; TfmOnlyChild
        # hangs off the dev tool under the second framework only.
        _write(
            tmp_path / "App.csproj",
            _csproj(("ProdLib", "1.0.0", False), ("DevTool", "2.0.0", True)),
        )
        _write(
            tmp_path / "packages.lock.json",
            _nuget_lock(
                {
                    "DevTool": ("Direct", "2.0.0", ["Shared"]),
                    "ProdLib": ("Direct", "1.0.0", []),
                    "Shared": ("Transitive", "3.0.0", []),
                },
                {
                    "DevTool": ("Direct", "2.0.0", ["TfmOnlyChild"]),
                    "ProdLib": ("Direct", "1.0.0", ["Shared"]),
                    "Shared": ("Transitive", "3.0.0", []),
                    "TfmOnlyChild": ("Transitive", "4.0.0", []),
                },
            ),
        )
        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {name: (d.group, d.direct_ancestors) for name, d in prod_only.items()} == {
            "ProdLib": (DependencyGroup.PROD, ()),
            "Shared": (DependencyGroup.PROD, ("ProdLib",)),
        }
        with_dev = self._resolve(tmp_path, include_dev=True)
        assert with_dev["Shared"].group == DependencyGroup.PROD
        assert with_dev["TfmOnlyChild"].group == DependencyGroup.DEV
        assert with_dev["TfmOnlyChild"].direct_ancestors == ("DevTool",)

    @pytest.mark.parametrize(
        ("tools_dir", "app_dir"),
        # Lockfiles are read in directory order: dev-only first, then PROD first.
        [("a-tools", "b-app"), ("b-tools", "a-app")],
    )
    def test_shared_transitive_across_projects(self, tmp_path, tools_dir, app_dir):
        # Two projects, each with its own lockfile. Shared is reached only
        # from a dev tool in one and from a production library in the other.
        _write(tmp_path / tools_dir / "Tools.csproj", _csproj(("DevTool", "2.0.0", True)))
        _write(
            tmp_path / tools_dir / "packages.lock.json",
            _nuget_lock(
                {
                    "DevTool": ("Direct", "2.0.0", ["Shared", "DevChild"]),
                    "Shared": ("Transitive", "3.0.0", []),
                    "DevChild": ("Transitive", "2.1.0", []),
                }
            ),
        )
        _write(tmp_path / app_dir / "App.csproj", _csproj(("ProdLib", "1.0.0", False)))
        _write(
            tmp_path / app_dir / "packages.lock.json",
            _nuget_lock(
                {
                    "ProdLib": ("Direct", "1.0.0", ["Shared"]),
                    "Shared": ("Transitive", "3.0.0", []),
                }
            ),
        )
        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {name: (d.group, d.direct_ancestors) for name, d in prod_only.items()} == {
            "ProdLib": (DependencyGroup.PROD, ()),
            "Shared": (DependencyGroup.PROD, ("ProdLib",)),
        }
        with_dev = self._resolve(tmp_path, include_dev=True)
        assert {name: (d.group, d.direct_ancestors) for name, d in with_dev.items()} == {
            "ProdLib": (DependencyGroup.PROD, ()),
            "Shared": (DependencyGroup.PROD, ("DevTool", "ProdLib")),
            "DevTool": (DependencyGroup.DEV, ()),
            "DevChild": (DependencyGroup.DEV, ("DevTool",)),
        }

    def test_workspace_project_in_lockfile_is_traversed_but_not_reported(self, tmp_path):
        # The entry of an in-tree project is not a published package, so it is
        # not reported; its children are still reached through it.
        _write(tmp_path / "App.csproj", _csproj(("ProdLib", "1.0.0", False)))
        _write(tmp_path / "Sibling" / "Sibling.csproj", '<Project Sdk="Microsoft.NET.Sdk" />')
        _write(
            tmp_path / "packages.lock.json",
            _nuget_lock(
                {
                    "ProdLib": ("Direct", "1.0.0", ["Sibling"]),
                    "Sibling": ("Project", "", ["SiblingChild"]),
                    "SiblingChild": ("Transitive", "1.1.0", []),
                }
            ),
        )
        deps = self._resolve(tmp_path, include_dev=False)
        assert {name: d.direct_ancestors for name, d in deps.items()} == {
            "ProdLib": (),
            "SiblingChild": ("ProdLib",),
        }

    def test_directory_build_references_root_the_lockfile_graph(self, tmp_path):
        # SharedLib and the PrivateAssets="all" SharedTool are declared in
        # Directory.Build files, not in the project. They are roots like the
        # project's own reference: the tool's chain is dev, and the library's
        # child is attributed to it.
        _write(tmp_path / "App.csproj", _csproj(("ProdLib", "1.0.0", False)))
        _write(tmp_path / "Directory.Build.props", _csproj(("SharedTool", "2.0.0", True)))
        _write(tmp_path / "Directory.Build.targets", _csproj(("SharedLib", "3.0.0", False)))
        _write(
            tmp_path / "packages.lock.json",
            _nuget_lock(
                {
                    "ProdLib": ("Direct", "1.0.0", []),
                    "SharedTool": ("Direct", "2.0.0", ["ToolChild"]),
                    "ToolChild": ("Transitive", "2.1.0", []),
                    "SharedLib": ("Direct", "3.0.0", ["LibChild"]),
                    "LibChild": ("Transitive", "3.1.0", []),
                }
            ),
        )
        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {
            name: (d.group, d.depth, d.direct_ancestors, d.source) for name, d in prod_only.items()
        } == {
            "ProdLib": (DependencyGroup.PROD, 0, (), "App.csproj"),
            "SharedLib": (DependencyGroup.PROD, 0, (), "Directory.Build.targets"),
            "LibChild": (DependencyGroup.PROD, 1, ("SharedLib",), ""),
        }
        with_dev = self._resolve(tmp_path, include_dev=True)
        assert {name: (d.group, d.direct_ancestors, d.source) for name, d in with_dev.items()} == {
            "ProdLib": (DependencyGroup.PROD, (), "App.csproj"),
            "SharedLib": (DependencyGroup.PROD, (), "Directory.Build.targets"),
            "LibChild": (DependencyGroup.PROD, ("SharedLib",), ""),
            "SharedTool": (DependencyGroup.DEV, (), "Directory.Build.props"),
            "ToolChild": (DependencyGroup.DEV, ("SharedTool",), ""),
        }


class TestDotnetReferencesOutsideTheProjectBody:
    """From files on disk, with no lockfile: references declared in a
    ``Directory.Build`` file or inside a ``<Choose>`` branch are walked on the
    registry like the references in a project's body."""

    @staticmethod
    def _mock_nuspec(name: str, version: str, child: str = ""):
        dependency = f'<dependency id="{child}" version="1.0.0" />' if child else ""
        lower = name.lower()
        return respx.get(
            f"https://api.nuget.org/v3-flatcontainer/{lower}/{version}/{lower}.nuspec"
        ).mock(
            return_value=httpx.Response(
                200,
                text=(
                    '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                    f"<metadata><id>{name}</id><version>{version}</version>"
                    f"<dependencies>{dependency}</dependencies></metadata></package>"
                ),
            )
        )

    @staticmethod
    def _resolve(tmp_path, *, include_dev: bool) -> dict[str, Dependency]:
        direct, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct, tmp_path, include_dev=include_dev, max_depth=50, client=client
            )
        assert len({d.name for d in deps}) == len(deps)
        return {d.name: d for d in deps}

    @respx.mock
    def test_build_file_and_choose_references_are_walked(self, tmp_path):
        _write(
            tmp_path / "Directory.Build.props",
            """<Project>
  <PropertyGroup>
    <SharedVersion>1.0.0</SharedVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="SharedLib" Version="$(SharedVersion)" />
    <PackageReference Include="SharedTool" Version="2.0.0" PrivateAssets="all" />
  </ItemGroup>
</Project>""",
        )
        _write(
            tmp_path / "src" / "App.csproj",
            """<Project Sdk="Microsoft.NET.Sdk">
  <Choose>
    <When Condition="'$(TargetFramework)' == 'net48'">
      <ItemGroup>
        <PackageReference Include="BranchLib" Version="3.0.0" />
      </ItemGroup>
    </When>
    <Otherwise>
      <ItemGroup>
        <PackageReference Include="OtherLib" Version="4.0.0" />
      </ItemGroup>
    </Otherwise>
  </Choose>
  <ItemGroup>
    <PackageReference Include="EitherLib" Version="5.0.0"
        Condition="'$(Configuration)' == 'Debug' Or '$(Configuration)' == 'Release'" />
    <PackageReference Include="ElementTool" Version="6.0.0">
      <PrivateAssets>all</PrivateAssets>
    </PackageReference>
  </ItemGroup>
</Project>""",
        )
        production = {
            "SharedLib": ("1.0.0", "SharedChild", "Directory.Build.props"),
            "BranchLib": ("3.0.0", "BranchChild", "src/App.csproj"),
            "OtherLib": ("4.0.0", "OtherChild", "src/App.csproj"),
            "EitherLib": ("5.0.0", "EitherChild", "src/App.csproj"),
        }
        development = {
            "SharedTool": ("2.0.0", "SharedToolChild", "Directory.Build.props"),
            "ElementTool": ("6.0.0", "ElementToolChild", "src/App.csproj"),
        }
        dev_routes = []
        for name, (version, child, _) in production.items():
            self._mock_nuspec(name, version, child)
            self._mock_nuspec(child, "1.0.0")
        for name, (version, child, _) in development.items():
            dev_routes.append(self._mock_nuspec(name, version, child))
            dev_routes.append(self._mock_nuspec(child, "1.0.0"))

        def expected(declared: dict, group: DependencyGroup) -> dict:
            rows = {}
            for name, (version, child, source) in declared.items():
                rows[name] = (f"=={version}", group, 0, (), source)
                rows[child] = ("==1.0.0", group, 1, (name,), "")
            return rows

        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {
            name: (d.version_constraint, d.group, d.depth, d.direct_ancestors, d.source)
            for name, d in prod_only.items()
        } == expected(production, DependencyGroup.PROD)
        assert not any(route.called for route in dev_routes)

        with_dev = self._resolve(tmp_path, include_dev=True)
        assert {
            name: (d.version_constraint, d.group, d.depth, d.direct_ancestors, d.source)
            for name, d in with_dev.items()
        } == {
            **expected(production, DependencyGroup.PROD),
            **expected(development, DependencyGroup.DEV),
        }


_PAKET_FIXTURE = Path(__file__).parent / "fixtures" / "paket" / "trailing_options"


def _paket_fixture_package_lines() -> list[tuple[str, str, str, str]]:
    """``(group, name, pinned version, trailing options)`` per package line of the fixture.

    Read without the parser under test: Paket writes a package line with
    exactly four spaces of indent and a dependency edge with six.
    """
    group = "Main"
    out: list[tuple[str, str, str, str]] = []
    for line in (_PAKET_FIXTURE / "paket.lock").read_text(encoding="utf-8").splitlines():
        if line.startswith("GROUP "):
            group = line.split()[1]
        match = re.fullmatch(r" {4}(\S+) \(([^)]+)\)(.*)", line)
        if match:
            out.append((group, match.group(1), match.group(2), match.group(3)))
    return out


class TestPaketLockfile:
    """From files on disk: every package line of a ``paket.lock`` is one row at
    its pinned version, and a dependency-edge line is never a row."""

    @staticmethod
    def _resolve(project_path: Path, *, include_dev: bool) -> list[Dependency]:
        direct, _ = discover_all_dependencies(project_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct, project_path, include_dev=include_dev, max_depth=50, client=client
            )
        assert len({(d.name, d.version_constraint) for d in deps}) == len(deps)
        return deps

    def test_every_package_line_is_reported_at_its_pinned_version(self):
        # A lockfile in the shape large Paket workspaces produce: three
        # groups, most package lines ending in an option, a package repeated
        # across groups at different pins, and edge lines that name a package
        # ahead of its own entry.
        lines = _paket_fixture_package_lines()
        assert len(lines) == 219
        assert len({name for _, name, _, _ in lines}) == 159
        assert sum(1 for *_, options in lines if options) == 136
        pins = {(name, f"=={version}") for _, name, version, _ in lines}
        # No line repeats another: a package in two groups is pinned differently.
        assert len(pins) == 219
        main_pins = {(name, f"=={version}") for group, name, version, _ in lines if group == "Main"}
        assert len(main_pins) == 120

        def rows(deps: list[Dependency]) -> set[tuple[str, str]]:
            return {(d.name, d.version_constraint) for d in deps}

        # Every pin of every group is a row, in the group it is pinned in.
        with_dev = self._resolve(_PAKET_FIXTURE, include_dev=True)
        assert rows(with_dev) == pins
        assert rows([d for d in with_dev if d.group == DependencyGroup.PROD]) == main_pins
        # The twelve packages paket.dependencies lists keep it as their
        # source, at each of their pins.
        declared = {d.name for d in with_dev if d.source == "paket.dependencies"}
        assert len(declared) == 12
        assert sum(1 for d in with_dev if d.name in declared) == 15
        assert {d.source for d in with_dev if d.name in declared} == {"paket.dependencies"}
        assert {d.source for d in with_dev} == {"paket.dependencies", "paket.lock"}

        # Without --dev: the main group, whole, and nothing else. The
        # production rows do not depend on the flag.
        prod_only = self._resolve(_PAKET_FIXTURE, include_dev=False)
        assert rows(prod_only) == main_pins
        assert all(d.group == DependencyGroup.PROD for d in prod_only)

    def test_pin_wins_over_an_edge_constraint_listed_first(self, tmp_path):
        # Zeta.Lib is named by an edge under Alpha.Lib before its own package
        # line, in the main group and again in a Test group at another pin.
        _write(
            tmp_path / "paket.lock",
            "NUGET\n"
            "  remote: https://api.nuget.org/v3/index.json\n"
            "    Alpha.Lib (1.0.0)\n"
            "      Zeta.Lib (>= 4.3.2) - restriction: >= netstandard2.0\n"
            "    Zeta.Lib (6.0.5) - restriction: >= netstandard2.0\n"
            "\n"
            "GROUP Test\n"
            "RESTRICTION: == net6.0\n"
            "NUGET\n"
            "  remote: https://api.nuget.org/v3/index.json\n"
            "    Test.Lib (2.0.0) - framework: net6.0\n"
            "      Zeta.Lib (>= 7.0)\n"
            "    Zeta.Lib (8.0.1)\n",
        )
        prod_only = self._resolve(tmp_path, include_dev=False)
        assert {(d.name, d.version_constraint, d.group) for d in prod_only} == {
            ("Alpha.Lib", "==1.0.0", DependencyGroup.PROD),
            ("Zeta.Lib", "==6.0.5", DependencyGroup.PROD),
        }
        with_dev = self._resolve(tmp_path, include_dev=True)
        assert {(d.name, d.version_constraint, d.group) for d in with_dev} == {
            ("Alpha.Lib", "==1.0.0", DependencyGroup.PROD),
            ("Zeta.Lib", "==6.0.5", DependencyGroup.PROD),
            ("Test.Lib", "==2.0.0", DependencyGroup.DEV),
            # The Test group's own pin of Zeta.Lib is a row of its own.
            ("Zeta.Lib", "==8.0.1", DependencyGroup.DEV),
        }

    @respx.mock
    def test_direct_dep_named_only_by_an_edge_is_walked(self, tmp_path):
        # EdgeOnly.Lib is declared in paket.dependencies, but the lockfile
        # names it only in an edge under Host.Lib. An edge does not cover a
        # direct dependency, so it is resolved from the registry instead of
        # being reported at the edge's constraint.
        _write(
            tmp_path / "paket.dependencies",
            "source https://api.nuget.org/v3/index.json\n\n"
            "nuget Host.Lib 1.0.0\nnuget EdgeOnly.Lib 2.0.0\n",
        )
        _write(
            tmp_path / "paket.lock",
            "NUGET\n"
            "  remote: https://api.nuget.org/v3/index.json\n"
            "    Host.Lib (1.0.0) - restriction: >= netstandard2.0\n"
            "      EdgeOnly.Lib (>= 1.5)\n",
        )
        routes = {}
        for name, version, child in (
            ("Host.Lib", "1.0.0", ""),
            ("EdgeOnly.Lib", "2.0.0", '<dependency id="Edge.Child" version="3.0.0" />'),
            ("Edge.Child", "3.0.0", ""),
        ):
            lower = name.lower()
            routes[name] = respx.get(
                f"https://api.nuget.org/v3-flatcontainer/{lower}/{version}/{lower}.nuspec"
            ).mock(
                return_value=httpx.Response(
                    200,
                    text=(
                        '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                        f"<metadata><id>{name}</id><version>{version}</version>"
                        f"<dependencies>{child}</dependencies></metadata></package>"
                    ),
                )
            )

        deps = {d.name: d for d in self._resolve(tmp_path, include_dev=False)}
        assert {name: (d.version_constraint, d.depth, d.source) for name, d in deps.items()} == {
            "Host.Lib": ("==1.0.0", 0, "paket.dependencies"),
            "EdgeOnly.Lib": ("==2.0.0", 0, "paket.dependencies"),
            "Edge.Child": ("==3.0.0", 1, ""),
        }
        assert deps["Edge.Child"].direct_ancestors == ("EdgeOnly.Lib",)
        # The lockfile covers Host.Lib, so it is not walked.
        assert not routes["Host.Lib"].called


class TestResolveVersionPhp:
    """Direct unit tests for _resolve_version PHP branches.

    Mirrors the npm/Python branches' coverage shape: the BFS walker calls
    _resolve_version once per node, and PHP requires specific tests because
    Packagist's response shape differs from npm's (no dist-tags, descending
    list of version entries).
    """

    def _dep(self, name: str = "acme/lib", spec: str = "^1.0"):
        return Dependency(
            name=name,
            version_constraint=spec,
            ecosystem=Ecosystem.PHP,
            group=DependencyGroup.PROD,
        )

    def _packagist_url(self, name: str) -> str:
        return f"https://repo.packagist.org/p2/{name}.json"

    @respx.mock
    def test_pinned_returns_immediately(self):
        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(spec="==2.5.0"),
                Ecosystem.PHP,
                client,
                fetcher=httpx.AsyncClient,  # type: ignore[arg-type]  # not called for pinned
            )
        assert v == "2.5.0"

    @respx.mock
    def test_pinned_v_prefix_stripped(self):
        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(spec="==v2.5.0"),
                Ecosystem.PHP,
                client,
                fetcher=httpx.AsyncClient,  # type: ignore[arg-type]
            )
        assert v == "2.5.0"

    @respx.mock
    def test_fetcher_failure_returns_empty(self):
        respx.get(self._packagist_url("acme/lib")).mock(return_value=httpx.Response(404))
        with httpx.Client() as client:
            from licenseal.resolvers.http import fetch_registry_json

            v = _resolve_version(
                self._dep(spec="^1.0"),
                Ecosystem.PHP,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == ""

    @respx.mock
    def test_no_entries_returns_empty(self):
        respx.get(self._packagist_url("acme/lib")).mock(
            return_value=httpx.Response(200, json={"packages": {"acme/lib": []}})
        )
        with httpx.Client() as client:
            from licenseal.resolvers.http import fetch_registry_json

            v = _resolve_version(
                self._dep(spec="^1.0"),
                Ecosystem.PHP,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == ""

    @respx.mock
    def test_empty_spec_returns_latest_version(self):
        # Empty spec → take the first entry (descending order = newest).
        respx.get(self._packagist_url("acme/lib")).mock(
            return_value=httpx.Response(
                200,
                json={
                    "packages": {
                        "acme/lib": [
                            {"version": "v3.0.0"},
                            {"version": "2.0.0"},
                        ]
                    }
                },
            )
        )
        with httpx.Client() as client:
            from licenseal.resolvers.http import fetch_registry_json

            v = _resolve_version(
                self._dep(spec=""),
                Ecosystem.PHP,
                client,
                fetcher=fetch_registry_json,
            )
        # ``v`` prefix stripped.
        assert v == "3.0.0"

    @respx.mock
    def test_star_spec_returns_latest_version(self):
        respx.get(self._packagist_url("acme/lib")).mock(
            return_value=httpx.Response(
                200,
                json={"packages": {"acme/lib": [{"version": "3.0.0"}, {"version": "2.0.0"}]}},
            )
        )
        with httpx.Client() as client:
            from licenseal.resolvers.http import fetch_registry_json

            v = _resolve_version(
                self._dep(spec="*"),
                Ecosystem.PHP,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == "3.0.0"

    @respx.mock
    def test_empty_spec_with_non_string_version_returns_empty(self):
        # Defensive: the first entry's version isn't a string.
        respx.get(self._packagist_url("acme/lib")).mock(
            return_value=httpx.Response(200, json={"packages": {"acme/lib": [{"version": 1}]}})
        )
        with httpx.Client() as client:
            from licenseal.resolvers.http import fetch_registry_json

            v = _resolve_version(
                self._dep(spec=""),
                Ecosystem.PHP,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == ""

    @respx.mock
    def test_range_skips_non_string_versions_in_published_list(self):
        respx.get(self._packagist_url("acme/lib")).mock(
            return_value=httpx.Response(
                200,
                json={
                    "packages": {
                        "acme/lib": [
                            {"version": None},
                            {"version": "3.0.0"},
                            {"version": "2.0.0"},
                        ]
                    }
                },
            )
        )
        with httpx.Client() as client:
            from licenseal.resolvers.http import fetch_registry_json

            v = _resolve_version(
                self._dep(spec="^3.0"),
                Ecosystem.PHP,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == "3.0.0"


class TestRubyLockfileFirstPath:
    """End-to-end Ruby resolution: Gemfile + Gemfile.lock → lockfile-driven graph."""

    def test_lockfile_drives_deps_with_edge_attribution(self, tmp_path):
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            'gem "acme-lib", "~> 1.0"\n'
            "group :test do\n"
            '  gem "acme-test-tool"\n'
            "end\n"
        )
        (tmp_path / "Gemfile.lock").write_text(
            "GEM\n"
            "  remote: https://rubygems.org/\n"
            "  specs:\n"
            "    acme-lib (1.2.3)\n"
            "      acme-transitive (= 4.5.6)\n"
            "    acme-transitive (4.5.6)\n"
            "    acme-test-tool (2.0.0)\n"
            "\n"
            "DEPENDENCIES\n"
            "  acme-lib (~> 1.0)\n"
            "  acme-test-tool\n"
            "\n"
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps,
                tmp_path,
                include_dev=True,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps if d.ecosystem == Ecosystem.RUBY}
        assert names == {"acme-lib", "acme-transitive", "acme-test-tool"}
        transitive = next(d for d in deps if d.name == "acme-transitive")
        assert transitive.depth == 1
        assert transitive.direct_ancestors == ("acme-lib",)
        test_tool = next(d for d in deps if d.name == "acme-test-tool")
        assert test_tool.group == DependencyGroup.DEV

    def test_off_registry_dev_gem_attributed_dev_and_depth0(self, tmp_path):
        # Regression: a git-sourced gem in a :development group must be
        # attributed DEV (the group lives only in the Gemfile) and kept at
        # depth 0. Previously the Gemfile parser dropped off-registry gems
        # before attribution, so it leaked in as a depth-1 PROD entry and
        # showed up under --no-dev.
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            'gem "acme-lib"\n'
            "group :development do\n"
            '  gem "acme-dev", git: "https://github.com/example/acme-dev.git"\n'
            "end\n"
        )
        (tmp_path / "Gemfile.lock").write_text(
            "GIT\n"
            "  remote: https://github.com/example/acme-dev.git\n"
            "  revision: abc123\n"
            "  specs:\n"
            "    acme-dev (0.1.0)\n"
            "\n"
            "GEM\n"
            "  remote: https://rubygems.org/\n"
            "  specs:\n"
            "    acme-lib (1.0.0)\n"
            "\n"
            "DEPENDENCIES\n"
            "  acme-dev!\n"
            "  acme-lib\n"
            "\n"
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        # include_dev=True: acme-dev present at depth 0, DEV, off-registry.
        with httpx.Client() as client:
            with_dev = resolve_transitive(
                direct_deps, tmp_path, include_dev=True, max_depth=50, client=client
            )
        acme_dev = next(d for d in with_dev if d.name == "acme-dev")
        assert acme_dev.depth == 0
        assert acme_dev.group == DependencyGroup.DEV
        assert acme_dev.origin == "git+https://github.com/example/acme-dev.git@abc123"
        assert acme_dev.source == "Gemfile"
        # include_dev=False: acme-dev dropped — no longer leaks in as PROD.
        with httpx.Client() as client:
            prod_only = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        assert "acme-dev" not in {d.name for d in prod_only}

    def test_custom_and_mixed_group_gems_are_prod_roots(self, tmp_path):
        # Only gems whose every group is development / test seed the DEV
        # roots. A gem in a custom group or a mixed list is a PROD root, so
        # it and its exclusive transitives survive the default dev filter.
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            'gem "web-framework"\n'
            "group :database do\n"
            '  gem "db-adapter"\n'
            "end\n"
            "group :production, :test do\n"
            '  gem "runtime-gem"\n'
            "end\n"
            "group :development, :test do\n"
            '  gem "test-tool"\n'
            "end\n"
        )
        (tmp_path / "Gemfile.lock").write_text(
            "GEM\n"
            "  remote: https://rubygems.org/\n"
            "  specs:\n"
            "    adapter-native (3.0.0)\n"
            "    db-adapter (2.0.0)\n"
            "      adapter-native (>= 3.0)\n"
            "    runtime-child (5.0.0)\n"
            "    runtime-gem (4.0.0)\n"
            "      runtime-child (~> 5.0)\n"
            "    test-child (8.0.0)\n"
            "    test-tool (7.0.0)\n"
            "      test-child (>= 8)\n"
            "    web-framework (1.0.0)\n"
            "\n"
            "DEPENDENCIES\n"
            "  db-adapter\n"
            "  runtime-gem\n"
            "  test-tool\n"
            "  web-framework\n"
            "\n"
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            prod_only = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        assert {d.name: d.group for d in prod_only} == dict.fromkeys(
            ("web-framework", "db-adapter", "adapter-native", "runtime-gem", "runtime-child"),
            DependencyGroup.PROD,
        )
        native = next(d for d in prod_only if d.name == "adapter-native")
        assert native.direct_ancestors == ("db-adapter",)

        with httpx.Client() as client:
            with_dev = resolve_transitive(
                direct_deps, tmp_path, include_dev=True, max_depth=50, client=client
            )
        assert {d.name for d in with_dev if d.group == DependencyGroup.DEV} == {
            "test-tool",
            "test-child",
        }

    def test_string_and_word_list_group_names_seed_dev_roots(self, tmp_path):
        # From files on disk: dev groups named with a quoted string or a
        # %i[...] / %w[...] word list are DEV roots exactly like the :symbol
        # spelling, so each tool and its exclusive transitive leave the
        # default scan. A group name the parser can't read stays a PROD root.
        (tmp_path / "Gemfile").write_text(
            'source "https://rubygems.org"\n'
            'gem "runtime-gem"\n'
            "group :test do\n"
            '  gem "symbol-tool"\n'
            "end\n"
            'group "test" do\n'
            '  gem "string-tool"\n'
            "end\n"
            "group *%w[development test] do\n"
            '  gem "list-tool"\n'
            "end\n"
            'gem "inline-string-tool", group: "development"\n'
            'gem "inline-list-tool", groups: %i[development test]\n'
            'gem "unreadable-group-gem", group: BUILD_GROUP\n'
        )
        tools = ("symbol", "string", "list", "inline-string", "inline-list")
        (tmp_path / "Gemfile.lock").write_text(
            "GEM\n"
            "  remote: https://rubygems.org/\n"
            "  specs:\n"
            + "".join(
                f"    {tool}-tool (1.0.0)\n      {tool}-child (>= 0)\n    {tool}-child (2.0.0)\n"
                for tool in tools
            )
            + "    runtime-gem (3.0.0)\n"
            "    unreadable-group-gem (4.0.0)\n"
            "      unreadable-child (>= 0)\n"
            "    unreadable-child (5.0.0)\n"
            "\n"
        )
        direct_deps, _ = discover_all_dependencies(tmp_path)
        assert {d.name for d in direct_deps if d.group == DependencyGroup.DEV} == {
            f"{tool}-tool" for tool in tools
        }

        with httpx.Client() as client:
            prod_only = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        assert {d.name: d.group for d in prod_only} == dict.fromkeys(
            ("runtime-gem", "unreadable-group-gem", "unreadable-child"), DependencyGroup.PROD
        )

        with httpx.Client() as client:
            with_dev = resolve_transitive(
                direct_deps, tmp_path, include_dev=True, max_depth=50, client=client
            )
        dev = {d.name: d.direct_ancestors for d in with_dev if d.group == DependencyGroup.DEV}
        assert dev == {
            **{f"{tool}-tool": () for tool in tools},
            **{f"{tool}-child": (f"{tool}-tool",) for tool in tools},
        }

    @respx.mock
    def test_ruby_manifest_only_falls_back_to_rubygems(self, tmp_path):
        # No Gemfile.lock — walker hits rubygems.org per direct dep.
        (tmp_path / "Gemfile").write_text('source "https://rubygems.org"\ngem "acme-lib"\n')
        respx.get("https://rubygems.org/api/v1/gems/acme-lib.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "name": "acme-lib",
                    "version": "1.2.3",
                    "licenses": ["MIT"],
                    "dependencies": {
                        "runtime": [{"name": "acme-transitive", "requirements": "= 4.5.6"}],
                        "development": [],
                    },
                },
            )
        )
        respx.get("https://rubygems.org/api/v2/rubygems/acme-lib/versions/1.2.3.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "name": "acme-lib",
                    "number": "1.2.3",
                    "licenses": ["MIT"],
                    "dependencies": {
                        "runtime": [{"name": "acme-transitive", "requirements": "= 4.5.6"}],
                        "development": [],
                    },
                },
            )
        )
        respx.get("https://rubygems.org/api/v2/rubygems/acme-transitive/versions/4.5.6.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "name": "acme-transitive",
                    "number": "4.5.6",
                    "licenses": ["MIT"],
                    "dependencies": {"runtime": [], "development": []},
                },
            )
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps,
                tmp_path,
                include_dev=False,
                max_depth=50,
                client=client,
            )
        names = {d.name for d in deps if d.ecosystem == Ecosystem.RUBY}
        assert names == {"acme-lib", "acme-transitive"}


class TestResolveVersionRuby:
    """Direct unit tests for _resolve_version Ruby branches."""

    def _dep(self, name: str = "rails", spec: str = "~> 7.1", source: str = ""):
        return Dependency(
            name=name,
            version_constraint=spec,
            ecosystem=Ecosystem.RUBY,
            group=DependencyGroup.PROD,
            source=source,
        )

    def test_pinned_returns_immediately(self):
        from licenseal.resolvers.http import fetch_registry_json

        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(spec="==7.1.3"),
                Ecosystem.RUBY,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == "7.1.3"

    @respx.mock
    def test_unpinned_uses_v1_endpoint(self):
        from licenseal.resolvers.http import fetch_registry_json

        respx.get("https://rubygems.org/api/v1/gems/rails.json").mock(
            return_value=httpx.Response(
                200,
                json={"name": "rails", "version": "7.1.3", "licenses": ["MIT"]},
            )
        )
        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(spec=""),
                Ecosystem.RUBY,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == "7.1.3"

    @respx.mock
    def test_v1_404_returns_empty(self):
        from licenseal.resolvers.http import fetch_registry_json

        respx.get("https://rubygems.org/api/v1/gems/missing.json").mock(
            return_value=httpx.Response(404)
        )
        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(name="missing", spec=""),
                Ecosystem.RUBY,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == ""

    @respx.mock
    def test_v1_non_string_version_returns_empty(self):
        from licenseal.resolvers.http import fetch_registry_json

        respx.get("https://rubygems.org/api/v1/gems/x.json").mock(
            return_value=httpx.Response(200, json={"name": "x", "version": None})
        )
        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(name="x", spec=""),
                Ecosystem.RUBY,
                client,
                fetcher=fetch_registry_json,
            )
        assert v == ""


class TestWalkOneInnerRuby:
    """Ruby branch in _walk_one_inner — calls fetch_rubygems_dependencies."""

    @respx.mock
    def test_ruby_walker_returns_runtime_children(self):
        from licenseal.resolvers.http import fetch_registry_json
        from licenseal.transitive import _walk_one_inner

        respx.get("https://rubygems.org/api/v2/rubygems/rails/versions/7.1.3.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "name": "rails",
                    "number": "7.1.3",
                    "licenses": ["MIT"],
                    "dependencies": {
                        "runtime": [{"name": "rack", "requirements": ">= 2.0"}],
                        "development": [],
                    },
                },
            )
        )
        dep = Dependency(
            name="rails",
            version_constraint="==7.1.3",
            ecosystem=Ecosystem.RUBY,
            group=DependencyGroup.PROD,
        )
        with httpx.Client() as client:
            _, ver, children, complete = _walk_one_inner(
                dep,
                Ecosystem.RUBY,
                50,
                client,
                fetch_registry_json,
            )
        assert ver == "7.1.3"
        assert [c.name for c in children] == ["rack"]


_HEX_MIX_EXS = (
    "defmodule App.MixProject do\n"
    "  use Mix.Project\n"
    "  def project, do: [app: :app, deps: deps()]\n"
    "  defp deps do\n"
    "    [\n"
    '      {:phoenix, "~> 1.7"},\n'
    '      {:dev_tool, "~> 1.0", only: [:dev, :test]},\n'
    '      {:my_fork, github: "me/my_fork"}\n'
    "    ]\n"
    "  end\n"
    "end\n"
)

_HEX_MIX_LOCK = (
    "%{\n"
    '  "phoenix": {:hex, :phoenix, "1.7.10", "h", [:mix], '
    '[{:plug, "~> 1.14", []}], "hexpm", "h2"},\n'
    '  "plug": {:hex, :plug, "1.15.0", "h", [:mix], [], "hexpm", "h2"},\n'
    '  "dev_tool": {:hex, :dev_tool, "1.0.0", "h", [:mix], [], "hexpm", "h2"},\n'
    '  "my_fork": {:git, "https://github.com/me/my_fork.git", "sha", []},\n'
    "}\n"
)


class TestHexLockfileFirstPath:
    """End-to-end Hex resolution: mix.exs + mix.lock → lockfile-driven graph."""

    def test_lockfile_drives_deps_with_edge_attribution(self, tmp_path):
        (tmp_path / "mix.exs").write_text(_HEX_MIX_EXS)
        (tmp_path / "mix.lock").write_text(_HEX_MIX_LOCK)
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=True, max_depth=50, client=client
            )
        by_name = {d.name: d for d in deps if d.ecosystem == Ecosystem.HEX}
        assert set(by_name) == {"phoenix", "plug", "dev_tool", "my_fork"}
        assert by_name["plug"].depth == 1
        assert by_name["plug"].direct_ancestors == ("phoenix",)
        # What the fork requires is not in the lockfile. It is no package that
        # the project has for its own development only.
        assert by_name["dev_tool"].group == DependencyGroup.DEV
        # git-sourced direct dep: depth 0, with the repository and locked commit.
        assert by_name["my_fork"].depth == 0
        assert by_name["my_fork"].origin == "git+https://github.com/me/my_fork.git@sha"
        assert by_name["my_fork"].source == "mix.exs"

    def test_dev_only_chain_dropped_under_no_dev(self, tmp_path):
        (tmp_path / "mix.exs").write_text(
            _HEX_MIX_EXS.replace(',\n      {:my_fork, github: "me/my_fork"}', "")
        )
        (tmp_path / "mix.lock").write_text(
            "".join(line for line in _HEX_MIX_LOCK.splitlines(True) if ":git" not in line)
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        names = {d.name for d in deps if d.ecosystem == Ecosystem.HEX}
        assert names == {"phoenix", "plug"}

    @respx.mock
    def test_manifest_only_falls_back_to_hex_pm(self, tmp_path):
        # No mix.lock — Hex is unhandled, so the registry-recursion fallback
        # walks each direct dep against hex.pm.
        (tmp_path / "mix.exs").write_text(
            "defmodule M.MixProject do\n"
            "  def project, do: [app: :m, deps: deps()]\n"
            '  defp deps, do: [{:jason, "~> 1.4"}]\n'
            "end\n"
        )
        respx.get("https://hex.pm/api/packages/jason").mock(
            return_value=httpx.Response(
                200,
                json={
                    "meta": {"licenses": ["Apache-2.0"], "links": {}},
                    "latest_stable_version": "1.4.4",
                },
            )
        )
        respx.get("https://hex.pm/api/packages/jason/releases/1.4.4").mock(
            return_value=httpx.Response(200, json={"version": "1.4.4", "requirements": {}})
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        jason = next(d for d in deps if d.name == "jason")
        assert jason.ecosystem == Ecosystem.HEX

    def test_rebar_lock_drives_deps_level_based(self, tmp_path):
        # Erlang path: rebar.config + rebar.lock (levels → depth, no edges).
        # rebar3 locks the default profile only, so meck is a production
        # package that the ``test`` profile names too. The lock covers every
        # config dep, so nothing is walked.
        (tmp_path / "rebar.config").write_text(
            '{deps, [{cowlib, "2.12.1"}, {jsx, {git, "https://x/y.git", {tag, "v3"}}}]}.\n'
            '{profiles, [{test, [{deps, [{meck, "0.9.2"}]}]}]}.\n'
        )
        (tmp_path / "rebar.lock").write_text(
            '{"1.2.0",\n'
            '[{<<"cowlib">>,{pkg,<<"cowlib">>,<<"2.12.1">>},0},\n'
            ' {<<"meck">>,{pkg,<<"meck">>,<<"0.9.2">>},1},\n'
            ' {<<"telemetry">>,{pkg,<<"telemetry">>,<<"1.2.1">>},1},\n'
            ' {<<"jsx">>,{git,"https://x/y.git",{ref,"abc"}},0}]}.\n'
        )
        for include_dev in (True, False):
            rows, diags = _resolve(tmp_path, include_dev=include_dev)
            assert rows == {
                ("cowlib", "==2.12.1", DependencyGroup.PROD),
                ("meck", "==0.9.2", DependencyGroup.PROD),
                ("telemetry", "==1.2.1", DependencyGroup.PROD),
                ("jsx", "", DependencyGroup.PROD),
            }
            assert diags == []

    @respx.mock
    def test_rebar_production_profile_dep_is_walked_beside_the_lock(self, tmp_path):
        # rebar.lock holds the default profile only. A dependency of another
        # production profile is a direct dep the lock does not cover, so it is
        # walked on hex.pm, without --dev too. The overrides term comes first
        # and contributes nothing.
        (tmp_path / "rebar.config").write_text(
            '{overrides, [{override, base_lib, [{deps, [{forced_lib, "9.0.0"}]}]}]}.\n'
            '{deps, [{base_lib, "2.12.1"}]}.\n'
            "{profiles, [\n"
            '    {prod, [{deps, [{release_lib, "1.0.0"}]}]},\n'
            '    {test, [{deps, [{test_lib, "0.9.2"}]}]}\n'
            "]}.\n"
        )
        (tmp_path / "rebar.lock").write_text(
            '{"1.2.0",\n[{<<"base_lib">>,{pkg,<<"base_lib">>,<<"2.12.1">>},0}]}.\n'
        )
        routes = {}
        for name, version, requirements in (
            ("release_lib", "1.0.0", {"release_child": {"requirement": "~> 2.0"}}),
            ("release_child", "2.1.0", {}),
            ("test_lib", "0.9.2", {}),
            ("forced_lib", "9.0.0", {}),
        ):
            routes[name] = respx.get(f"https://hex.pm/api/packages/{name}").mock(
                return_value=httpx.Response(
                    200, json={"meta": {"licenses": ["MIT"]}, "latest_stable_version": version}
                )
            )
            respx.get(f"https://hex.pm/api/packages/{name}/releases/{version}").mock(
                return_value=httpx.Response(200, json={"requirements": requirements})
            )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            prod_only = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        assert {(d.name, d.group, d.depth) for d in prod_only} == {
            ("base_lib", DependencyGroup.PROD, 0),
            ("release_lib", DependencyGroup.PROD, 0),
            ("release_child", DependencyGroup.PROD, 1),
        }
        child = next(d for d in prod_only if d.name == "release_child")
        assert child.direct_ancestors == ("release_lib",)
        assert not routes["test_lib"].called
        assert not routes["forced_lib"].called

        with httpx.Client() as client:
            with_dev = resolve_transitive(
                direct_deps, tmp_path, include_dev=True, max_depth=50, client=client
            )
        assert {d.name: d.group for d in with_dev} == {
            "base_lib": DependencyGroup.PROD,
            "release_lib": DependencyGroup.PROD,
            "release_child": DependencyGroup.PROD,
            "test_lib": DependencyGroup.DEV,
        }
        assert not routes["forced_lib"].called


class TestResolveVersionHex:
    """Direct unit tests for the _resolve_version Hex branch."""

    def _dep(self, name="phoenix", spec="~> 1.7", source=""):
        return Dependency(
            name=name,
            version_constraint=spec,
            ecosystem=Ecosystem.HEX,
            group=DependencyGroup.PROD,
            source=source,
        )

    def test_pinned_returns_immediately(self):
        from licenseal.resolvers.http import fetch_registry_json

        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(spec="==1.7.10"), Ecosystem.HEX, client, fetch_registry_json
            )
        assert v == "1.7.10"

    @respx.mock
    def test_unpinned_uses_latest_stable(self):
        from licenseal.resolvers.http import fetch_registry_json

        respx.get("https://hex.pm/api/packages/phoenix").mock(
            return_value=httpx.Response(200, json={"latest_stable_version": "1.7.14", "meta": {}})
        )
        with httpx.Client() as client:
            v = _resolve_version(self._dep(spec=""), Ecosystem.HEX, client, fetch_registry_json)
        assert v == "1.7.14"

    @respx.mock
    def test_unpinned_non_dict_returns_empty(self):
        from licenseal.resolvers.http import fetch_registry_json

        respx.get("https://hex.pm/api/packages/x").mock(
            return_value=httpx.Response(200, json=[1, 2])
        )
        with httpx.Client() as client:
            v = _resolve_version(
                self._dep(name="x", spec=""), Ecosystem.HEX, client, fetch_registry_json
            )
        assert v == ""


class TestWalkOneInnerHex:
    @respx.mock
    def test_hex_walker_returns_required_children(self):
        from licenseal.resolvers.http import fetch_registry_json
        from licenseal.transitive import _walk_one_inner

        respx.get("https://hex.pm/api/packages/phoenix/releases/1.7.10").mock(
            return_value=httpx.Response(
                200,
                json={
                    "requirements": {
                        "plug": {"app": "plug", "optional": False, "requirement": "~> 1.14"}
                    }
                },
            )
        )
        dep = Dependency(
            name="phoenix",
            version_constraint="==1.7.10",
            ecosystem=Ecosystem.HEX,
            group=DependencyGroup.PROD,
        )
        with httpx.Client() as client:
            _, ver, children, complete = _walk_one_inner(
                dep, Ecosystem.HEX, 50, client, fetch_registry_json
            )
        assert ver == "1.7.10"
        assert [c.name for c in children] == ["plug"]


# ---------------------------------------------------------------------- R / CRAN

_R_DESCRIPTION = "Package: myproj\nLicense: MIT\nImports: ggplot2\nSuggests: testthat\n"

_RENV_LOCK_JSON = json.dumps(
    {
        "Packages": {
            "ggplot2": {
                "Package": "ggplot2",
                "Version": "3.4.0",
                "Source": "Repository",
                "Repository": "CRAN",
                "Requirements": ["cli"],
            },
            "cli": {
                "Package": "cli",
                "Version": "3.6.0",
                "Source": "Repository",
                "Repository": "CRAN",
            },
            "testthat": {
                "Package": "testthat",
                "Version": "3.1.0",
                "Source": "Repository",
                "Repository": "CRAN",
            },
            "myfork": {"Package": "myfork", "Version": "0.1.0", "Source": "GitHub"},
        }
    }
)


class TestRLockfileFirstPath:
    """End-to-end R resolution: DESCRIPTION + renv.lock → lockfile-driven graph."""

    def test_renv_lock_drives_deps_with_edge_attribution(self, tmp_path):
        (tmp_path / "DESCRIPTION").write_text(_R_DESCRIPTION)
        (tmp_path / "renv.lock").write_text(_RENV_LOCK_JSON)
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=True, max_depth=50, client=client
            )
        by_name = {d.name: d for d in deps if d.ecosystem == Ecosystem.R}
        assert {"ggplot2", "cli", "testthat", "myfork"} <= set(by_name)
        assert by_name["ggplot2"].depth == 0
        assert by_name["cli"].depth == 1
        assert by_name["cli"].direct_ancestors == ("ggplot2",)
        assert by_name["testthat"].group == DependencyGroup.DEV
        # GitHub-sourced package: not a CRAN package.
        assert by_name["myfork"].origin == "GitHub"

    def test_renv_lock_only_no_description(self, tmp_path):
        # renv.lock with NO DESCRIPTION (analysis-project / web-app layout):
        # the lockfile branch must NOT be gated on DESCRIPTION discovery, or
        # these projects yield zero deps. Graph roots become the direct set.
        # All versions are pinned → lockfile-first → no registry calls.
        (tmp_path / "renv.lock").write_text(
            json.dumps(
                {
                    "Packages": {
                        "app": {
                            "Package": "app",
                            "Version": "1.0.0",
                            "Source": "Repository",
                            "Repository": "CRAN",
                            "Requirements": ["helper"],
                        },
                        "helper": {
                            "Package": "helper",
                            "Version": "2.0.0",
                            "Source": "Repository",
                            "Repository": "CRAN",
                        },
                    }
                }
            )
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        assert not any(d.ecosystem == Ecosystem.R for d in direct_deps)  # no manifest deps
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        by_name = {d.name: d for d in deps if d.ecosystem == Ecosystem.R}
        assert set(by_name) == {"app", "helper"}
        assert by_name["app"].depth == 0  # graph root → direct
        assert by_name["helper"].direct_ancestors == ("app",)

    def test_dev_only_dropped_under_no_dev(self, tmp_path):
        (tmp_path / "DESCRIPTION").write_text(_R_DESCRIPTION)
        (tmp_path / "renv.lock").write_text(_RENV_LOCK_JSON)
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        names = {d.name for d in deps if d.ecosystem == Ecosystem.R}
        assert "testthat" not in names
        assert {"ggplot2", "cli"} <= names

    def test_packrat_lock_drives_deps(self, tmp_path):
        (tmp_path / "DESCRIPTION").write_text("Package: myproj\nImports: ggplot2\n")
        (tmp_path / "packrat").mkdir()
        (tmp_path / "packrat" / "packrat.lock").write_text(
            "PackratFormat: 1.4\nRVersion: 4.3.1\n\n"
            "Package: ggplot2\nSource: CRAN\nVersion: 3.4.0\nRequires: cli\n\n"
            "Package: cli\nSource: CRAN\nVersion: 3.6.0\n"
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=True, max_depth=50, client=client
            )
        by_name = {d.name: d for d in deps if d.ecosystem == Ecosystem.R}
        assert set(by_name) == {"ggplot2", "cli"}
        assert by_name["cli"].direct_ancestors == ("ggplot2",)

    @respx.mock
    @respx.mock
    def test_manifest_only_uses_cran_index(self, tmp_path):
        # No lockfile — the manifest-only closure is walked locally over the
        # official CRAN PACKAGES index (one fetch), not per-package.
        (tmp_path / "DESCRIPTION").write_text("Package: myproj\nImports: ggplot2\n")
        respx.get("https://cran.r-project.org/src/contrib/PACKAGES").mock(
            return_value=httpx.Response(
                200,
                text=(
                    "Package: ggplot2\nVersion: 3.4.0\nImports: cli, rlang\n"
                    "License: MIT + file LICENSE\n\n"
                    "Package: cli\nVersion: 3.6.0\nLicense: MIT + file LICENSE\n\n"
                    "Package: rlang\nVersion: 1.1.0\nLicense: MIT + file LICENSE\n"
                ),
            )
        )
        from licenseal.discovery import discover_all_dependencies

        direct_deps, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct_deps, tmp_path, include_dev=False, max_depth=50, client=client
            )
        by_name = {d.name: d for d in deps if d.ecosystem == Ecosystem.R}
        assert {"ggplot2", "cli", "rlang"} <= set(by_name)
        assert by_name["ggplot2"].depth == 0  # direct
        assert by_name["cli"].depth == 1  # transitive via the index edges
        assert by_name["cli"].direct_ancestors == ("ggplot2",)


class TestRIndexClosure:
    """Direct unit tests for the walk over the CRAN index."""

    def test_diamond_and_off_index_node(self, tmp_path):
        # a → b, c ; b → d ; c → d (diamond — d reached twice) ; d → offcran
        # (offcran absent from the index → off-CRAN leaf).
        index = {
            "a": {"Package": "a", "Version": "1.0", "Imports": "b, c", "License": "MIT"},
            "b": {"Package": "b", "Version": "1.0", "Imports": "d", "License": "MIT"},
            "c": {"Package": "c", "Version": "1.0", "Imports": "d", "License": "MIT"},
            "d": {"Package": "d", "Version": "1.0", "Imports": "offcran", "License": "MIT"},
        }
        seed = replace(_seed("a", Ecosystem.R), source="DESCRIPTION")
        with collect_read_diagnostics() as diags, httpx.Client() as client:
            deps = _walk_registry(
                [seed],
                Ecosystem.R,
                project_path=tmp_path,
                max_depth=50,
                client=client,
                fetcher=fetch_registry_json,
                cran_index=index,
            )
        assert [(d.name, d.version_constraint, d.depth) for d in deps] == [
            ("a", "==1.0", 0),
            ("b", "==1.0", 1),
            ("c", "==1.0", 1),
            ("d", "==1.0", 2),
            # Off the index: reported (UNKNOWN at the license stage) without
            # a version, and what it requires is not known.
            ("offcran", "", 3),
        ]
        assert [(d.path.name, d.reason) for d in diags] == [
            (
                "DESCRIPTION",
                "the dependencies of offcran could not be read from the registry; "
                "its transitive dependencies may be missing",
            )
        ]


@pytest.fixture(scope="module")
def walk_through_cache():
    """The transitive stage wired the way the CLI wires it: a fresh per-scan
    cache for every walk, over one client shared by the module.
    """

    with httpx.Client() as client:

        def walk(seeds: list[Dependency], project: Path) -> list[Dependency]:
            cache = RegistryCache()
            return resolve_transitive(
                seeds,
                project,
                include_dev=False,
                max_depth=50,
                client=client,
                fetcher=cache.fetch,
                pom_fetcher=cache.fetch_text,
            )

        yield walk


class TestRegistryWalkOverUnusableResponses:
    """A response the walker cannot use is handled exactly like a fetch that
    failed: the dependency stays in the list, unresolved, for the license
    stage to report.
    """

    _VERSION_LOOKUPS = [
        pytest.param(Ecosystem.PYTHON, "pkg-a", "https://pypi.org/pypi/pkg-a/json", id="python"),
        pytest.param(Ecosystem.NPM, "pkg-a", "https://registry.npmjs.org/pkg-a/latest", id="npm"),
        pytest.param(Ecosystem.RUST, "pkg-a", "https://crates.io/api/v1/crates/pkg-a", id="rust"),
        pytest.param(
            Ecosystem.PHP,
            "vendor/pkg-a",
            "https://repo.packagist.org/p2/vendor/pkg-a.json",
            id="php",
        ),
        pytest.param(
            Ecosystem.RUBY, "pkg-a", "https://rubygems.org/api/v1/gems/pkg-a.json", id="ruby"
        ),
        pytest.param(Ecosystem.HEX, "pkg_a", "https://hex.pm/api/packages/pkg_a", id="hex"),
    ]

    @respx.mock
    @pytest.mark.parametrize(("ecosystem", "name", "url"), _VERSION_LOOKUPS)
    def test_body_that_is_not_an_object_matches_a_failed_fetch(
        self, tmp_path, walk_through_cache, ecosystem, name, url
    ):
        seeds = [_seed(name, ecosystem)]
        route = respx.get(url).mock(return_value=httpx.Response(404))
        after_failed_fetch = walk_through_cache(seeds, tmp_path)
        assert [(d.name, d.version_constraint) for d in after_failed_fetch] == [(name, "")]

        for body in (b"[]", b'["1.0.0"]', b'"1.0.0"', b"5", b"null"):
            route.mock(return_value=httpx.Response(200, content=body))
            assert walk_through_cache(seeds, tmp_path) == after_failed_fetch, body

    @respx.mock
    @pytest.mark.parametrize("crate", [[], ["1.0.0"], "1.0.0", 5, True, None])
    def test_rust_crate_field_that_is_not_an_object(self, tmp_path, walk_through_cache, crate):
        respx.get("https://crates.io/api/v1/crates/pkg-a").mock(
            return_value=httpx.Response(200, json={"crate": crate})
        )
        deps = walk_through_cache([_seed("pkg-a", Ecosystem.RUST)], tmp_path)
        assert [(d.name, d.version_constraint) for d in deps] == [("pkg-a", "")]

    @respx.mock
    def test_python_info_field_that_is_not_an_object(self):
        # Without the cache, whose trim replaces a malformed ``info``.
        route = respx.get("https://pypi.org/pypi/pkg-a/json")
        seed = _seed("pkg-a", Ecosystem.PYTHON)
        with httpx.Client() as client:
            for info in ([], ["1.0.0"], "1.0.0", 5, True, None):
                route.mock(return_value=httpx.Response(200, json={"info": info}))
                version = _resolve_version(seed, Ecosystem.PYTHON, client, fetch_registry_json)
                assert version == "", info

    @respx.mock
    @pytest.mark.parametrize(
        ("name", "segment"),
        [
            # A control character is percent-encoded and the registry misses.
            pytest.param("pkg\x01a", b"pkg%01a", id="control-character"),
            # A name that would ask for another package is never sent.
            pytest.param("pkg-a/../pkg-b", None, id="dot-segment"),
        ],
    )
    def test_name_no_registry_has_is_kept_unresolved(
        self, tmp_path, walk_through_cache, name, segment
    ):
        misses = respx.get(url__regex=r"^https://.*$").mock(return_value=httpx.Response(404))
        seeds = [
            Dependency(name=name, version_constraint=spec, ecosystem=ecosystem)
            for ecosystem in (Ecosystem.PYTHON, Ecosystem.NPM, Ecosystem.RUST, Ecosystem.RUBY)
            for spec in ("", ">=1.0")
        ]
        deps = walk_through_cache(seeds, tmp_path)
        assert sorted((d.ecosystem.value, d.name, d.version_constraint) for d in deps) == sorted(
            (s.ecosystem.value, s.name, s.version_constraint) for s in seeds
        )
        if segment is None:
            assert misses.call_count == 0
        else:
            assert misses.call_count >= len(seeds) // 2
            assert all(segment in call.request.url.raw_path for call in misses.calls)

    @respx.mock
    def test_registry_declared_child_with_a_control_character_is_kept_unresolved(
        self, tmp_path, walk_through_cache
    ):
        # The parent's registry metadata names a child with a control character
        # in it. The registry has no package of that name: the child is
        # reported under that exact name, and its sibling and the parent are
        # walked as usual.
        respx.get("https://registry.npmjs.org/parent-pkg/1.0.0").mock(
            return_value=httpx.Response(
                200,
                json=_npm_version(
                    "parent-pkg",
                    "1.0.0",
                    dependencies={"evil\x01child": "^2.0.0", "good-child": "3.0.0"},
                ),
            )
        )
        respx.get("https://registry.npmjs.org/good-child/3.0.0").mock(
            return_value=httpx.Response(200, json=_npm_version("good-child", "3.0.0"))
        )
        missing = respx.get(host="registry.npmjs.org").mock(return_value=httpx.Response(404))
        seed = Dependency(name="parent-pkg", version_constraint="1.0.0", ecosystem=Ecosystem.NPM)
        deps = walk_through_cache([seed], tmp_path)
        assert sorted((d.name, d.version_constraint, d.direct_ancestors) for d in deps) == [
            ("evil\x01child", "^2.0.0", ("parent-pkg",)),
            ("good-child", "==3.0.0", ("parent-pkg",)),
            ("parent-pkg", "==1.0.0", ()),
        ]
        assert [call.request.url.raw_path for call in missing.calls] == [b"/evil%01child"]
        assert respx.calls.call_count == 3


class TestOwnPackageNameInALockfile:
    """A lock row is one of the project's own packages by its source, not by its name.

    A directory of the project that holds a package of some name (a fork, a
    template, a copy that was checked in) says nothing about the registry
    package of that name, or about a repository's, which the lockfile installs
    all the same.
    """

    _PROJECTS = {
        "mix": {
            "mix.exs": 'def project, do: [app: :app]\ndefp deps do\n  [{:base, "~> 1.0"}]\nend\n',
            "mix.lock": '%{\n  "base": {:hex, :base, "1.0.0", "h", [:mix], [], "hexpm"},\n'
            '  "same": {:hex, :same, "2.0.0", "h", [:mix], [], "hexpm"},\n'
            '  "fork": {:git, "https://example.com/fork.git", "abc", []},\n}\n',
            "tools/same/mix.exs": "def project, do: [app: :same]\n",
            "tools/fork/mix.exs": "def project, do: [app: :fork]\n",
        },
        "rebar3": {
            "rebar.config": '{deps, [{base, "1.0.0"}]}.\n',
            "rebar.lock": '{"1.2.0",\n[{<<"base">>,{pkg,<<"base">>,<<"1.0.0">>},0},\n'
            ' {<<"same">>,{pkg,<<"same">>,<<"2.0.0">>},1},\n'
            ' {<<"fork">>,{git,"https://example.com/fork.git",{ref,"abc"}},1}]}.\n',
            "tools/same/mix.exs": "def project, do: [app: :same]\n",
            "tools/fork/mix.exs": "def project, do: [app: :fork]\n",
        },
        "bundler": {
            "Gemfile": 'source "https://rubygems.org"\ngem "base"\n',
            "Gemfile.lock": "GIT\n  remote: https://example.com/fork.git\n  revision: abc\n"
            "  specs:\n    fork (1.0.0)\n\n"
            "GEM\n  remote: https://rubygems.org/\n  specs:\n"
            "    base (1.0.0)\n      fork\n      same\n    same (2.0.0)\n\n"
            "DEPENDENCIES\n  base\n",
            "tools/same/same.gemspec": 's.name = "same"\n',
            "tools/fork/fork.gemspec": 's.name = "fork"\n',
        },
        "renv": {
            "DESCRIPTION": "Package: app\nVersion: 0.1\nImports: base1\n",
            "renv.lock": json.dumps(
                {
                    "Packages": {
                        "base1": {
                            "Package": "base1",
                            "Version": "1.0.0",
                            "Source": "Repository",
                            "Repository": "CRAN",
                            "Requirements": ["same", "fork"],
                        },
                        "same": {
                            "Package": "same",
                            "Version": "2.0.0",
                            "Source": "Repository",
                            "Repository": "CRAN",
                        },
                        "fork": {
                            "Package": "fork",
                            "Version": "1.0.0",
                            "Source": "GitHub",
                            "RemoteType": "github",
                            "RemoteHost": "api.github.com",
                            "RemoteUsername": "org",
                            "RemoteRepo": "fork",
                            "RemoteSha": "abc",
                        },
                    }
                }
            ),
            "tools/same/DESCRIPTION": "Package: same\nVersion: 0.1\n",
            "tools/fork/DESCRIPTION": "Package: fork\nVersion: 0.1\n",
        },
    }

    @pytest.mark.parametrize("tool", _PROJECTS)
    def test_registry_and_repository_rows_are_kept(self, tmp_path, tool):
        for name, text in self._PROJECTS[tool].items():
            _write(tmp_path / name, text)
        rows, _ = _resolve(tmp_path)
        versions = {name.rstrip("1"): version for name, version, _ in rows}
        assert versions.keys() == {"base", "same", "fork"}
        assert (versions["base"], versions["same"]) == ("==1.0.0", "==2.0.0")

    # Entries for packages of the tree whose source is local, or not recorded.
    # The path of ``rooted`` was written on another machine.
    _OWN_ENTRIES = {
        "bundler": {
            "Gemfile": 'source "https://rubygems.org"\ngem "base"\ngem "own", path: "pkgs/own"\n',
            "Gemfile.lock": "PATH\n  remote: pkgs/own\n  specs:\n    own (0.1.0)\n      base\n\n"
            "PATH\n  remote: /home/dev/app/pkgs/rooted\n  specs:\n    rooted (0.1.0)\n\n"
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    base (1.0.0)\n\n"
            "DEPENDENCIES\n  base\n  own!\n  rooted!\n",
            "pkgs/own/own.gemspec": 's.name = "own"\n',
            "pkgs/rooted/rooted.gemspec": 's.name = "rooted"\n',
        },
        "renv": {
            "DESCRIPTION": "Package: app\nVersion: 0.1\nImports: base1, own, rooted, bare\n",
            "renv.lock": json.dumps(
                {
                    "Packages": {
                        "base1": {"Version": "1.0.0", "Source": "Repository"},
                        "own": {"Version": "0.1", "Source": "unknown", "Requirements": ["base1"]},
                        "rooted": {
                            "Version": "0.1",
                            "Source": "Local",
                            "RemoteUrl": "/home/dev/app/pkgs/rooted",
                        },
                        "bare": {"Version": "0.1"},
                    }
                }
            ),
            "pkgs/own/DESCRIPTION": "Package: own\nVersion: 0.1\n",
            "pkgs/rooted/DESCRIPTION": "Package: rooted\nVersion: 0.1\n",
            "pkgs/bare/DESCRIPTION": "Package: bare\nVersion: 0.1\n",
        },
        "packrat": {
            "DESCRIPTION": "Package: app\nVersion: 0.1\nImports: base1, own, rooted, bare\n",
            "packrat/packrat.lock": "PackratFormat: 1.4\n\n"
            "Package: base1\nSource: CRAN\nVersion: 1.0.0\n\n"
            "Package: own\nSource: unknown\nVersion: 0.1\nRequires: base1\n\n"
            "Package: rooted\nSource: source\nVersion: 0.1\nSourcePath: /home/dev/pkgs/rooted\n\n"
            "Package: bare\nVersion: 0.1\n",
            "pkgs/own/DESCRIPTION": "Package: own\nVersion: 0.1\n",
            "pkgs/rooted/DESCRIPTION": "Package: rooted\nVersion: 0.1\n",
            "pkgs/bare/DESCRIPTION": "Package: bare\nVersion: 0.1\n",
        },
    }

    @pytest.mark.parametrize("tool", _OWN_ENTRIES)
    def test_row_without_a_source_is_the_package_of_the_tree(self, tmp_path, tool):
        for name, text in self._OWN_ENTRIES[tool].items():
            _write(tmp_path / name, text)
        rows, diags = _resolve(tmp_path)
        assert {(name.rstrip("1"), version) for name, version, _ in rows} == {("base", "==1.0.0")}
        assert diags == []


class TestCranIndexWalk:
    """A project with a DESCRIPTION and no lockfile, against the CRAN index."""

    PROD = DependencyGroup.PROD
    DEV = DependencyGroup.DEV

    @staticmethod
    def _index(*records: tuple[str, str, str]) -> None:
        """Serve an index of ``(package, version, Imports)`` records."""
        text = "\n".join(
            f"Package: {name}\nVersion: {version}\nImports: {imports}\nLicense: MIT\n"
            for name, version, imports in records
        )
        respx.get("https://cran.r-project.org/src/contrib/PACKAGES").mock(
            return_value=httpx.Response(200, text=text)
        )

    @staticmethod
    def _rows(project, *, include_dev: bool) -> set[tuple]:
        return {
            (d.name, d.version_constraint, d.group, d.depth, d.direct_ancestors)
            for d in _resolve_tree(project, include_dev=include_dev)
        }

    @respx.mock
    @pytest.mark.parametrize(
        "files",
        [
            {"DESCRIPTION": "Package: app\nImports: shared (>= 1.0)\nSuggests: shared\n"},
            {
                "DESCRIPTION": "Package: app\nImports: shared (>= 1.0)\n",
                "extras/DESCRIPTION": "Package: extras\nSuggests: shared\n",
            },
        ],
        ids=["one-description", "two-descriptions"],
    )
    def test_package_of_both_fields_is_production(self, tmp_path, files):
        for name, text in files.items():
            _write(tmp_path / name, text)
        self._index(("shared", "2.0", "below"), ("below", "1.0", ""))

        expected = {
            ("shared", "==2.0", self.PROD, 0, ()),
            ("below", "==1.0", self.PROD, 1, ("shared",)),
        }
        assert self._rows(tmp_path, include_dev=False) == expected
        assert self._rows(tmp_path, include_dev=True) == expected

    @respx.mock
    def test_dev_pin_leaves_the_version_production_reaches(self, tmp_path):
        _write(tmp_path / "DESCRIPTION", "Package: app\nImports: host\n")
        _write(tmp_path / "extras" / "DESCRIPTION", "Package: extras\nSuggests: shared (== 1.0)\n")
        self._index(("host", "1.0", "shared"), ("shared", "2.0", ""))

        production = {
            ("host", "==1.0", self.PROD, 0, ()),
            ("shared", "==2.0", self.PROD, 1, ("host",)),
        }
        assert self._rows(tmp_path, include_dev=False) == production
        assert self._rows(tmp_path, include_dev=True) == {
            *production,
            ("shared", "==1.0", self.DEV, 0, ()),
        }

    @respx.mock
    def test_unreadable_index_and_unlisted_package_are_gaps(self, tmp_path, fake_registry_clock):
        _write(tmp_path / "DESCRIPTION", "Package: app\nImports: listed\nSuggests: gone\n")
        index = respx.get("https://cran.r-project.org/src/contrib/PACKAGES")
        reason = (
            "the dependencies of {} could not be read from the registry; "
            "its transitive dependencies may be missing"
        )

        def gaps(*flags: str) -> set[str]:
            _, data = _check_json(tmp_path, *flags, "--no-strict", "--no-require-lockfile")
            assert data["summary"]["gaps"] == bool(_file_diagnostics(data))
            return {diag["reason"] for diag in _file_diagnostics(data)}

        text = "Package: listed\nVersion: 1.0\nImports: inner\nLicense: MIT\n"
        index.mock(return_value=httpx.Response(200, text=text))
        assert gaps("--no-dev") == {reason.format("inner")}
        assert gaps("--dev") == {reason.format("inner"), reason.format("gone")}

        index.mock(
            return_value=httpx.Response(
                200, text=text + "\nPackage: inner\nVersion: 2.0\nLicense: MIT\n"
            )
        )
        assert gaps("--no-dev") == set()

        index.mock(return_value=httpx.Response(503))
        with collect_read_diagnostics() as diags:
            assert self._rows(tmp_path, include_dev=False) == {("listed", "", self.PROD, 0, ())}
        assert reason.format("listed") in {diag.reason for diag in diags}

    @respx.mock
    def test_own_package_named_by_the_index_is_no_row(self, tmp_path):
        _write(tmp_path / "DESCRIPTION", "Package: app\nImports: host, own\n")
        _write(tmp_path / "pkgs" / "own" / "DESCRIPTION", "Package: Own\nImports: other\n")
        self._index(("host", "1.0", "own"), ("own", "1.0", "below"), ("other", "1.0", ""))

        assert {row[0] for row in self._rows(tmp_path, include_dev=False)} == {"host", "other"}

    @respx.mock
    def test_depth_limit_holds(self, tmp_path, capsys):
        _write(tmp_path / "DESCRIPTION", "Package: app\nImports: a\n")
        self._index(("a", "1.0", "b"), ("b", "1.0", "c"), ("c", "1.0", ""))

        direct, _ = discover_all_dependencies(tmp_path)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct, tmp_path, include_dev=False, max_depth=1, client=client
            )
        assert [d.name for d in deps] == ["a", "b"]
        assert "hit max-depth=1" in capsys.readouterr().err


class TestMavenModules:
    """What one module declares takes no precedence in the build of another."""

    PROD = DependencyGroup.PROD
    DEV = DependencyGroup.DEV

    @staticmethod
    def _pom(artifact: str, *deps: tuple[str, str, str], parent: str = "") -> str:
        """A POM that declares ``(artifact, version, scope)`` dependencies of ``org.example``."""
        head = f"<artifactId>{artifact}</artifactId>"
        if parent:
            head += (
                f"<parent><groupId>net.example</groupId><artifactId>{parent}</artifactId>"
                "<version>1</version></parent>"
            )
        else:
            head += "<groupId>net.example</groupId><version>1</version>"
        rows = "".join(
            f"<dependency><groupId>org.example</groupId><artifactId>{name}</artifactId>"
            + (f"<version>{version}</version>" if version else "")
            + f"<scope>{scope}</scope></dependency>"
            for name, version, scope in deps
        )
        return f"<project>{head}<dependencies>{rows}</dependencies></project>"

    @staticmethod
    def _publish(name: str, version: str, *requires: tuple[str, str]) -> None:
        nodes = [(name, version, "SELF"), *((n, v, "DIRECT") for n, v in requires)]
        respx.get(
            "https://api.deps.dev/v3/systems/MAVEN/packages/"
            f"org.example%3A{name}/versions/{version}:dependencies"
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "nodes": [
                        {
                            "versionKey": {"name": f"org.example:{n}", "version": v},
                            "relation": relation,
                        }
                        for n, v, relation in nodes
                    ]
                },
            )
        )

    @staticmethod
    def _rows(project, *, include_dev: bool) -> dict[tuple[str, str], tuple]:
        return {
            (d.name.removeprefix("org.example:"), d.version_constraint.removeprefix("==")): (
                d.group,
                d.depth,
                d.direct_ancestors,
                d.source,
            )
            for d in _resolve_tree(project, include_dev=include_dev)
        }

    @respx.mock
    @pytest.mark.parametrize("third_module", [False, True])
    def test_version_another_module_pulls_in_is_a_row(self, tmp_path, third_module):
        # Module one declares lib 1.0. Module two gets lib 2.0 from user.
        _write(tmp_path / "pom.xml", self._pom("one", ("lib", "1.0", "compile")))
        _write(tmp_path / "two" / "pom.xml", self._pom("two", ("user", "1.0", "compile")))
        if third_module:
            _write(tmp_path / "three" / "pom.xml", self._pom("three", ("lib", "2.0", "test")))
        self._publish("lib", "1.0")
        self._publish("lib", "2.0")
        self._publish("user", "1.0", ("lib", "2.0"))

        ancestors = ("org.example:user",)
        assert self._rows(tmp_path, include_dev=False) == {
            ("lib", "1.0"): (self.PROD, 0, (), "pom.xml"),
            ("lib", "2.0"): (self.PROD, 1, ancestors, ""),
            ("user", "1.0"): (self.PROD, 0, (), "two/pom.xml"),
        }
        with_dev = self._rows(tmp_path, include_dev=True)
        assert {key: row[0] for key, row in with_dev.items()} == {
            ("lib", "1.0"): self.PROD,
            ("lib", "2.0"): self.PROD,
            ("user", "1.0"): self.PROD,
        }

    @respx.mock
    @pytest.mark.parametrize("declared_in", ["module", "parent"])
    def test_version_the_pom_declares_takes_precedence_in_its_own_build(
        self, tmp_path, declared_in
    ):
        lib, user = ("lib", "1.0", "compile"), ("user", "1.0", "compile")
        in_parent, in_module = ([], [lib, user]) if declared_in == "module" else ([lib], [user])
        _write(tmp_path / "pom.xml", self._pom("parent", *in_parent))
        _write(tmp_path / "app" / "pom.xml", self._pom("app", *in_module, parent="parent"))
        self._publish("lib", "1.0")
        self._publish("user", "1.0", ("lib", "2.0"))

        assert self._rows(tmp_path, include_dev=False).keys() == {("lib", "1.0"), ("user", "1.0")}

        # Another module that declares user alone gets the version user asks for.
        _write(tmp_path / "other" / "pom.xml", self._pom("other", user))
        assert self._rows(tmp_path, include_dev=False)["lib", "2.0"][0] is self.PROD

    @respx.mock
    def test_test_scoped_version_takes_no_precedence_over_what_production_requires(self, tmp_path):
        # Maven runs one version for both here; which one production ships is
        # not known, and the version it asks for is reported.
        deps = (("lib", "1.0", "test"), ("user", "1.0", "compile"))
        _write(tmp_path / "pom.xml", self._pom("app", *deps))
        self._publish("lib", "1.0")
        self._publish("user", "1.0", ("lib", "2.0"))

        assert self._rows(tmp_path, include_dev=False).keys() == {("lib", "2.0"), ("user", "1.0")}
        assert {k: r[0] for k, r in self._rows(tmp_path, include_dev=True).items()} == {
            ("lib", "1.0"): self.DEV,
            ("lib", "2.0"): self.PROD,
            ("user", "1.0"): self.PROD,
        }

    @respx.mock
    def test_version_only_a_test_scoped_module_dependency_gets_is_dev(self, tmp_path):
        # user is a production dependency of one module and a test one of the
        # other, and only the second one gets lib 2.0 from it.
        lib, user = ("lib", "1.0", "compile"), ("user", "1.0")
        _write(tmp_path / "pom.xml", self._pom("one", lib, (*user, "compile")))
        _write(tmp_path / "two" / "pom.xml", self._pom("two", (*user, "test")))
        self._publish("lib", "1.0")
        self._publish("user", "1.0", ("lib", "2.0"))

        assert self._rows(tmp_path, include_dev=False).keys() == {("lib", "1.0"), ("user", "1.0")}
        with_dev = self._rows(tmp_path, include_dev=True)
        assert with_dev["lib", "2.0"][0] is self.DEV
        assert with_dev["user", "1.0"][0] is self.PROD

    @respx.mock
    def test_gradle_build_gives_no_precedence_to_what_it_declares(self, tmp_path):
        _write(
            tmp_path / "build.gradle",
            "dependencies {\n  implementation 'org.example:lib:1.0'\n"
            "  implementation 'org.example:user:1.0'\n}\n",
        )
        self._publish("lib", "1.0")
        self._publish("user", "1.0", ("lib", "2.0"))

        assert self._rows(tmp_path, include_dev=False).keys() == {
            ("lib", "1.0"),
            ("lib", "2.0"),
            ("user", "1.0"),
        }

    @respx.mock
    @pytest.mark.parametrize("stated", ["", "${lib.version}"])
    def test_lockfile_covers_a_managed_version_and_not_an_open_one(self, tmp_path, stated):
        # The parent manages lib at 2.0. Another build locks lib 1.0.
        managed = (
            "<project><groupId>net.example</groupId><artifactId>parent</artifactId>"
            "<version>1</version><properties><lib.version>2.0</lib.version></properties>"
            "<dependencyManagement><dependencies><dependency><groupId>org.example</groupId>"
            "<artifactId>lib</artifactId><version>2.0</version></dependency></dependencies>"
            "</dependencyManagement></project>"
        )
        _write(tmp_path / "pom.xml", managed)
        _write(
            tmp_path / "app" / "pom.xml",
            self._pom("app", ("lib", stated, "compile"), parent="parent"),
        )
        _write(
            tmp_path / "tool" / "build.gradle",
            "dependencies {\n  implementation 'org.example:lib:1.0'\n}\n",
        )
        lock = tmp_path / "tool" / "gradle.lockfile"
        _write(lock, "org.example:lib:1.0=runtimeClasspath\n")
        self._publish("lib", "2.0", ("below", "5.0"))

        locked = (self.PROD, 0, (), "tool/build.gradle")
        assert self._rows(tmp_path, include_dev=False) == {
            ("lib", "1.0"): locked,
            ("lib", "2.0"): (self.PROD, 0, (), "app/pom.xml"),
            ("below", "5.0"): (self.PROD, 1, ("org.example:lib",), ""),
        }

        # At the managed version, the lockfile covers it: nothing is walked.
        _write(lock, "org.example:lib:2.0=runtimeClasspath\n")
        _write(tmp_path / "tool" / "build.gradle", "")
        assert self._rows(tmp_path, include_dev=False) == {
            ("lib", "2.0"): (self.PROD, 0, (), "app/pom.xml")
        }


class TestRenamedHexPackage:
    """A dependency renamed with ``hex:`` and the package of its local name are two."""

    @staticmethod
    def _mix(app: str, deps: str) -> str:
        return (
            f"defmodule {app.title()}.MixProject do\n  use Mix.Project\n\n"
            f"  def project do\n    [app: :{app}, deps: deps()]\n  end\n\n"
            f"  defp deps do\n    [{deps}]\n  end\nend\n"
        )

    @staticmethod
    def _publish(name: str, license_id: str, requires: dict[str, str] | None = None) -> None:
        base = f"https://hex.pm/api/packages/{name}"
        answers = {
            base: {
                "meta": {"licenses": [license_id], "links": {}},
                "latest_stable_version": "2.0.1",
                "releases": [{"version": "2.0.1"}],
            },
            f"{base}/releases/2.0.1": {
                "requirements": {n: {"requirement": r} for n, r in (requires or {}).items()}
            },
        }
        for url, answer in answers.items():
            respx.get(url).mock(return_value=httpx.Response(200, json=answer))

    @respx.mock
    @pytest.mark.parametrize(
        "second",
        ['{:client, "~> 2.0"}', '{:socket, ">= 2.0.0"}', '{:socket, "~> 2.0"}'],
        ids=["transitive", "direct", "direct-in-the-same-words"],
    )
    @pytest.mark.parametrize("mode", ["--transitive", "--no-transitive"])
    def test_each_is_a_row_with_its_own_license(self, tmp_path, second, mode):
        _write(tmp_path / "mix.exs", self._mix("one", '{:socket, "~> 2.0", hex: :other_socket}'))
        _write(tmp_path / "two" / "mix.exs", self._mix("two", second))
        self._publish("socket", "GPL-3.0-only")
        self._publish("other_socket", "MIT")
        self._publish("client", "MIT", {"socket": "~> 2.0"})

        _, data = _check_json(tmp_path, mode, "--no-require-lockfile")

        rows = {(d["name"], d["registry_name"], d["license"]) for d in data["dependencies"]}
        expected = {("socket", "other_socket", "MIT")}
        if "client" not in second or mode == "--transitive":
            expected.add(("socket", "", "GPL-3.0-only"))
        assert {row for row in rows if row[0] == "socket"} == expected

    @respx.mock
    def test_each_is_covered_by_its_own_lockfile_entry(self, tmp_path):
        for directory, app, dep, package in (
            (tmp_path, "one", '{:socket, "~> 2.0", hex: :other_socket}', "other_socket"),
            (tmp_path / "two", "two", '{:socket, "~> 2.0.0"}', "socket"),
        ):
            _write(directory / "mix.exs", self._mix(app, dep))
            _write(
                directory / "mix.lock",
                f'%{{\n  "socket": {{:hex, :{package}, "2.0.1", "aa", [:mix], [], "hexpm"}},\n}}\n',
            )

        deps = _resolve_tree(tmp_path, include_dev=False)
        assert {(d.registry_name, d.version_constraint, d.source) for d in deps} == {
            ("other_socket", "==2.0.1", "mix.exs"),
            ("", "==2.0.1", "two/mix.exs"),
        }

        # One lockfile alone covers the package it holds, not the other one.
        (tmp_path / "two" / "mix.lock").unlink()
        self._publish("socket", "GPL-3.0-only")
        with collect_read_diagnostics() as diags:
            deps = _resolve_tree(tmp_path, include_dev=False)
        assert {(d.registry_name, d.source) for d in deps} == {
            ("other_socket", "mix.exs"),
            ("", "two/mix.exs"),
        }
        assert [d.path.parent.name for d in diags if d.missing_lockfile] == ["two"]


class TestGoToolsAndUnreadModules:
    """A module is dev only when it is known that nothing in production requires it."""

    PROD = DependencyGroup.PROD
    DEV = DependencyGroup.DEV

    @staticmethod
    def _go_mod(*requires: str, more: str = "", go: str = "1.24") -> str:
        lines = "".join(f"require example.org/{name} v1.0.0\n" for name in requires)
        return (
            f"module example.com/app\n\ngo {go}\n\ntool example.org/tool/cmd/gen\n\n{lines}\n{more}"
        )

    @staticmethod
    def _groups(project, *, include_dev: bool) -> tuple[dict[str, DependencyGroup], list]:
        with collect_read_diagnostics() as diags:
            deps = _resolve_tree(project, include_dev=include_dev)
        return {d.name.removeprefix("example.org/"): d.group for d in deps}, diags

    @respx.mock
    @pytest.mark.parametrize("required", [True, False], ids=["required", "not-required"])
    @pytest.mark.parametrize("target", ["../../outside/tool", "example.org/fork v1.1.0"])
    def test_replaced_tool_that_production_requires_is_production(self, tmp_path, target, required):
        # Without the replacement the tool is production as well: lib requires it.
        _write(
            tmp_path / "go.mod",
            self._go_mod("lib", "tool", more=f"replace example.org/tool => {target}\n"),
        )
        locked = [("example.org/lib", "v1.0.0")]
        if "fork" in target:
            locked.append(("example.org/fork", "v1.1.0"))
        _write(tmp_path / "go.sum", _go_sum(*locked))
        lib = "require example.org/tool v1.0.0\n" if required else ""
        _mock_go_proxy({("example.org/lib", "v1.0.0"): lib, ("example.org/fork", "v1.1.0"): ""})

        name = "fork" if "fork" in target else "tool"
        group = self.PROD if required else self.DEV
        assert self._groups(tmp_path, include_dev=True)[0] == {"lib": self.PROD, name: group}
        assert self._groups(tmp_path, include_dev=False)[0].keys() == {
            "lib",
            *([name] if required else []),
        }

    # Answers of the proxy that are no go.mod: every go.mod names its module.
    _UNREAD = (
        pytest.param(httpx.Response(404), id="not-served"),
        pytest.param(httpx.Response(200, text=""), id="empty"),
        pytest.param(httpx.Response(200, text="// Moved.\n"), id="comment"),
        pytest.param(
            httpx.Response(200, text="<!doctype html>\n<title>Sign in</title>\n"), id="web-page"
        ),
        pytest.param(
            httpx.Response(200, json={"module": "example.org/private", "error": "gone"}), id="json"
        ),
        pytest.param(
            httpx.Response(200, text="require example.org/shared v1.0.0\n"), id="no-module-line"
        ),
    )

    @respx.mock
    @pytest.mark.parametrize("answer", _UNREAD)
    def test_everything_is_production_while_a_production_module_is_unread(self, tmp_path, answer):
        modules = ("private", "tool", "shared")
        _write(tmp_path / "go.mod", self._go_mod("private", "tool"))
        _write(tmp_path / "go.sum", _go_sum(*((f"example.org/{m}", "v1.0.0") for m in modules)))
        _mock_go_proxy(
            {
                ("example.org/tool", "v1.0.0"): "require example.org/shared v1.0.0\n",
                ("example.org/shared", "v1.0.0"): "",
            }
        )
        private = respx.get("https://proxy.golang.org/example.org/private/@v/v1.0.0.mod")

        # Not read: private may require the tool, and anything the tool does.
        private.mock(return_value=answer)
        for include_dev in (False, True):
            groups, diags = self._groups(tmp_path, include_dev=include_dev)
            assert groups == dict.fromkeys(modules, self.PROD)
            # go.sum lists what private requires: no row is missing.
            assert diags == []

        # Served, it requires neither.
        private.mock(return_value=httpx.Response(200, text="module example.org/private\n"))
        assert self._groups(tmp_path, include_dev=False)[0] == {"private": self.PROD}
        assert self._groups(tmp_path, include_dev=True)[0] == {
            "private": self.PROD,
            "tool": self.DEV,
            "shared": self.DEV,
        }

    @respx.mock
    @pytest.mark.parametrize("answer", _UNREAD)
    def test_unread_tool_leaves_production_as_it_is(self, tmp_path, answer):
        _write(tmp_path / "go.mod", self._go_mod("lib", "tool"))
        _write(tmp_path / "go.sum", _go_sum(("example.org/lib", "v1.0.0")))
        _mock_go_proxy({("example.org/lib", "v1.0.0"): ""})
        respx.get("https://proxy.golang.org/example.org/tool/@v/v1.0.0.mod").mock(
            return_value=answer
        )

        assert self._groups(tmp_path, include_dev=False) == ({"lib": self.PROD}, [])
        groups, diags = self._groups(tmp_path, include_dev=True)
        assert groups == {"lib": self.PROD, "tool": self.DEV}
        # The tool has no go.sum row, so what it requires is listed nowhere.
        assert [(d.path.name, d.is_gap, d.reason) for d in diags] == [
            (
                "go.mod",
                True,
                "the dependencies of example.org/tool v1.0.0 could not be read from the "
                "registry; its transitive dependencies may be missing",
            )
        ]

    @respx.mock
    def test_module_replaced_by_an_unread_path_can_require_the_tool(self, tmp_path):
        _write(
            tmp_path / "go.mod",
            self._go_mod("lib", "tool", more="replace example.org/lib => ../lib\n"),
        )
        _write(tmp_path / "go.sum", _go_sum(("example.org/tool", "v1.0.0")))
        _mock_go_proxy({("example.org/tool", "v1.0.0"): ""})

        for include_dev in (False, True):
            groups, _ = self._groups(tmp_path, include_dev=include_dev)
            assert groups == {"lib": self.PROD, "tool": self.PROD}


class TestDependencyThatAManifestHides:
    """A direct dependency that could not be read from its manifest is never a dev one.

    ``test-tool`` is a test dependency and requires ``hidden``, which the
    project requires as well, in code that is not read.
    """

    PROD = DependencyGroup.PROD
    DEV = DependencyGroup.DEV

    @staticmethod
    def _rows(root: Path, *, include_dev: bool) -> dict[str, tuple[DependencyGroup, int]]:
        """``name: (group, depth)`` of each row."""
        with collect_read_diagnostics() as diags, httpx.Client() as client:
            deps = resolve_transitive(
                discover_all_dependencies(root)[0],
                root,
                include_dev=include_dev,
                max_depth=50,
                client=client,
            )
        assert any(diag.is_gap for diag in diags)
        return {dep.name: (dep.group, dep.depth) for dep in deps}

    _GEMFILE_LOCK = (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    hidden (1.0.0)\n      hidden-child (>= 0)\n    hidden-child (1.0.0)\n"
        "    lone (1.0.0)\n    test-child (1.0.0)\n"
        "    test-tool (1.0.0)\n      hidden (>= 0)\n      test-child\n\n"
        "DEPENDENCIES\n  hidden (~> 1.0)\n  lone!\n  test-tool\n"
    )

    @pytest.mark.parametrize("include_dev", [True, False])
    @pytest.mark.parametrize(
        "code",
        [
            'eval_gemfile "shared.rb"',
            "%w[hidden lone].each { |name| gem name }",
            "gem ENV['NAME']",
            'group :test do\n  eval_gemfile "shared.rb"\nend',
        ],
    )
    def test_gemfile_lock_lists_the_direct_gems(self, tmp_path, code, include_dev):
        _write(tmp_path / "Gemfile", f'{code}\ngroup :test do\n  gem "test-tool"\nend\n')
        _write(tmp_path / "Gemfile.lock", self._GEMFILE_LOCK)
        dev_rows = {"test-tool": (self.DEV, 0), "test-child": (self.DEV, 1)}
        assert self._rows(tmp_path, include_dev=include_dev) == {
            "hidden": (self.PROD, 0),
            "hidden-child": (self.PROD, 1),
            "lone": (self.PROD, 0),
            **(dev_rows if include_dev else {}),
        }

    _MIX_EXS = (
        "defmodule App.MixProject do\n  use Mix.Project\n"
        "  def project, do: [app: :app, deps: deps()]\n  defp deps, do: {0}\nend\n"
    )
    _MIX_LOCK = (
        '%{\n  "hidden": {:hex, :hidden, "1.0.0", "h", [:mix], [], "hexpm", "h"},\n'
        '  "test_tool": {:hex, :test_tool, "1.0.0", "h", [:mix], '
        '[{:hidden, "~> 1.0", [hex: :hidden]}], "hexpm", "h"},\n}\n'
    )
    _TEST_TOOL = '[{:test_tool, "1.0.0", only: :test}]'
    _ALL_PROD = {"hidden": (DependencyGroup.PROD, 1), "test_tool": (DependencyGroup.PROD, 0)}

    @pytest.mark.parametrize("include_dev", [True, False])
    @pytest.mark.parametrize(
        "mix_exs",
        [
            _MIX_EXS.format(f"{_TEST_TOOL} ++ Shared.deps()"),
            _MIX_EXS.format(f"[{{@name, []}} | {_TEST_TOOL}]"),
            _MIX_EXS.format(_TEST_TOOL) + "[",
            _MIX_EXS.format(_TEST_TOOL) + '"',
        ],
        ids=["code-in-the-list", "computed-name", "bracket-not-closed", "string-not-closed"],
    )
    def test_mix_lock_is_production_while_a_mix_exs_hides_one(self, tmp_path, mix_exs, include_dev):
        _write(tmp_path / "mix.exs", mix_exs)
        _write(tmp_path / "mix.lock", self._MIX_LOCK)
        assert self._rows(tmp_path, include_dev=include_dev) == self._ALL_PROD

    @pytest.mark.parametrize(
        ("project", "unread", "group"),
        [(".", "apps/web/mix.exs", PROD), ("tools/one", "tools/two/mix.exs", DEV)],
        ids=["umbrella", "sibling-project"],
    )
    def test_mix_exs_hides_from_the_lockfiles_beside_and_above_it(
        self, tmp_path, project, unread, group
    ):
        _write(tmp_path / project / "mix.exs", self._MIX_EXS.format(self._TEST_TOOL))
        _write(tmp_path / project / "mix.lock", self._MIX_LOCK)
        # A file with a NUL character is not text, and is not read at all.
        _write(tmp_path / unread, "\0")
        assert self._rows(tmp_path, include_dev=True) == {
            "hidden": (group, 1),
            "test_tool": (group, 0),
        }

    def test_argument_that_is_not_read_hides_no_dependency(self, tmp_path):
        entries = '[{:app_dep, Version.latest()}, {:test_tool, "1.0.0", only: :test}]'
        _write(tmp_path / "mix.exs", self._MIX_EXS.format(entries))
        lock = self._MIX_LOCK.replace(
            "%{\n", '%{\n  "app_dep": {:hex, :app_dep, "1.0.0", "h", [:mix], [], "hexpm", "h"},\n'
        )
        _write(tmp_path / "mix.lock", lock)
        assert self._rows(tmp_path, include_dev=False) == {"app_dep": (self.PROD, 0)}
        assert self._rows(tmp_path, include_dev=True) == {
            "app_dep": (self.PROD, 0),
            "hidden": (self.DEV, 1),
            "test_tool": (self.DEV, 0),
        }


class TestRequirementsThatAMixLockDoesNotList:
    """What a git or a path dependency requires is locked, and not said to be its own.

    ``leaf`` is known to be needed by the test dependency ``tool`` only.
    """

    _LOCK = (
        '%{{\n  {}"leaf": {{:hex, :leaf, "1.0.0", "h", [:mix], [], "hexpm", "h"}},\n'
        '  "tool": {{:hex, :tool, "1.0.0", "h", [:mix], '
        '[{{:leaf, "~> 1.0", [hex: :leaf]}}], "hexpm", "h"}},\n}}\n'
    )
    _GIT = '"lib": {:git, "https://git.example.org/team/lib.git", "abc", []},\n  '
    _HEX = '"lib": {:hex, :lib, "1.0.0", "h", [:mix], [], "hexpm", "h"},\n  '

    @staticmethod
    def _mix_exs(entries: str) -> str:
        return (
            "defmodule App.MixProject do\n  use Mix.Project\n"
            f"  def project, do: [app: :app, deps: deps()]\n  defp deps, do: [{entries}]\nend\n"
        )

    @staticmethod
    def _groups(root: Path) -> dict[str, str]:
        """``name: group`` of each locked row, which a scan without ``--dev`` must agree with."""
        rows, production = (_resolve(root, include_dev=dev)[0] for dev in (True, False))
        assert production == {row for row in rows if row[2] == DependencyGroup.PROD}
        return {name: group.value for name, _version, group in rows if name != "lib"}

    @pytest.mark.parametrize(
        ("lib", "locked"),
        [
            ('{:lib, git: "https://git.example.org/team/lib.git"}', _GIT),
            ('{:lib, path: "../../lib"}', ""),
            ('{:lib, path: "vendor/lib"}', ""),
            # A path dependency was taken from hex.pm before.
            ('{:lib, path: "../../lib"}', _HEX),
            # The options are computed, and the lockfile has no entry.
            ('{:lib, path: System.get_env("LIB")}', ""),
            ('{:lib, "~> 1.0", lib_options()}', ""),
        ],
        ids=["git", "path", "skipped-directory", "stale-entry", "computed-path", "computed"],
    )
    @pytest.mark.parametrize(
        ("manifest", "tool"),
        [
            # Mix refuses a dependency that requires ``tool`` for production
            # beside a declaration that restricts it, in the project of the lockfile.
            ("mix.exs", "dev"),
            # What one application of an umbrella restricts, another need not.
            ("apps/web/mix.exs", "prod"),
        ],
    )
    def test_only_a_declared_one_is_dev_while_production_needs_them(
        self, tmp_path, lib, locked, manifest, tool
    ):
        project = tmp_path / "project"
        _write(project / "vendor/lib/mix.exs", self._mix_exs(""))
        _write(project / manifest, self._mix_exs(f'{lib}, {{:tool, "~> 1.0", only: :test}}'))
        _write(project / "mix.lock", self._LOCK.format(locked))
        assert self._groups(project) == {"leaf": "prod", "tool": tool}

    _LIB = '{:lib, git: "https://git.example.org/team/lib.git"}'

    @pytest.mark.parametrize(
        ("entries", "tool"),
        [
            ('{:tool, "~> 1.0", only: [:dev, :test]}', "dev"),
            ('{:tool, git: "https://git.example.org/team/tool.git", only: :dev}', "dev"),
            ('{:tool, "~> 1.0", only: [:dev, :prod]}', "prod"),
            ('{:tool, "~> 1.0", only: environments()}', "prod"),
            # Production is known to need it.
            ('{:tool, "~> 1.0", only: :test}, {:core, "~> 1.0"}', "prod"),
        ],
        ids=["registry", "git", "production", "computed", "required"],
    )
    def test_dev_dependency_beside_a_production_git_dependency(self, tmp_path, entries, tool):
        lock = self._LOCK.format(self._GIT)
        if "git:" in entries:
            start = lock.index('"tool"')
            lock = (
                lock[:start] + '"tool": {:git, "https://git.example.org/team/tool.git", "a"},\n}\n'
            )
        if ":core" in entries:
            requires = '[{:tool, "~> 1.0", [hex: :tool]}]'
            lock = lock.replace(
                "%{\n",
                f'%{{\n  "core": {{:hex, :core, "1.0.0", "h", [:mix], {requires}, "hexpm"}},\n',
            )
        _write(tmp_path / "mix.exs", self._mix_exs(f"{self._LIB}, {entries}"))
        _write(tmp_path / "mix.lock", lock)
        groups = self._groups(tmp_path)
        assert (groups["tool"], groups["leaf"]) == (tool, "prod")

    def test_dev_dependency_that_another_project_ships(self, tmp_path):
        _write(
            tmp_path / "mix.exs",
            self._mix_exs(f'{self._LIB}, {{:tool, "~> 1.0", only: :test}}'),
        )
        _write(tmp_path / "apps/web/mix.exs", self._mix_exs('{:tool, "~> 1.0"}'))
        _write(tmp_path / "mix.lock", self._LOCK.format(self._GIT))
        assert self._groups(tmp_path) == {"leaf": "prod", "tool": "prod"}

    @pytest.mark.parametrize(
        ("lib", "locked"),
        [
            ('{:lib, git: "https://git.example.org/team/lib.git", only: :test}', _GIT),
            ('{:lib, path: "../../lib", only: :test}', ""),
            ('{:lib, path: "lib"}', ""),
            ('{:lib, "~> 1.0"}', _HEX),
            ('{:lib, "~> 1.0", lib_options()}', _HEX),
        ],
        ids=["dev-git", "dev-path", "own-code", "registry", "computed-and-locked"],
    )
    def test_groups_are_told_apart_otherwise(self, tmp_path, lib, locked):
        project = tmp_path / "project"
        _write(project / "lib/mix.exs", self._mix_exs(""))
        _write(project / "mix.exs", self._mix_exs(f'{lib}, {{:tool, "~> 1.0", only: :test}}'))
        _write(project / "mix.lock", self._LOCK.format(locked))
        assert self._groups(project) == {"leaf": "dev", "tool": "dev"}
