"""``direct_ancestors`` names direct dependencies of the report, and no other package.

A lockfile's packages are attributed by name, to every package that a manifest
of the scan declares. The version or the source that a lockfile holds need not
be the declared one: its row is then a transitive dependency, which names the
direct ones that pull it in and is the ancestor of nothing.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from tests._helpers import _check_json, _write
from tests.test_dev_adds_rows import (
    _PATHS,
    _closure,
    _deps_dev_batch,
    _Locked,
    _package_json,
    _package_lock,
    _serve,
    _spelling,
)


def _ancestors(project: Path, *args: str) -> dict[tuple[str, str, str], tuple[int, list[str]]]:
    """Depth and ancestors of each row, by its name, version, and origin."""
    _, data = _check_json(project, "--no-strict", "--no-require-lockfile", *args)
    rows = {
        (row["name"], row["resolved_version"].removeprefix("v"), row["origin"]): (
            row["depth"],
            row["direct_ancestors"],
        )
        for row in data["dependencies"]
    }
    direct = {name for (name, _version, _origin), (depth, _) in rows.items() if depth == 0}
    for depth, named in rows.values():
        assert direct.issuperset(named)
        assert depth or not named
    return rows


def _poetry_lock(prod: _Locked, dev: _Locked) -> str:
    out = ""
    for name, requires in {**prod, **dev}.items():
        children = "".join(f'{child} = "*"\n' for child in requires)
        out += (
            f'[[package]]\nname = "{name}"\nversion = "1.0.0"\n[package.dependencies]\n{children}'
        )
    return out + '[metadata]\nlock-version = "2.0"\n'


def _project_assets(prod: _Locked, dev: _Locked) -> str:
    target = {
        f"{name}/1.0.0": {"type": "package", "dependencies": dict.fromkeys(requires, "1.0.0")}
        for name, requires in {**prod, **dev}.items()
    }
    return json.dumps({"version": 3, "targets": {"net8.0": target}})


# The lockfiles that record which package requires which, but for go.sum.
_LOCKFILES = {
    **{
        path: (path, _PATHS[path][3])
        for path in ("uv", "npm", "cargo", "nuget", "composer", "bundler", "mix", "renv", "packrat")
    },
    "poetry": ("uv", ("poetry.lock", _poetry_lock)),
    "project-assets": ("nuget", ("obj/project.assets.json", _project_assets)),
}


@respx.mock
@pytest.mark.no_default_deps_dev_mock
@pytest.mark.parametrize("group", ["dev", "prod"])
@pytest.mark.parametrize("lockfile", _LOCKFILES)
def test_locked_transitive_that_another_project_declares_at_another_version(
    tmp_path: Path, lockfile: str, group: str
):
    """The lockfile's ``host`` requires ``shared`` 1.0.0, which requires ``below``."""
    path, (lock_name, write_lock) = _LOCKFILES[lockfile]
    registry, _pattern, root, _lock, second = _PATHS[path]
    written = _spelling(path)
    host, shared, below = map(written, ("host", "shared", "below"))
    _write(tmp_path / root[0], root[1]([(host, "1.0.0")], []))
    _write(tmp_path / lock_name, write_lock({host: [shared], shared: [below], below: []}, {}))
    pins = [(shared, "2.0.0")]
    if registry is None:
        field = "Imports" if group == "prod" else "Suggests"
        manifest = f"Package: second\nVersion: 1.0\n{field}: {shared} (== 2.0.0)\n"
    else:
        manifest = second[1](pins, []) if group == "prod" else second[1]([], pins)
    _write(tmp_path / "second" / second[0], manifest)
    _serve(registry, written)
    locked = {
        (host, "1.0.0", ""): (0, []),
        (shared, "1.0.0", ""): (1, [host]),
        (below, "1.0.0", ""): (1, [host]),
    }
    declared = {(shared, "2.0.0", ""): (0, [])}

    assert _ancestors(tmp_path, "--dev") == locked | declared
    assert _ancestors(tmp_path, "--no-dev") == (locked | declared if group == "prod" else locked)


@respx.mock
@pytest.mark.no_default_deps_dev_mock
def test_go_sum_row_for_another_version_of_a_required_module(tmp_path: Path):
    """``host`` requires ``shared`` 1.0.0, and the second module requires 2.0.0."""
    registry, _pattern, root, lockfile, second = _PATHS["go"]
    written = _spelling("go")
    host, shared = written("host"), written("shared")
    _write(tmp_path / root[0], root[1]([(host, "1.0.0")], []))
    _write(tmp_path / lockfile[0], lockfile[1](_closure(written, "host", "shared"), {}))
    _write(tmp_path / "second" / second[0], second[1]([(shared, "2.0.0")], []))
    _serve(registry, written)

    assert _ancestors(tmp_path) == {
        (host, "1.0.0", ""): (0, []),
        (shared, "1.0.0", ""): (1, [host]),
        (shared, "2.0.0", ""): (0, []),
    }


def _npm_project(tmp_path: Path, second: dict[str, object]) -> None:
    """A locked ``host`` → ``shared`` → ``below``, and another ``package.json``."""
    lock = _package_lock({"host": ["shared"], "shared": ["below"], "below": []}, {})
    _write(tmp_path / "package.json", _package_json([("host", "1.0.0")], []))
    _write(tmp_path / "package-lock.json", lock)
    _write(tmp_path / "second" / "package.json", json.dumps({"name": "second", **second}))
    _serve(_PATHS["npm"][0], str)


@respx.mock
@pytest.mark.no_default_deps_dev_mock
def test_locked_transitive_that_another_project_takes_from_a_repository(tmp_path: Path):
    _npm_project(tmp_path, {"dependencies": {"shared": "github:acme/shared"}})

    assert _ancestors(tmp_path) == {
        ("host", "1.0.0", ""): (0, []),
        ("shared", "1.0.0", ""): (1, ["host"]),
        ("below", "1.0.0", ""): (1, ["host"]),
        ("shared", "", "git+https://github.com/acme/shared"): (0, []),
    }


@respx.mock
@pytest.mark.no_default_deps_dev_mock
def test_locked_transitive_that_another_project_declares_at_the_locked_version(tmp_path: Path):
    _npm_project(tmp_path, {"dependencies": {"shared": "^1.0.0"}})

    assert _ancestors(tmp_path) == {
        ("host", "1.0.0", ""): (0, []),
        ("shared", "1.0.0", ""): (0, []),
        ("below", "1.0.0", ""): (1, ["host", "shared"]),
    }


@respx.mock
@pytest.mark.no_default_deps_dev_mock
def test_two_lockfiles_that_hold_one_package(tmp_path: Path):
    """``shared`` is direct in the second project alone, whose lockfile has it at 2.0.0."""
    _npm_project(tmp_path, {"dependencies": {"shared": "2.0.0"}})
    packages = {
        "node_modules/shared": {"version": "2.0.0", "dependencies": {"below": "*"}},
        "node_modules/below": {"version": "1.0.0"},
    }
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "second"}, **packages}}
    _write(tmp_path / "second" / "package-lock.json", json.dumps(lock))

    assert _ancestors(tmp_path) == {
        ("host", "1.0.0", ""): (0, []),
        ("shared", "1.0.0", ""): (1, ["host"]),
        ("shared", "2.0.0", ""): (0, []),
        ("below", "1.0.0", ""): (1, ["host", "shared"]),
    }


@respx.mock
@pytest.mark.no_default_deps_dev_mock
def test_own_package_with_the_name_of_a_declared_one(tmp_path: Path):
    """The lockfile's ``shared`` is a directory of the project, which has no row."""
    _write(tmp_path / "package.json", _package_json([("host", "1.0.0")], []))
    packages = {
        "node_modules/host": {"version": "1.0.0", "dependencies": {"below": "*"}},
        "node_modules/shared": {"resolved": "packages/shared", "link": True},
        "packages/shared": {"dependencies": {"below": "*"}},
        "node_modules/below": {"version": "1.0.0"},
    }
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "app"}, **packages}}
    _write(tmp_path / "package-lock.json", json.dumps(lock))
    # npm calls a package without a name by its directory's.
    _write(tmp_path / "packages" / "shared" / "package.json", "{}")
    _write(tmp_path / "second" / "package.json", _package_json([("shared", "2.0.0")], []))
    _serve(_PATHS["npm"][0], str)

    assert _ancestors(tmp_path) == {
        ("host", "1.0.0", ""): (0, []),
        ("below", "1.0.0", ""): (1, ["host"]),
        ("shared", "2.0.0", ""): (0, []),
    }


@respx.mock
@pytest.mark.no_default_deps_dev_mock
@pytest.mark.parametrize("wanted", ["1.0.0", "2.0.0"])
def test_locked_package_in_the_place_of_a_declared_one(tmp_path: Path, wanted: str):
    """``acme/fork`` replaces ``acme/shared`` 1.0.0, which only a second project declares.

    The fork is a direct dependency of that project when the replaced version
    is the one it asks for.
    """
    respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=_deps_dev_batch)
    packages = [
        {"name": "acme/host", "version": "1.0.0", "require": {"acme/fork": "*"}},
        {
            "name": "acme/fork",
            "version": "3.0.0",
            "replace": {"acme/shared": "1.0.0"},
            "require": {"acme/below": "*"},
        },
        {"name": "acme/below", "version": "1.0.0"},
    ]
    lock = {"packages": [{"license": ["MIT"], **package} for package in packages]}
    _write(tmp_path / "composer.json", json.dumps({"require": {"acme/host": "1.0.0"}}))
    _write(tmp_path / "composer.lock", json.dumps(lock))
    _write(tmp_path / "second" / "composer.json", json.dumps({"require": {"acme/shared": wanted}}))
    entry = {"version": "2.0.0", "license": ["MIT"]}
    respx.get("https://repo.packagist.org/p2/acme/shared.json").mock(
        return_value=httpx.Response(200, json={"packages": {"acme/shared": [entry]}})
    )
    direct = wanted == "1.0.0"

    rows = _ancestors(tmp_path)

    assert rows == {
        ("acme/host", "1.0.0", ""): (0, []),
        ("acme/fork", "3.0.0", ""): (0, []) if direct else (1, ["acme/host"]),
        ("acme/below", "1.0.0", ""): (1, ["acme/fork", "acme/host"] if direct else ["acme/host"]),
        **({} if direct else {("acme/shared", "2.0.0", ""): (0, [])}),
    }
