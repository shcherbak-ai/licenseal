"""``--dev`` only adds rows to the report of a scan without it.

Every row that ``--no-dev`` reports is in the report of ``--dev`` as well, at
the same version, from the same source, with the same license, and in the
production group. What a dev dependency declares, locks, or pulls in never
takes the place of what production does, wherever in the project it is.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path

import httpx
import pytest
import respx

from tests._helpers import _check_json, _write

# Each package publishes both versions, with the same requirements.
_VERSIONS = ("1.0.0", "2.0.0")
_REQUIRES = {
    "both": ("below",),
    "below": (),
    "host": ("shared",),
    "shared": (),
    "tool": ("shared", "tool-only"),
    "tool-only": (),
    "script": ("tool-only",),
}

_Pins = Iterable[tuple[str, str]]


# ----------------------------------------------------------------- registries


def _pypi(name: str, version: str, requires: list[str]) -> dict[str, object]:
    info = {"name": name, "version": version, "license_expression": _license(name)}
    info["requires_dist"] = [f"{child}==1.0.0" for child in requires]
    answer = {"info": info, "releases": {v: [{}] for v in _VERSIONS}, "urls": []}
    base = f"https://pypi.org/pypi/{name}"
    return {f"{base}/json": answer, f"{base}/{version}/json": answer}


def _npm(name: str, version: str, requires: list[str]) -> dict[str, object]:
    answer = {"version": version, "license": _license(name)}
    answer["dependencies"] = dict.fromkeys(requires, "1.0.0")
    return {f"https://registry.npmjs.org/{name}/{version}": answer}


def _crates(name: str, version: str, requires: list[str]) -> dict[str, object]:
    base = f"https://crates.io/api/v1/crates/{name}"
    return {
        base: {"crate": {}, "versions": [{"num": v, "yanked": False} for v in _VERSIONS]},
        f"{base}/{version}": {"version": {"num": version, "license": _license(name)}},
        f"{base}/{version}/dependencies": {
            "dependencies": [
                {"crate_id": child, "req": "=1.0.0", "kind": "normal"} for child in requires
            ]
        },
    }


def _go_proxy(name: str, version: str, requires: list[str]) -> dict[str, object]:
    lines = "".join(f"require {child} v1.0.0\n" for child in requires)
    return {f"https://proxy.golang.org/{name}/@v/v{version}.mod": f"module {name}\n{lines}"}


def _maven(name: str, version: str, requires: list[str]) -> dict[str, object]:
    group, artifact = name.split(":")
    nodes = [(name, version, "SELF"), *((child, "1.0.0", "DIRECT") for child in requires)]
    path = f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
    return {
        f"https://api.deps.dev/v3/systems/MAVEN/packages/{name}/versions/{version}:dependencies": {
            "nodes": [
                {"versionKey": {"system": "MAVEN", "name": n, "version": v}, "relation": r}
                for n, v, r in nodes
            ]
        },
        f"https://repo.maven.apache.org/maven2/{path}": (
            f"<project><licenses><license><name>{_license(artifact)}</name></license></licenses>"
            "</project>"
        ),
    }


def _nuget(name: str, version: str, requires: list[str]) -> dict[str, object]:
    base = f"https://api.nuget.org/v3-flatcontainer/{name}"
    children = "".join(f'<dependency id="{child}" version="1.0.0" />' for child in requires)
    return {
        f"{base}/index.json": {"versions": list(_VERSIONS)},
        f"{base}/{version}/{name}.nuspec": (
            f"<package><metadata><id>{name}</id><version>{version}</version>"
            f'<license type="expression">{_license(name)}</license>'
            f"<dependencies>{children}</dependencies></metadata></package>"
        ),
    }


def _packagist(name: str, version: str, requires: list[str]) -> dict[str, object]:
    entry = {"license": [_license(name)], "require": dict.fromkeys(requires, "1.0.0")}
    entries = [{"version": v, **entry} for v in _VERSIONS]
    return {f"https://repo.packagist.org/p2/{name}.json": {"packages": {name: entries}}}


def _rubygems(name: str, version: str, requires: list[str]) -> dict[str, object]:
    runtime = [{"name": child, "requirements": "= 1.0.0"} for child in requires]
    return {
        f"https://rubygems.org/api/v2/rubygems/{name}/versions/{version}.json": {
            "number": version,
            "licenses": [_license(name)],
            "dependencies": {"runtime": runtime},
        }
    }


def _hex(name: str, version: str, requires: list[str]) -> dict[str, object]:
    base = f"https://hex.pm/api/packages/{name}"
    return {
        base: {
            "meta": {"licenses": [_license(name)], "links": {}},
            "releases": [{"version": v} for v in _VERSIONS],
        },
        f"{base}/releases/{version}": {
            "requirements": {child: {"requirement": "== 1.0.0"} for child in requires}
        },
    }


def _deps_dev_batch(request: httpx.Request) -> httpx.Response:
    """The licenses of Go modules, which only deps.dev has; nothing for any other package."""
    keys = [entry["versionKey"] for entry in json.loads(request.content)["requests"]]
    responses = [
        {
            "request": {"versionKey": key},
            "version": {"versionKey": key, "licenses": [_license(key["name"])]},
        }
        for key in keys
        if key["system"] == "GO"
    ]
    return httpx.Response(200, json={"responses": responses})


def _license(name: str) -> str:
    return "GPL-3.0-only" if re.search(r"both|below", name) else "MIT"


# ------------------------------------------------------------------ manifests


def _pyproject(prod: _Pins, dev: _Pins) -> str:
    prod, dev = ([f"{n}=={v}" for n, v in pins] for pins in (prod, dev))
    return (
        f'[project]\nname = "app"\nversion = "1"\ndependencies = {json.dumps(prod)}\n'
        f"[dependency-groups]\ndev = {json.dumps(dev)}\n"
    )


def _pipfile(prod: _Pins, dev: _Pins) -> str:
    prod, dev = ("".join(f'{n} = "=={v}"\n' for n, v in pins) for pins in (prod, dev))
    return f"[packages]\n{prod}[dev-packages]\n{dev}"


def _package_json(prod: _Pins, dev: _Pins) -> str:
    return json.dumps({"name": "app", "dependencies": dict(prod), "devDependencies": dict(dev)})


def _cargo_toml(prod: _Pins, dev: _Pins) -> str:
    prod, dev = ("".join(f'{n} = "={v}"\n' for n, v in pins) for pins in (prod, dev))
    return (
        '[package]\nname = "app"\nversion = "0.1.0"\n'
        f"[dependencies]\n{prod}[dev-dependencies]\n{dev}"
    )


def _go_mod(prod: _Pins, dev: _Pins) -> str:
    requires = "".join(f"require {n} v{v}\n" for n, v in [*prod, *dev])
    tools = "".join(f"tool {n}\n" for n, _ in dev)
    return f"module example.net/app\n\ngo 1.24\n\n{requires}{tools}"


def _pom_xml(prod: _Pins, dev: _Pins) -> str:
    rows = "".join(
        f"<dependency><groupId>{n.split(':')[0]}</groupId><artifactId>{n.split(':')[1]}"
        f"</artifactId><version>{v}</version><scope>{scope}</scope></dependency>"
        for scope, pins in (("compile", prod), ("test", dev))
        for n, v in pins
    )
    return (
        "<project><groupId>net.example</groupId><artifactId>app</artifactId>"
        f"<version>1</version><dependencies>{rows}</dependencies></project>"
    )


def _build_gradle(prod: _Pins, dev: _Pins) -> str:
    rows = [
        f"  {configuration} '{n}:{v}'\n"
        for configuration, pins in (("implementation", prod), ("testImplementation", dev))
        for n, v in pins
    ]
    return "dependencies {\n" + "".join(rows) + "}\n"


def _csproj(prod: _Pins, dev: _Pins) -> str:
    rows = "".join(
        f'<PackageReference Include="{n}" Version="[{v}]"{assets} />'
        for assets, pins in (("", prod), (' PrivateAssets="all"', dev))
        for n, v in pins
    )
    return f'<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>{rows}</ItemGroup></Project>'


def _paket_dependencies(prod: _Pins, dev: _Pins) -> str:
    source = "source https://api.nuget.org/v3/index.json\n"
    prod, dev = ("".join(f"nuget {n} {v}\n" for n, v in pins) for pins in (prod, dev))
    return f"{source}{prod}\ngroup Test\n{source}{dev}"


def _composer_json(prod: _Pins, dev: _Pins) -> str:
    return json.dumps({"require": dict(prod), "require-dev": dict(dev)})


def _gemfile(prod: _Pins, dev: _Pins) -> str:
    rows = [f'gem "{n}", "= {v}"\n' for n, v in prod]
    rows += [f'gem "{n}", "= {v}", group: :test\n' for n, v in dev]
    return 'source "https://rubygems.org"\n' + "".join(rows)


def _mix_exs(prod: _Pins, dev: _Pins) -> str:
    rows = [f'{{:{n}, "== {v}"}}' for n, v in prod]
    rows += [f'{{:{n}, "== {v}", only: :test}}' for n, v in dev]
    return (
        "defmodule App.MixProject do\n  use Mix.Project\n\n  def project do\n"
        f'    [app: :app, version: "0.1.0", deps: [{", ".join(rows)}]]\n  end\nend\n'
    )


def _description(prod: _Pins, dev: _Pins) -> str:
    # CRAN serves one version of a package, so neither constraint is a pin.
    prod, dev = ", ".join(f"{n} (>= 1.0)" for n, _ in prod), ", ".join(n for n, _ in dev)
    return f"Package: app\nVersion: 1.0\nImports: {prod}\nSuggests: {dev}\n"


# ------------------------------------------------------------------ lockfiles
#
# Each holds the packages the root manifest requires for production and for
# development, at 1.0.0, with what each requires.

_Locked = dict[str, list[str]]


def _uv_lock(prod: _Locked, dev: _Locked) -> str:
    out = 'version = 1\n[[package]]\nname = "app"\nversion = "1"\nsource = { virtual = "." }\n'
    for name, requires in {**prod, **dev}.items():
        children = ", ".join(f'{{ name = "{child}" }}' for child in requires)
        out += (
            f'[[package]]\nname = "{name}"\nversion = "1.0.0"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
            f"dependencies = [{children}]\n"
        )
    return out


def _pipfile_lock(prod: _Locked, dev: _Locked) -> str:
    default, develop = ({name: {"version": "==1.0.0"} for name in part} for part in (prod, dev))
    return json.dumps({"_meta": {"pipfile-spec": 6}, "default": default, "develop": develop})


def _package_lock(prod: _Locked, dev: _Locked) -> str:
    packages = {
        f"node_modules/{name}": {"version": "1.0.0", "dependencies": dict.fromkeys(requires, "*")}
        for name, requires in {**prod, **dev}.items()
    }
    return json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, **packages}})


def _cargo_lock(prod: _Locked, dev: _Locked) -> str:
    out = "version = 4\n"
    for name, requires in {**prod, **dev}.items():
        out += (
            f'[[package]]\nname = "{name}"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f"dependencies = {json.dumps(requires)}\n"
        )
    return out


def _go_sum(prod: _Locked, dev: _Locked) -> str:
    return "".join(f"{n} v1.0.0 h1:a=\n{n} v1.0.0/go.mod h1:a=\n" for n in {**prod, **dev})


def _gradle_lockfile(prod: _Locked, dev: _Locked) -> str:
    rows = [f"{name}:1.0.0=runtimeClasspath,testRuntimeClasspath\n" for name in prod]
    rows += [f"{name}:1.0.0=testRuntimeClasspath\n" for name in dev]
    return "".join(rows)


def _packages_lock(prod: _Locked, dev: _Locked) -> str:
    entries = {
        name: {
            "type": "Transitive",
            "resolved": "1.0.0",
            "dependencies": dict.fromkeys(requires, "1.0.0"),
        }
        for name, requires in {**prod, **dev}.items()
    }
    return json.dumps({"version": 1, "dependencies": {"net8.0": entries}})


def _paket_lock(prod: _Locked, dev: _Locked) -> str:
    head = "NUGET\n  remote: https://api.nuget.org/v3/index.json\n"
    main, test = (head + "".join(f"    {n} (1.0.0)\n" for n in part) for part in (prod, dev))
    return f"{main}\nGROUP Test\n{test}"


def _composer_lock(prod: _Locked, dev: _Locked) -> str:
    packages, packages_dev = (
        [
            {
                "name": name,
                "version": "1.0.0",
                "license": [_license(name)],
                "require": dict.fromkeys(requires, "*"),
            }
            for name, requires in part.items()
        ]
        for part in (prod, dev)
    )
    return json.dumps({"packages": packages, "packages-dev": packages_dev})


def _gemfile_lock(prod: _Locked, dev: _Locked) -> str:
    out = "GEM\n  remote: https://rubygems.org/\n  specs:\n"
    for name, requires in {**prod, **dev}.items():
        out += f"    {name} (1.0.0)\n" + "".join(f"      {child}\n" for child in requires)
    return out


def _mix_lock(prod: _Locked, dev: _Locked) -> str:
    rows = []
    for name, requires in {**prod, **dev}.items():
        children = ", ".join(
            f'{{:{child}, ">= 0.0.0", [hex: :{child}, repo: "hexpm", optional: false]}}'
            for child in requires
        )
        rows.append(
            f'  "{name}": {{:hex, :{name}, "1.0.0", "aa", [:mix], [{children}], "hexpm", "bb"}},\n'
        )
    return "%{\n" + "".join(rows) + "}\n"


def _renv_lock(prod: _Locked, dev: _Locked) -> str:
    packages = {
        name: {
            "Package": name,
            "Version": "1.0.0",
            "Source": "Repository",
            "Repository": "CRAN",
            "Requirements": requires,
        }
        for name, requires in {**prod, **dev}.items()
    }
    return json.dumps({"R": {"Version": "4.4.0"}, "Packages": packages})


def _packrat_lock(prod: _Locked, dev: _Locked) -> str:
    out = "PackratFormat: 1.4\nRVersion: 4.4.0\n"
    for name, requires in {**prod, **dev}.items():
        out += f"\nPackage: {name}\nSource: CRAN\nVersion: 1.0.0\n"
        out += f"Requires: {', '.join(requires)}\n" if requires else ""
    return out


# ---------------------------------------------------------------------- cases

_Manifest = tuple[str, Callable[[_Pins, _Pins], str]]
_Lockfile = tuple[str, Callable[[_Locked, _Locked], str]]
_Registry = Callable[[str, str, list[str]], "dict[str, object]"]

# The registry, how the ecosystem writes a package name, the root manifest and
# its lockfile, and the manifest of the second project.
_PATHS: dict[str, tuple[_Registry | None, str, _Manifest, _Lockfile, _Manifest]] = {
    "uv": (
        _pypi,
        "{}",
        ("pyproject.toml", _pyproject),
        ("uv.lock", _uv_lock),
        ("pyproject.toml", _pyproject),
    ),
    "pipenv": (
        _pypi,
        "{}",
        ("Pipfile", _pipfile),
        ("Pipfile.lock", _pipfile_lock),
        ("pyproject.toml", _pyproject),
    ),
    "npm": (
        _npm,
        "{}",
        ("package.json", _package_json),
        ("package-lock.json", _package_lock),
        ("package.json", _package_json),
    ),
    "cargo": (
        _crates,
        "{}",
        ("Cargo.toml", _cargo_toml),
        ("Cargo.lock", _cargo_lock),
        ("Cargo.toml", _cargo_toml),
    ),
    "go": (
        _go_proxy,
        "example.org/{}",
        ("go.mod", _go_mod),
        ("go.sum", _go_sum),
        ("go.mod", _go_mod),
    ),
    "gradle": (
        _maven,
        "org.example:{}",
        ("build.gradle", _build_gradle),
        ("gradle.lockfile", _gradle_lockfile),
        ("pom.xml", _pom_xml),
    ),
    "nuget": (
        _nuget,
        "{}",
        ("App.csproj", _csproj),
        ("packages.lock.json", _packages_lock),
        ("Second.csproj", _csproj),
    ),
    "paket": (
        _nuget,
        "{}",
        ("paket.dependencies", _paket_dependencies),
        ("paket.lock", _paket_lock),
        ("Second.csproj", _csproj),
    ),
    "composer": (
        _packagist,
        "acme/{}",
        ("composer.json", _composer_json),
        ("composer.lock", _composer_lock),
        ("composer.json", _composer_json),
    ),
    "bundler": (
        _rubygems,
        "{}",
        ("Gemfile", _gemfile),
        ("Gemfile.lock", _gemfile_lock),
        ("Gemfile", _gemfile),
    ),
    "mix": (
        _hex,
        "{}",
        ("mix.exs", _mix_exs),
        ("mix.lock", _mix_lock),
        ("mix.exs", _mix_exs),
    ),
    # CRAN serves one index, not a document for each package.
    "renv": (
        None,
        "{}",
        ("DESCRIPTION", _description),
        ("renv.lock", _renv_lock),
        ("DESCRIPTION", _description),
    ),
    "packrat": (
        None,
        "{}",
        ("DESCRIPTION", _description),
        ("packrat/packrat.lock", _packrat_lock),
        ("DESCRIPTION", _description),
    ),
}
# A Mix application is an atom, and an R package name holds no hyphen.
_SEPARATORS = {"mix": "_", "renv": ".", "packrat": "."}


def _serve(registry: _Registry | None, written: Callable[[str], str]) -> None:
    """Answer for every package of ``_REQUIRES``, and 404 for anything else."""
    respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=_deps_dev_batch)
    if registry is None:
        index = "\n".join(
            f"Package: {name}\nVersion: 1.0.0\nLicense: {_license(name)}\n"
            f"Imports: {', '.join(written(child) for child in requires)}\n"
            for name, requires in ((written(n), r) for n, r in _REQUIRES.items())
        )
        url = "https://cran.r-project.org/src/contrib/PACKAGES"
        respx.get(url).mock(return_value=httpx.Response(200, text=index))
        return
    for name, requires in _REQUIRES.items():
        for version in _VERSIONS:
            answers = registry(written(name), version, [written(child) for child in requires])
            for url, answer in answers.items():
                body = {"text": answer} if isinstance(answer, str) else {"json": answer}
                respx.get(url).mock(return_value=httpx.Response(200, **body))
    respx.route(url__regex=r"https://.*").mock(return_value=httpx.Response(404))


def _spelling(path: str) -> Callable[[str], str]:
    """How the ecosystem of ``path`` writes a package name."""
    return lambda name: _PATHS[path][1].format(name.replace("-", _SEPARATORS.get(path, "-")))


def _closure(written: Callable[[str], str], *names: str) -> _Locked:
    return {written(name): [written(child) for child in _REQUIRES[name]] for name in names}


def _rows_of_both_modes(project: Path) -> dict[str, set[tuple[str, ...]]]:
    """The rows of a scan without the dev dependencies and of one with them."""
    fields = ("name", "resolved_version", "origin", "license", "group", "verdict")
    rows = {}
    for mode in ("--no-dev", "--dev"):
        _, data = _check_json(project, mode, "--no-strict", "--no-require-lockfile")
        rows[mode] = {tuple(row[field] for field in fields) for row in data["dependencies"]}
        assert len(rows[mode]) == len(data["dependencies"])
    return rows


@respx.mock
@pytest.mark.no_default_deps_dev_mock
@pytest.mark.parametrize("wanted", _VERSIONS)
@pytest.mark.parametrize(
    ("path", "locked"),
    [
        pytest.param(path, locked, id=f"{path}-{'lockfile' if locked else 'no-lockfile'}")
        for path in _PATHS
        for locked in (True, False)
        # Without a go.sum nothing is added to what the go.mod files list.
        if locked or path != "go"
    ],
)
def test_dev_scan_keeps_every_row_of_a_scan_without_it(
    tmp_path: Path, path: str, locked: bool, wanted: str
):
    """A package is a dev dependency of one project and a production one of another.

    The root project requires ``host`` for production, and ``tool`` and
    ``both`` for development. The second one requires ``both`` for
    production, at the version the first one locks or at another, and
    ``host`` for development.
    """
    registry, _pattern, root, lockfile, second = _PATHS[path]
    written = _spelling(path)

    def pins(version: str, *names: str) -> list[tuple[str, str]]:
        return [(written(name), version) for name in names]

    _write(tmp_path / root[0], root[1](pins("1.0.0", "host"), pins("1.0.0", "tool", "both")))
    if locked:
        prod = _closure(written, "host", "shared")
        dev = _closure(written, "tool", "tool-only", "both", "below")
        _write(tmp_path / lockfile[0], lockfile[1](prod, dev))
    _write(tmp_path / "second" / second[0], second[1](pins(wanted, "both"), pins("1.0.0", "host")))
    _serve(registry, written)

    rows = _rows_of_both_modes(tmp_path)

    production = {row for row in rows["--dev"] if row[4] == "prod"}
    assert rows["--no-dev"] == production
    names = {row[0] for row in production}
    assert names == {written(name) for name in ("both", "below", "host", "shared")}
    assert {row[1].removeprefix("v") for row in production if row[0] == written("both")} >= {
        "1.0.0" if registry is None else wanted
    }
    assert {row[0] for row in rows["--dev"] - production} >= {
        written("tool"),
        written("tool-only"),
    }


@respx.mock
@pytest.mark.no_default_deps_dev_mock
@pytest.mark.parametrize("path", ["go", "nuget", "bundler", "mix", "renv", "packrat"])
def test_what_a_package_that_no_manifest_declares_requires_is_production(tmp_path: Path, path: str):
    """The lockfile holds ``script``, which nothing requires as far as the manifests show.

    It is reported as production, so what it requires is production too,
    although a dev dependency requires it as well.
    """
    registry, _pattern, root, lockfile, _second = _PATHS[path]
    written = _spelling(path)
    manifest = root[1]([(written("host"), "1.0.0")], [(written("tool"), "1.0.0")])
    _write(tmp_path / root[0], manifest)
    prod = _closure(written, "host", "shared", "script")
    _write(tmp_path / lockfile[0], lockfile[1](prod, _closure(written, "tool", "tool-only")))
    _serve(registry, written)

    rows = _rows_of_both_modes(tmp_path)

    production = {row for row in rows["--dev"] if row[4] == "prod"}
    assert rows["--no-dev"] == production
    assert {row[0] for row in production} == set(
        map(written, ("host", "shared", "script", "tool-only"))
    )
    assert {row[0] for row in rows["--dev"] - production} == {written("tool")}


def _scan_of_a_project_reference(tmp_path: Path, name: str, reference: str) -> dict[str, set]:
    """Both scans of a project that requires ``host``, ``tool`` for development, and a project.

    That project requires ``tool`` too, and the lockfile lists it as ``name``.
    """
    app = _csproj([("host", "1.0.0")], [("tool", "1.0.0")])
    app = app.replace("</Project>", f"<ItemGroup>{reference}</ItemGroup></Project>")
    _write(tmp_path / "App" / "App.csproj", app)
    lock = json.loads(
        _packages_lock(
            _closure(str, "host", "shared"),
            _closure(str, "tool", "tool-only"),
        )
    )
    lock["dependencies"]["net8.0"][name] = {"type": "Project", "dependencies": {"tool": "1.0.0"}}
    _write(tmp_path / "App" / "packages.lock.json", json.dumps(lock))
    _serve(_nuget, str)
    rows = _rows_of_both_modes(tmp_path)
    assert rows["--no-dev"] == {row for row in rows["--dev"] if row[4] == "prod"}
    return rows


@respx.mock
@pytest.mark.no_default_deps_dev_mock
@pytest.mark.parametrize("name", ["other", "acme.other"], ids=["by-its-file", "by-its-package-id"])
def test_what_a_project_outside_the_scan_requires_is_production(tmp_path: Path, name: str):
    """The scanned project says ``tool`` is for development. The one it references does not."""
    reference = r'<ProjectReference Include="..\..\..\elsewhere\Other\Other.csproj" />'
    rows = _scan_of_a_project_reference(tmp_path, name, reference)
    assert {row[0] for row in rows["--no-dev"]} == {"Other", "host", "shared", "tool", "tool-only"}
    assert rows["--dev"] == rows["--no-dev"]


@respx.mock
@pytest.mark.no_default_deps_dev_mock
def test_what_a_project_of_the_tree_requires_for_a_debug_build_is_dev(tmp_path: Path):
    """A restore locks the references of a Debug build, which the project's manifest tells apart."""
    other = _csproj([("tool", "1.0.0")], []).replace(
        "<ItemGroup>", "<ItemGroup Condition=\"'$(Configuration)' == 'Debug'\">"
    )
    _write(tmp_path / "Other" / "Other.csproj", other)
    reference = r'<ProjectReference Include="..\Other\Other.csproj" />'
    rows = _scan_of_a_project_reference(tmp_path, "other", reference)
    assert {row[0] for row in rows["--no-dev"]} == {"host", "shared"}
    assert {row[0] for row in rows["--dev"] - rows["--no-dev"]} == {"tool", "tool-only"}
