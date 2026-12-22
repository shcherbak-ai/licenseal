"""What a published package requires, and the project may have from somewhere else.

``host`` is published and requires ``own``, which is published as well and
requires ``below``. The two are missing from the report only when the project
that declares ``host`` takes ``own`` from its own tree, or from a repository.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from licenseal.discovery import discover_all_dependencies
from licenseal.models import Dependency
from licenseal.transitive import resolve_transitive
from tests._helpers import _write

_FROM_REGISTRY = {"host": 0, "own": 1, "below": 2}
_NOT_FROM_REGISTRY = {"host": 0}

_RUBY = 'source "https://rubygems.org"\n'
_OWN_GEM = 'Gem::Specification.new { |s| s.name = "own" }\n'
_APP_GEM = 'Gem::Specification.new do |s|\n  s.name = "app"\n  s.add_dependency "host"\nend\n'
_OWN_APP = "def project, do: [app: :own]\n"
_MAKEFILE = "PROJECT = {}\nDEPS = {}\ninclude erlang.mk\n"
_OWN_PACKAGE = "Package: own\nVersion: 0.1\n"


def _mix(*entries: str, app: str = "app") -> str:
    deps = ", ".join(entries)
    return f"def project, do: [app: :{app}, deps: deps()]\ndefp deps, do: [{deps}]\n"


def _publish() -> None:
    """Serve the three packages on rubygems.org, hex.pm, and CRAN."""
    index = ""
    for name, requires in (("host", ["own"]), ("own", ["below"]), ("below", [])):
        runtime = [{"name": child, "requirements": ">= 0"} for child in requires]
        release = {"licenses": ["MIT"], "dependencies": {"runtime": runtime}}
        gems, packages = "https://rubygems.org/api", f"https://hex.pm/api/packages/{name}"
        answers = {
            f"{gems}/v1/gems/{name}.json": {"version": "1.0.0", **release},
            f"{gems}/v2/rubygems/{name}/versions/1.0.0.json": {"number": "1.0.0", **release},
            packages: {"latest_stable_version": "1.0.0", "releases": [{"version": "1.0.0"}]},
            f"{packages}/releases/1.0.0": {
                "requirements": {child: {"requirement": ">= 0.0.0"} for child in requires}
            },
        }
        for url, answer in answers.items():
            respx.get(url).mock(return_value=httpx.Response(200, json=answer))
        index += f"Package: {name}\nVersion: 1.0.0\nImports: {', '.join(requires)}\n\n"
    respx.get("https://cran.r-project.org/src/contrib/PACKAGES").mock(
        return_value=httpx.Response(200, text=index)
    )


def _resolve(root: Path, *, include_dev: bool = False) -> list[Dependency]:
    direct, _ = discover_all_dependencies(root)
    with httpx.Client() as client:
        return resolve_transitive(
            direct, root, include_dev=include_dev, max_depth=50, client=client
        )


def _rows(root: Path, files: dict[str, str]) -> dict[str, int]:
    """``name: depth`` of each registry row of a project that holds ``files``."""
    for name, text in files.items():
        _write(root / name, text)
    return {dep.name: dep.depth for dep in _resolve(root) if not dep.origin}


@respx.mock
@pytest.mark.parametrize(
    "files",
    [
        pytest.param(files, id=name)
        for name, files in {
            "ruby-elsewhere": {
                "libs/own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "host"\n',
            },
            "ruby-gemspec-that-the-gemfile-does-not-use": {
                "own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "host"\n',
            },
            "ruby-another-gemfile-has-the-path": {
                "libs/own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "host"\n',
                "tools/Gemfile": f'{_RUBY}gem "host"\ngem "own", path: "../libs/own"\n',
            },
            "ruby-too-deep-for-the-path": {
                "own/own.gemspec": _OWN_GEM,
                "app/app.gemspec": 'Gem::Specification.new { |s| s.name = "app" }\n',
                "app/a/b/c/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "app", path: "app"\ngem "host"\n',
            },
            "ruby-path-with-a-glob": {
                "app.gemspec": 'Gem::Specification.new { |s| s.name = "app" }\n',
                "own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "app", path: ".", glob: "app.gemspec"\ngem "host"\n',
            },
            "ruby-path-in-one-of-two-branches": {
                "own/own.gemspec": _OWN_GEM,
                "Gemfile": (
                    f'{_RUBY}gem "host"\n'
                    'if ENV["LOCAL"]\n  gem "own", path: "own"\n'
                    'else\n  gem "own", git: "https://git.example.org/own.git", group: :test\nend\n'
                ),
            },
            "ruby-gemspec-in-two-bundles": {
                "app.gemspec": _APP_GEM,
                "libs/own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gemspec glob: "app.gemspec"\n',
                "a/Gemfile": f'{_RUBY}gemspec path: ".."\n',
                "b/Gemfile": f'{_RUBY}gem "app", path: "..", glob: "app.gemspec"\n',
            },
            "mix-elsewhere": {
                "own/mix.exs": _OWN_APP,
                "mix.exs": _mix('{:host, "~> 1.0"}'),
            },
            "mix-another-app-has-the-path": {
                "own/mix.exs": _OWN_APP,
                "a/mix.exs": _mix('{:host, "~> 1.0"}', '{:own, path: "../own"}'),
                "b/mix.exs": _mix('{:host, "~> 1.0"}'),
            },
            "rebar-elsewhere": {
                "own/mix.exs": _OWN_APP,
                "rebar.config": '{deps, [{host, "1.0.0"}]}.\n',
            },
            "erlang-mk-elsewhere": {
                "own/Makefile": _MAKEFILE.format("own", ""),
                "Makefile": _MAKEFILE.format("app", "host"),
            },
            "r-elsewhere": {
                "pkgs/own/DESCRIPTION": _OWN_PACKAGE,
                "DESCRIPTION": "Package: app\nImports: host\n",
            },
            "r-another-package-imports-it": {
                "own/DESCRIPTION": _OWN_PACKAGE,
                "a/DESCRIPTION": "Package: a\nImports: host, own\n",
                "b/DESCRIPTION": "Package: b\nImports: host\n",
            },
        }.items()
    ],
)
def test_package_of_the_name_in_the_tree_is_no_evidence(tmp_path: Path, files: dict[str, str]):
    _publish()
    assert _rows(tmp_path, files) == _FROM_REGISTRY


@respx.mock
@pytest.mark.parametrize(
    "files",
    [
        pytest.param(files, id=name)
        for name, files in {
            "ruby-path": {
                "libs/own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "host"\ngem "own", path: "libs/own"\n',
            },
            "ruby-path-block": {
                "libs/own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "host"\npath "libs" do\n  gem "own"\nend\n',
            },
            "ruby-own-gemspec-in-the-bundle": {
                "own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gemspec\ngem "host"\n',
            },
            "ruby-no-gemfile": {
                "own.gemspec": _APP_GEM.replace('"app"', '"own"'),
            },
            "ruby-gemspec-that-requires-it-too": {
                "app/app.gemspec": _APP_GEM.replace('"host"', '"host"\n  s.add_dependency "own"'),
                "own/own.gemspec": _OWN_GEM,
            },
            "ruby-below-the-path-of-another-gem": {
                "app.gemspec": 'Gem::Specification.new { |s| s.name = "app" }\n',
                "libs/own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gemspec\ngem "host"\n',
            },
            "ruby-gemspec-in-a-bundle-with-the-path": {
                "app/app.gemspec": _APP_GEM,
                "libs/own/own.gemspec": _OWN_GEM,
                "app/Gemfile": f'{_RUBY}gemspec\ngem "own", path: "../libs/own"\n',
            },
            "ruby-repository": {
                "Gemfile": f'{_RUBY}gem "host"\ngem "own", git: "https://git.example.org/own.git"\n',
            },
            "ruby-source-that-is-not-known": {
                "own/own.gemspec": _OWN_GEM,
                "Gemfile": f'{_RUBY}gem "host"\ngem "own", path: ENV["OWN"]\n',
            },
            "mix-own-app": {"mix.exs": _mix('{:host, "~> 1.0"}', app="own")},
            "mix-path": {
                "own/mix.exs": _OWN_APP,
                "mix.exs": _mix('{:host, "~> 1.0"}', '{:own, path: "own"}'),
            },
            "mix-umbrella": {
                "apps/own/mix.exs": _OWN_APP,
                "apps/web/mix.exs": _mix('{:host, "~> 1.0"}', "{:own, in_umbrella: true}"),
            },
            "mix-path-outside": {
                "mix.exs": _mix('{:host, "~> 1.0"}', '{:own, path: "../../own"}'),
            },
            "rebar-path": {
                "own/mix.exs": _OWN_APP,
                "rebar.config": '{deps, [{host, "1.0.0"}, {own, {path, "own"}}]}.\n',
            },
            "erlang-mk-own-application": {"Makefile": _MAKEFILE.format("own", "host")},
            "erlang-mk-application-of-the-tree": {
                "own/Makefile": _MAKEFILE.format("own", ""),
                "Makefile": _MAKEFILE.format("app", "host own"),
            },
            "r-own-package": {"DESCRIPTION": "Package: own\nImports: host\n"},
            "r-imports-it-too": {
                "pkgs/own/DESCRIPTION": _OWN_PACKAGE,
                "DESCRIPTION": "Package: app\nImports: host, own\n",
            },
            "r-remote": {
                "DESCRIPTION": "Package: app\nImports: host, own\nRemotes: team/own\n",
            },
        }.items()
    ],
)
def test_name_that_the_project_takes_from_elsewhere_is_not_looked_up(
    tmp_path: Path, files: dict[str, str]
):
    _publish()
    assert _rows(tmp_path, files) == _NOT_FROM_REGISTRY
    assert not any("/own" in str(call.request.url) for call in respx.calls)


@respx.mock
@pytest.mark.parametrize(
    "files",
    [
        {
            "own/own.gemspec": _OWN_GEM,
            "Gemfile": f'{_RUBY}gem "host"\ngem "own"\ngem "app", path: "."\n',
        },
        {
            "own/mix.exs": _OWN_APP,
            "mix.exs": _mix('{:host, "~> 1.0"}', '{:own, "~> 1.0"}'),
        },
        {
            "own/DESCRIPTION": _OWN_PACKAGE,
            "DESCRIPTION": "Package: app\nImports: host, own\nRemotes: cran::own\n",
        },
    ],
    ids=["ruby", "hex", "r"],
)
def test_name_that_the_project_takes_from_the_registry(tmp_path: Path, files: dict[str, str]):
    _publish()
    assert _rows(tmp_path, files) == {"host": 0, "own": 0, "below": 1}


@respx.mock
def test_repository_that_only_tests_use_stands_for_nothing_in_production(tmp_path: Path):
    # Without the dev dependencies there is no row for the repository.
    _publish()
    _write(
        tmp_path / "mix.exs",
        _mix('{:host, "~> 1.0"}', '{:own, git: "https://git.example.org/own.git", only: :test}'),
    )
    production = {(dep.name, dep.origin) for dep in _resolve(tmp_path)}
    assert production == {("host", ""), ("own", ""), ("below", "")}
    assert {(dep.name, dep.origin) for dep in _resolve(tmp_path, include_dev=True)} == {
        *production,
        ("own", "git+https://git.example.org/own.git"),
    }


_HEX = '{:hex, :%s, "1.0.0", "h", [:mix], [%s], "hexpm", "h"}'


@respx.mock
@pytest.mark.parametrize("own_is_local", [True, False], ids=["path", "elsewhere"])
@pytest.mark.parametrize("ecosystem", ["ruby", "hex"])
def test_a_lockfile_changes_no_row(tmp_path: Path, ecosystem: str, own_is_local: bool):
    _publish()
    if ecosystem == "ruby":
        gems = "    host (1.0.0)\n      own\n"
        gems += "" if own_is_local else "    below (1.0.0)\n    own (1.0.0)\n      below\n"
        at_path = "PATH\n  remote: own\n  specs:\n    own (0.1)\n\n" if own_is_local else ""
        lockfile = "Gemfile.lock"
        text = f"{at_path}GEM\n  remote: https://rubygems.org/\n  specs:\n{gems}\n"
        text += "DEPENDENCIES\n  host\n" + "  own!\n" * own_is_local
        files = {
            "own/own.gemspec": _OWN_GEM,
            "Gemfile": f'{_RUBY}gem "host"\n' + 'gem "own", path: "own"\n' * own_is_local,
        }
    else:
        rows = {"host": '{:own, "~> 1.0", []}'}
        rows |= {} if own_is_local else {"own": '{:below, "~> 1.0", []}', "below": ""}
        lockfile = "mix.lock"
        text = "%{\n" + "".join(f'  "{n}": {_HEX % (n, r)},\n' for n, r in rows.items()) + "}\n"
        entries = ['{:host, "~> 1.0"}'] + ['{:own, path: "own"}'] * own_is_local
        files = {"own/mix.exs": _OWN_APP, "mix.exs": _mix(*entries)}

    walked = _rows(tmp_path, files)
    locked = _rows(tmp_path, {lockfile: text})

    assert walked == (_NOT_FROM_REGISTRY if own_is_local else _FROM_REGISTRY)
    assert locked.keys() == walked.keys()
