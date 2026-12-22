"""A live ``init-review-file`` scaffolds the dependencies ``check`` flags.

Without ``--from-report`` the command scans the project itself. That scan is
the one ``check`` runs with its default options: lockfiles first, the
transitive graph, the same ``--dev`` filter and exclusions. Every stanza it
writes is therefore keyed as ``check`` reports the row, and filling it in is
enough for the next ``check`` to apply it.

Each test starts from files on disk and ends with that ``check``.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx
from click.testing import CliRunner, Result

from licenseal.cli import main
from licenseal.models import Ecosystem
from licenseal.review import load_review_file, review_key, source_review_key
from tests._helpers import _check_json, _mock_hex, _shown_keys, _write

_PYPI = "https://pypi.org/pypi"
_FORK = "git+https://git.example.org/team/fork.git"
_FORK_LOCKED = '{ git = "https://git.example.org/team/fork.git?rev=main#0123abcd" }'
_FORK_KEY = f"off-registry python:fork@1.2.0 from {_FORK}@0123abcd"


def _release(name: str, version: str, license_text: str) -> respx.Route:
    """Answer PyPI's endpoint for one release, which declares no dependencies."""
    return respx.get(f"{_PYPI}/{name}/{version}/json").mock(
        return_value=httpx.Response(
            200,
            json={"info": {"version": version, "license": license_text, "requires_dist": []}},
        )
    )


def _init(project: Path, *flags: str) -> Result:
    return CliRunner().invoke(main, ["init-review-file", "--path", str(project), *flags])


def _scaffolded(project: Path) -> list[str]:
    """The keys of the stanzas ``init-review-file`` left to fill in, sorted."""
    return sorted(_shown_keys(load_review_file(project).incomplete))


def _fill_in(project: Path, license_id: str = "MIT") -> None:
    """Give every scaffolded stanza a reviewed license."""
    review = project / "licenseal.review.toml"
    text = review.read_text(encoding="utf-8")
    review.write_text(
        text.replace('license = ""', f'license = "{license_id}"'), encoding="utf-8", newline="\n"
    )


def _flagged_keys(data: dict) -> list[str]:
    """The review key of every flagged row of a ``check`` JSON report, sorted."""
    keys = []
    for dep in data["dependencies"]:
        if dep["verdict"] == "compatible":
            continue
        name = dep.get("registry_name") or dep["name"]
        if dep["origin"]:
            keys.append(
                source_review_key(dep["ecosystem"], name, dep["origin"], dep["resolved_version"])
            )
        else:
            keys.append(review_key(dep["ecosystem"], name, dep["resolved_version"]))
    return sorted(_shown_keys(keys))


def _reviewed(data: dict) -> dict[str, bool]:
    return {dep["name"]: dep["reviewed"] for dep in data["dependencies"]}


def _names(*names: str) -> str:
    """A TOML array of ``{ name = "..." }`` tables, as ``uv.lock`` lists dependencies."""
    return "[" + ", ".join('{ name = "' + name + '" }' for name in names) + "]"


def _app(*roots: str, dev: tuple[str, ...] = ()) -> str:
    """The lockfile table of the project itself, which depends on ``roots``."""
    table = (
        '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
        f"dependencies = {_names(*roots)}\n"
    )
    if dev:
        table += f"\n[package.optional-dependencies]\ndev = {_names(*dev)}\n"
    return table


def _locked(name: str, version: str, *requires: str, source: str = "") -> str:
    """The lockfile table of one package, from PyPI unless ``source`` says otherwise."""
    source = source or '{ registry = "https://pypi.org/simple" }'
    table = f'\n[[package]]\nname = "{name}"\nversion = "{version}"\nsource = {source}\n'
    if requires:
        table += f"dependencies = {_names(*requires)}\n"
    return table


def _uv_project(tmp_path: Path, dependencies: str, lock: str, extra: str = "") -> Path:
    """A project declaring ``dependencies`` (a TOML list), locked by ``lock``."""
    _write(
        tmp_path / "pyproject.toml",
        '[project]\nname = "app"\nversion = "0.1.0"\nlicense = "MIT"\n'
        f"dependencies = {dependencies}\n{extra}",
    )
    _write(tmp_path / "uv.lock", f"version = 1\n\n{lock}")
    return tmp_path


class TestFlaggedTransitive:
    """A flagged package that only a lockfile lists gets a stanza."""

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = _uv_project(
            tmp_path,
            '["direct-lib"]',
            _app("direct-lib")
            + _locked("direct-lib", "1.0.0", "gpl-child")
            + _locked("gpl-child", "2.0.0"),
        )
        _release("direct-lib", "1.0.0", "MIT")
        _release("gpl-child", "2.0.0", "GPL-3.0-only")
        return project

    @respx.mock
    def test_transitive_is_scaffolded_and_its_review_applies(self, tmp_path):
        project = self._project(tmp_path)
        result = _init(project)
        assert result.exit_code == 0
        assert "Wrote licenseal.review.toml with 1 review entry." in result.output
        assert _scaffolded(project) == ["python:gpl-child@2.0.0"]

        _fill_in(project, "LGPL-3.0-only")
        result, data = _check_json(project, "--no-strict")
        assert result.exit_code == 0
        assert _reviewed(data) == {"direct-lib": False, "gpl-child": True}
        assert data["summary"]["reviewed"] == 1

    @respx.mock
    def test_scaffold_is_what_check_flags(self, tmp_path):
        project = self._project(tmp_path)
        _, data = _check_json(project)
        _init(project)
        assert _scaffolded(project) == _flagged_keys(data) == ["python:gpl-child@2.0.0"]


class TestLockedVersion:
    """A direct dependency is keyed at its locked version, not the highest in range."""

    @respx.mock
    def test_locked_version_is_scaffolded_and_its_review_applies(self, tmp_path):
        project = _uv_project(
            tmp_path, '["mystery>=1.0"]', _app("mystery") + _locked("mystery", "1.2.0")
        )
        _release("mystery", "1.2.0", "Acme Terms 2.0")
        # The registry has a newer release inside the range. It is not the
        # one the project installs, and nothing is asked about it.
        newer = _release("mystery", "1.5.0", "Acme Terms 2.0")
        listing = respx.get(f"{_PYPI}/mystery/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {"version": "1.5.0", "license": "Acme Terms 2.0", "requires_dist": []},
                    "releases": {"1.2.0": [{}], "1.5.0": [{}]},
                },
            )
        )
        result = _init(project)
        assert result.exit_code == 0
        assert _scaffolded(project) == ["python:mystery@1.2.0"]
        assert not newer.called
        assert not listing.called

        _fill_in(project)
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert _reviewed(data) == {"mystery": True}


class TestLockedOrigin:
    """An off-registry dependency is keyed on the commit its lockfile records."""

    @respx.mock
    def test_locked_commit_is_scaffolded_and_its_review_applies(self, tmp_path):
        project = _uv_project(
            tmp_path,
            f'["fork @ {_FORK}@main"]',
            _app("fork") + _locked("fork", "1.2.0", source=_FORK_LOCKED),
        )
        result = _init(project)
        assert result.exit_code == 0
        assert _scaffolded(project) == [_FORK_KEY]
        text = (project / "licenseal.review.toml").read_text(encoding="utf-8")
        # The branch the manifest names is not what the stanza is keyed on.
        assert f'source = "{_FORK}@0123abcd"' in text
        assert 'version = "1.2.0"' in text
        assert "@main" not in text

        _fill_in(project)
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert _reviewed(data) == {"fork": True}
        (row,) = data["dependencies"]
        assert (row["origin"], row["resolved_version"]) == (f"{_FORK}@0123abcd", "1.2.0")


class TestOneSourceAtTwoVersions:
    """A source that two lockfiles hold at two versions: each version has its review."""

    @staticmethod
    def _project(tmp_path: Path, url: str) -> Path:
        for name, version in (("a", "1.2.3"), ("b", "1.3.0")):
            root = {"name": name, "dependencies": {"foo": url}}
            _write(tmp_path / name / "package.json", json.dumps({**root, "license": "MIT"}))
            locked = {"version": version, "resolved": url}
            packages = {"": root, "node_modules/foo": locked}
            _write(
                tmp_path / name / "package-lock.json",
                json.dumps({"lockfileVersion": 3, "packages": packages}),
            )
        return tmp_path

    @pytest.mark.parametrize(
        "url",
        [
            "git+https://git.example.org/team/foo.git#0123abcd0123abcd0123abcd0123abcd0123abcd",
            "https://example.org/foo.tgz",
        ],
    )
    def test_each_version_is_scaffolded_and_reviewed(self, tmp_path, url):
        project = self._project(tmp_path, url)
        result = _init(project)
        assert result.exit_code == 0
        assert "Wrote licenseal.review.toml with 2 review entries." in result.output
        source = url.replace("#", "@")
        assert _scaffolded(project) == [
            f"off-registry npm:foo@{version} from {source}" for version in ("1.2.3", "1.3.0")
        ]

        # One of the two reviewed: the other one still fails the check.
        review = project / "licenseal.review.toml"
        review.write_text(
            review.read_text(encoding="utf-8").replace('license = ""', 'license = "MIT"', 1),
            encoding="utf-8",
        )
        result, data = _check_json(project)
        assert result.exit_code == 1
        reviewed = {dep["resolved_version"]: dep["reviewed"] for dep in data["dependencies"]}
        assert reviewed == {"1.2.3": True, "1.3.0": False}

        _fill_in(project)
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == 2

    def test_merge_adds_the_missing_version(self, tmp_path):
        project = self._project(tmp_path, "https://example.org/foo.tgz")
        stanza = (
            '[[review]]\necosystem = "npm"\npackage = "foo"\n{}'
            'source = "https://example.org/foo.tgz"\nlicense = "MIT"\n'
        )
        review = project / "licenseal.review.toml"
        review.write_text(stanza.format('version = "1.2.3"\n'), encoding="utf-8")
        result = _init(project, "--merge")
        assert "Appended 1 review entry to licenseal.review.toml." in result.output
        assert _scaffolded(project) == [
            "off-registry npm:foo@1.3.0 from https://example.org/foo.tgz"
        ]

        # An entry without a version applies to both of them.
        review.write_text(stanza.format(""), encoding="utf-8")
        result = _init(project, "--merge")
        assert "No new flagged dependencies to add." in result.output
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == 2


class TestTwoRowsOfOneText:
    """Rows whose name, version, and source read the same once they are joined."""

    def test_an_entry_applies_to_the_row_it_names(self, tmp_path):
        # A folder of ``node_modules`` can be named ``edge@3.0.0``.
        source = "git+https://git.example.org/team/edge.git#0123abcd"
        dependencies = {"edge": source, "edge@3.0.0": source}
        _write(
            tmp_path / "package.json",
            json.dumps({"name": "app", "license": "MIT", "dependencies": dependencies}),
        )
        packages = {
            "": {"name": "app", "dependencies": dependencies},
            "node_modules/edge": {"version": "3.0.0", "resolved": source},
            "node_modules/edge@3.0.0": {"resolved": source},
        }
        _write(
            tmp_path / "package-lock.json",
            json.dumps({"lockfileVersion": 3, "packages": packages}),
        )
        key = "off-registry npm:edge@3.0.0 from git+https://git.example.org/team/edge.git@0123abcd"
        _, data = _check_json(tmp_path)
        assert _flagged_keys(data) == [key, key]

        assert _init(tmp_path).exit_code == 0
        assert _scaffolded(tmp_path) == [key, key]
        review = tmp_path / "licenseal.review.toml"
        header, *stanzas = review.read_text(encoding="utf-8").split("[[review]]")
        for stanza, name in zip(stanzas, ("edge", "edge@3.0.0"), strict=True):
            assert f'package = "{name}"\n' in stanza
            review.write_text(f"{header}[[review]]{stanza}", encoding="utf-8", newline="\n")
            _fill_in(tmp_path)
            result, data = _check_json(tmp_path)
            assert result.exit_code == 1
            assert _reviewed(data) == {"edge": name == "edge", "edge@3.0.0": name != "edge"}

        review.write_text("[[review]]".join([header, *stanzas]), encoding="utf-8", newline="\n")
        _fill_in(tmp_path)
        result, data = _check_json(tmp_path)
        assert result.exit_code == 0
        assert all(_reviewed(data).values())


class TestSameScanAsCheck:
    """One project with all three, and the options the two commands share."""

    _PROD = sorted([_FORK_KEY, "python:gpl-child@2.0.0", "python:mystery@1.2.0"])
    _DEV = "python:dev-child@4.0.0"

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = _uv_project(
            tmp_path,
            f'["direct-lib", "mystery>=1.0", "fork @ {_FORK}@main"]',
            _app("direct-lib", "mystery", "fork", dev=("dev-tool",))
            + _locked("direct-lib", "1.0.0", "gpl-child")
            + _locked("gpl-child", "2.0.0")
            + _locked("mystery", "1.2.0")
            + _locked("fork", "1.2.0", source=_FORK_LOCKED)
            + _locked("dev-tool", "3.0.0", "dev-child")
            + _locked("dev-child", "4.0.0"),
            extra='\n[project.optional-dependencies]\ndev = ["dev-tool"]\n',
        )
        _release("direct-lib", "1.0.0", "MIT")
        _release("gpl-child", "2.0.0", "GPL-3.0-only")
        _release("mystery", "1.2.0", "Acme Terms 2.0")
        _release("dev-tool", "3.0.0", "MIT")
        _release("dev-child", "4.0.0", "GPL-3.0-only")
        return project

    @respx.mock
    def test_scaffold_matches_the_flagged_rows_of_check(self, tmp_path):
        project = self._project(tmp_path)
        _, data = _check_json(project)
        result = _init(project)
        assert result.exit_code == 0
        assert _scaffolded(project) == _flagged_keys(data) == self._PROD

        _fill_in(project)
        result, data = _check_json(project)
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == 3

    @respx.mock
    def test_dev_only_transitive_needs_the_dev_flag(self, tmp_path):
        project = self._project(tmp_path)
        _, data = _check_json(project, "--dev")
        result = _init(project, "--dev")
        assert result.exit_code == 0
        assert _scaffolded(project) == _flagged_keys(data) == sorted([*self._PROD, self._DEV])

        _fill_in(project)
        result, data = _check_json(project, "--dev")
        assert result.exit_code == 0
        assert data["summary"]["reviewed"] == 4

    @respx.mock
    def test_merge_adds_what_a_later_scan_flags(self, tmp_path):
        # Reviewed without dev dependencies first, then extended for --dev:
        # the filled-in stanzas stay, and only the new row is appended.
        project = self._project(tmp_path)
        _init(project)
        _fill_in(project)
        result = _init(project, "--dev", "--merge")
        assert result.exit_code == 0
        assert "Appended 1 review entry to licenseal.review.toml." in result.output
        contents = load_review_file(project)
        assert sorted(_shown_keys(contents.licenses)) == self._PROD
        assert _shown_keys(contents.incomplete) == [self._DEV]

    @respx.mock
    def test_excluded_directory_is_left_out(self, tmp_path):
        project = self._project(tmp_path)
        _write(project / "tools" / "requirements.txt", "gpl-tool==9.0.0\n")
        _release("gpl-tool", "9.0.0", "GPL-3.0-only")
        result = _init(project, "--exclude-dirs", "tools")
        assert result.exit_code == 0
        assert _scaffolded(project) == self._PROD
        # Control: without the exclusion its flagged requirement is scaffolded.
        result = _init(project, "--merge")
        assert result.exit_code == 0
        assert _scaffolded(project) == sorted([*self._PROD, "python:gpl-tool@9.0.0"])

    @respx.mock
    def test_says_what_it_scans_the_way_check_does(self, tmp_path):
        result = _init(self._project(tmp_path))
        assert "Found 3 direct dependencies. Resolving transitive graph..." in result.output


class TestSavedReport:
    """``--from-report`` writes the file that a live scan of the project writes."""

    @staticmethod
    def _mix(app: str, dependency: str) -> str:
        return (
            f"defmodule {app.title()}.MixProject do\n  use Mix.Project\n\n"
            f"  def project do\n    [app: :{app}, deps: deps()]\n  end\n\n"
            f"  defp deps do\n    [{dependency}]\n  end\nend\n"
        )

    @pytest.mark.parametrize(
        ("requirement", "keys"),
        [
            ("== 1.0.0", ["hex:real_pkg@1.0.0", "hex:shared@1.0.0"]),
            # Neither package has the version: there is nothing to key a stanza on.
            ("~> 9.0", []),
        ],
        ids=["pinned", "no-version"],
    )
    @respx.mock
    def test_renamed_package_beside_the_package_of_that_name(self, tmp_path, requirement, keys):
        # ``shared`` is one name in the report and two packages on hex.pm.
        _write(
            tmp_path / "one" / "mix.exs",
            self._mix("one", f'{{:shared, "{requirement}", hex: :real_pkg}}'),
        )
        _write(tmp_path / "two" / "mix.exs", self._mix("two", f'{{:shared, "{requirement}"}}'))
        _mock_hex("real_pkg", "1.0.0", "GPL-3.0-only")
        _mock_hex("shared", "1.0.0", "GPL-3.0-only")
        result, data = _check_json(tmp_path)
        assert [dep["name"] for dep in data["dependencies"]] == ["shared", "shared"]
        assert _flagged_keys(data) == (keys or ["hex:real_pkg", "hex:shared"])
        report = tmp_path / "report.json"
        report.write_text(json.dumps(data), encoding="utf-8")

        outcomes = []
        for flags in ((), ("--from-report", str(report))):
            result = _init(tmp_path, *flags)
            review = tmp_path / "licenseal.review.toml"
            text = review.read_text(encoding="utf-8") if review.exists() else ""
            notes = [line for line in result.stderr.splitlines() if line.startswith("Note:")]
            outcomes.append((result.exit_code, result.stdout, notes, text))
            assert _scaffolded(tmp_path) == keys
            review.unlink(missing_ok=True)

        assert outcomes[0] == outcomes[1]
        if not keys:
            (note,) = outcomes[0][2]
            assert note.endswith(": hex:real_pkg, hex:shared.")


class TestWithoutALockfile:
    """No lockfile: the scaffold follows the registry walk ``check`` falls back to."""

    @respx.mock
    def test_transitive_from_the_registry_walk_is_scaffolded(self, tmp_path):
        _write(
            tmp_path / "pyproject.toml",
            '[project]\nname = "app"\nlicense = "MIT"\ndependencies = ["direct-lib==1.0.0"]\n',
        )
        respx.get(f"{_PYPI}/direct-lib/1.0.0/json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "info": {
                        "version": "1.0.0",
                        "license": "MIT",
                        "requires_dist": ["gpl-child==2.0.0"],
                    }
                },
            )
        )
        _release("gpl-child", "2.0.0", "GPL-3.0-only")

        _, data = _check_json(tmp_path, "--no-require-lockfile")
        result = _init(tmp_path)
        assert result.exit_code == 0
        assert _scaffolded(tmp_path) == _flagged_keys(data) == ["python:gpl-child@2.0.0"]
        # The manifest has no lockfile, and the scaffold says so as check does.
        assert (
            "Warning: pyproject.toml: declares dependencies that no lockfile covers"
            in result.output
        )

        _fill_in(tmp_path)
        result, data = _check_json(tmp_path, "--no-require-lockfile")
        assert result.exit_code == 0
        assert _reviewed(data) == {"direct-lib": False, "gpl-child": True}

    @respx.mock
    def test_project_with_nothing_to_resolve(self, tmp_path):
        _write(tmp_path / "pyproject.toml", '[project]\nname = "app"\nlicense = "MIT"\n')
        result = _init(tmp_path)
        assert result.exit_code == 0
        assert "No dependencies to resolve." in result.output
        assert "No reviewable flagged dependencies found." in result.output
        assert not (tmp_path / "licenseal.review.toml").exists()


# One project per ecosystem whose lockfile holds two packages: ``lib``, which
# its registry has under MIT, and ``private``, which it does not have. Each
# entry: the files, the review key of ``private``, and an exact pin of it in a
# manifest (the file and its text).
_CARGO = '[package]\nname = "app"\nversion = "1.0.0"\nlicense = "MIT"\n\n[dependencies]\n'
_CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
_MIX = (
    "defmodule App.MixProject do\n  use Mix.Project\n  def project, do: [app: :app, deps: deps()]\n"
    "  defp deps, do: [{deps}]\nend\n"
)
_PRIVATE = {
    "python": (
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\nlicense = "MIT"\n'
            'dependencies = ["private", "lib"]\n',
            "uv.lock": "version = 1\n\n"
            + _app("private", "lib")
            + _locked("private", "1.2.3")
            + _locked("lib", "1.0.0"),
        },
        "python:private@1.2.3",
        ("requirements.txt", "private==1.2.3\n"),
    ),
    "npm": (
        {
            "package.json": '{"license": "MIT", '
            '"dependencies": {"private": "^1.2", "lib": "1.0.0"}}',
            "package-lock.json": json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"dependencies": {"private": "^1.2", "lib": "1.0.0"}},
                        "node_modules/private": {"version": "1.2.3"},
                        "node_modules/lib": {"version": "1.0.0"},
                    },
                }
            ),
        },
        "npm:private@1.2.3",
        ("package.json", '{"dependencies": {"private": "1.2.3"}}'),
    ),
    "rust": (
        {
            "Cargo.toml": f'{_CARGO}private = "1.2"\nlib = "1.0.0"\n',
            "Cargo.lock": 'version = 4\n\n[[package]]\nname = "app"\nversion = "1.0.0"\n'
            'dependencies = ["private", "lib"]\n\n'
            f'[[package]]\nname = "private"\nversion = "1.2.3"\nsource = "{_CRATES_IO}"\n\n'
            f'[[package]]\nname = "lib"\nversion = "1.0.0"\nsource = "{_CRATES_IO}"\n',
        },
        "rust:private@1.2.3",
        ("Cargo.toml", f'{_CARGO}private = "=1.2.3"\n'),
    ),
    "go": (
        {
            "go.mod": "module example.org/app\n\ngo 1.22\n\n"
            "require (\n\texample.org/team/private v1.2.3\n\texample.org/team/lib v1.0.0\n)\n",
            "go.sum": "example.org/team/private v1.2.3 h1:a\nexample.org/team/lib v1.0.0 h1:a\n",
        },
        "go:example.org/team/private@v1.2.3",
        (
            "go.mod",
            "module example.org/app\n\ngo 1.22\n\nrequire example.org/team/private v1.2.3\n",
        ),
    ),
    "java": (
        {
            "build.gradle": "dependencies {\n    implementation 'com.example:private:1.2.+'\n"
            "    implementation 'com.example:lib:1.0.0'\n}\n",
            "gradle.lockfile": "com.example:lib:1.0.0=runtimeClasspath\n"
            "com.example:private:1.2.3=runtimeClasspath\nempty=\n",
        },
        "java:com.example:private@1.2.3",
        ("build.gradle", "dependencies {\n    implementation 'com.example:private:1.2.3'\n}\n"),
    ),
    "dotnet": (
        {
            "App.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
            '<PackageReference Include="Private" Version="1.2.*" />'
            '<PackageReference Include="Lib" Version="1.0.0" /></ItemGroup></Project>',
            "packages.lock.json": json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "Private": {"type": "Direct", "resolved": "1.2.3"},
                            "Lib": {"type": "Direct", "resolved": "1.0.0"},
                        }
                    },
                }
            ),
        },
        "dotnet:private@1.2.3",
        (
            "App.csproj",
            '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
            '<PackageReference Include="Private" Version="[1.2.3]" /></ItemGroup></Project>',
        ),
    ),
    "php": (
        {
            "composer.json": '{"license": "MIT", '
            '"require": {"team/private": "^1", "team/lib": "^1"}}',
            "composer.lock": json.dumps(
                {
                    "packages": [
                        {"name": "team/private", "version": "v1.2.3"},
                        {"name": "team/lib", "version": "1.0.0", "license": ["MIT"]},
                    ]
                }
            ),
        },
        "php:team/private@1.2.3",
        ("composer.json", '{"require": {"team/private": "1.2.3"}}'),
    ),
    "ruby": (
        {
            "Gemfile": 'source "https://rubygems.org"\ngem "private"\ngem "lib"\n',
            "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    lib (1.0.0)\n"
            "    private (1.2.3)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  lib\n  private\n",
        },
        "ruby:private@1.2.3",
        ("Gemfile", 'gem "private", "1.2.3"\n'),
    ),
    "hex": (
        {
            "mix.exs": _MIX.format(deps='{:private, "~> 1.2"}, {:lib, "~> 1.0"}'),
            "mix.lock": "%{\n"
            '  "private": {:hex, :private, "1.2.3", "aa", [:mix], [], "hexpm", "bb"},\n'
            '  "lib": {:hex, :lib, "1.0.0", "aa", [:mix], [], "hexpm", "bb"},\n}\n',
        },
        "hex:private@1.2.3",
        ("mix.exs", _MIX.format(deps='{:private, "1.2.3"}')),
    ),
    "r": (
        {
            "DESCRIPTION": "Package: app\nVersion: 1.0\nLicense: MIT\nImports: private, lib\n",
            "renv.lock": json.dumps(
                {
                    "R": {"Version": "4.4.1"},
                    "Packages": {
                        name: {
                            "Package": name,
                            "Version": version,
                            "Source": "Repository",
                            "Repository": "CRAN",
                        }
                        for name, version in (("private", "1.2.3"), ("lib", "1.0.0"))
                    },
                }
            ),
        },
        "r:private@1.2.3",
        ("DESCRIPTION", "Package: app\nVersion: 1.0\nImports: private (== 1.2.3)\n"),
    ),
}


def _registries_that_have_lib() -> None:
    """Every registry, each with a ``lib`` 1.0.0 under MIT and nothing else."""

    def batch(request: httpx.Request) -> httpx.Response:
        responses = []
        for item in json.loads(request.content)["requests"]:
            key = item["versionKey"]
            answer: dict = {"request": item}
            if key["name"].lower().endswith("lib"):
                answer["version"] = {"versionKey": key, "licenses": ["MIT"]}
            responses.append(answer)
        return httpx.Response(200, json={"responses": responses})

    respx.post("https://api.deps.dev/v3alpha/versionbatch").mock(side_effect=batch)
    respx.get("https://hex.pm/api/packages/lib").mock(
        return_value=httpx.Response(
            200,
            json={
                "latest_stable_version": "1.0.0",
                "meta": {"licenses": ["MIT"]},
                "releases": [{"version": "1.0.0", "inserted_at": "2026-01-01T00:00:00Z"}],
            },
        )
    )
    respx.get("https://cran.r-project.org/src/contrib/PACKAGES").mock(
        return_value=httpx.Response(200, text="Package: lib\nVersion: 1.0.0\nLicense: MIT\n")
    )
    respx.route().mock(return_value=httpx.Response(404))


class TestVersionTheRegistryDoesNotKnow:
    """A package of another registry, or a release that was withdrawn.

    The project names the version, so the row has it: without one the
    dependency could be neither scaffolded nor reviewed, and its versions
    would be one row.
    """

    @pytest.mark.parametrize("ecosystem", list(Ecosystem), ids=lambda e: e.value)
    @respx.mock
    def test_locked_version_is_scaffolded_and_its_review_applies(self, tmp_path, ecosystem):
        files, key, _ = _PRIVATE[ecosystem.value]
        for name, content in files.items():
            _write(tmp_path / name, content)
        _registries_that_have_lib()

        result, data = _check_json(tmp_path)
        assert result.exit_code == 1
        assert _flagged_keys(data) == [key]
        (row,) = (dep for dep in data["dependencies"] if dep["verdict"] != "compatible")
        assert (row["license"], row["verdict"], row["estimated"]) == ("UNKNOWN", "unknown", [])

        assert _init(tmp_path).exit_code == 0
        assert _scaffolded(tmp_path) == [key]
        _fill_in(tmp_path)
        result, data = _check_json(tmp_path)
        assert result.exit_code == 0, result.output
        assert _flagged_keys(data) == []
        assert data["summary"]["reviewed"] == 1

    @pytest.mark.parametrize("mode", ["--transitive", "--no-transitive"])
    @pytest.mark.parametrize("ecosystem", list(Ecosystem), ids=lambda e: e.value)
    @respx.mock
    def test_version_pinned_in_a_manifest_is_reported(self, tmp_path, ecosystem, mode):
        _, key, (manifest, content) = _PRIVATE[ecosystem.value]
        _write(tmp_path / manifest, content)
        # A package the registries do have keeps this a scan of one unknown
        # package, not one of registries that cannot be reached.
        _write(tmp_path / "npm" / "package.json", '{"dependencies": {"lib": "1.0.0"}}')
        _registries_that_have_lib()

        _, data = _check_json(tmp_path, mode)
        assert _flagged_keys(data) == [key]
        (row,) = (dep for dep in data["dependencies"] if dep["verdict"] != "compatible")
        assert (row["license"], row["verdict"], row["estimated"]) == ("UNKNOWN", "unknown", [])

    @respx.mock
    def test_two_versions_are_two_rows_each_with_its_review(self, tmp_path):
        module = "example.org/team/private"
        _write(
            tmp_path / "go.mod",
            "module example.org/app\n\ngo 1.22\n\n"
            f"require (\n\t{module} v1.2.3\n\texample.org/team/lib v1.0.0\n)\n",
        )
        _write(
            tmp_path / "go.sum",
            f"{module} v1.2.3 h1:a\n{module} v1.1.0 h1:a\nexample.org/team/lib v1.0.0 h1:a\n",
        )
        _registries_that_have_lib()
        keys = [f"go:{module}@v1.1.0", f"go:{module}@v1.2.3"]

        _, data = _check_json(tmp_path)
        assert _flagged_keys(data) == keys
        _init(tmp_path)
        assert _scaffolded(tmp_path) == keys
        _fill_in(tmp_path)
        result, data = _check_json(tmp_path)
        assert result.exit_code == 0, result.output
        assert data["summary"]["reviewed"] == 2
