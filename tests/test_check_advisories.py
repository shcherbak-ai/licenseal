"""scripts/check_advisories.py asks osv.dev for each version that the project
locks or pins, and passes on no answer but a clean one."""

from __future__ import annotations

import importlib.util
import io
import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "scripts" / "check_advisories.py"

_WORKFLOW = """\
name: CI

env:
  UV_VERSION: "1.2.3"

jobs:
  lint:
    steps:
      - uses: astral-sh/setup-uv@0123abc  # v1
        with:
          version: ${{ env.UV_VERSION }}
"""
_FILES = {
    ".github/workflows/ci.yml": _WORKFLOW,
    ".github/workflows/scan.yml": "name: Scan\n\njobs:\n  scan:\n    steps:\n      - run: scan\n",
    ".github/docs-constraints.txt": "# The site\nsite-tool==4.0\n",
    "scripts/stress/Dockerfile": "FROM ghcr.io/astral-sh/uv:1.2.4-python3.14-trixie-slim\n",
    "pyproject.toml": (
        '[tool.uv]\nexclude-newer = "7 days"\n\n'
        '[build-system]\nrequires = ["uv_build>=1.2.0,<1.3"]\nbuild-backend = "uv_build"\n'
    ),
    "uv.lock": (
        '[[package]]\nname = "locked"\nversion = "1.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    ),
    "package-lock.json": '{"packages": {"": {}, "node_modules/tool": {"version": "2.0"}}}',
    ".npmrc": "min-release-age=7\n",
}


@pytest.fixture
def script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ModuleType]:
    """The script, on a project of ``_FILES``, with no advisory accepted."""
    spec = importlib.util.spec_from_file_location(_SCRIPT.stem, _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[_SCRIPT.stem] = module
    for name, text in _FILES.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    try:
        spec.loader.exec_module(module)
        monkeypatch.setattr(module, "ROOT", tmp_path)
        monkeypatch.setattr(module, "ACCEPTED_ADVISORIES", {})
        yield module
    finally:
        del sys.modules[_SCRIPT.stem]


@pytest.fixture
def osv(monkeypatch: pytest.MonkeyPatch) -> dict[tuple[str, str, str], list[str]]:
    """The advisories that osv.dev holds, by ecosystem, package, and version."""
    advisories: dict[tuple[str, str, str], list[str]] = {}

    def answer(request: urllib.request.Request, timeout: float) -> io.BytesIO:
        assert isinstance(request.data, bytes)
        results = []
        for query in json.loads(request.data)["queries"]:
            package = query["package"]
            ids = advisories.get((package["ecosystem"], package["name"], query["version"]), [])
            results.append({"vulns": [{"id": advisory} for advisory in ids]} if ids else {})
        return io.BytesIO(json.dumps({"results": results}).encode())

    monkeypatch.setattr(urllib.request, "urlopen", answer)
    return advisories


def test_locked_and_pinned_versions_without_an_advisory_pass(script, osv, capsys):
    assert script.main() == 0
    assert "no locked or pinned version has an advisory" in capsys.readouterr().out


@pytest.mark.parametrize(
    "version",
    [
        ("PyPI", "locked", "1.0"),
        ("PyPI", "site-tool", "4.0"),
        ("npm", "tool", "2.0"),
        # The uv of the workflows, and of the stress image
        ("PyPI", "uv", "1.2.3"),
        ("PyPI", "uv", "1.2.4"),
        # The build backend, which uv holds in its own version
        ("PyPI", "uv-build", "1.2.3"),
        ("PyPI", "uv-build", "1.2.4"),
    ],
)
def test_an_advisory_of_a_locked_or_pinned_version_fails(script, osv, capsys, version):
    osv[version] = ["GHSA-0000-0000-0000"]
    assert script.main() == 1
    ecosystem, name, number = version
    assert f"{name} {number} ({ecosystem}): GHSA-0000-0000-0000" in capsys.readouterr().out


def test_each_workflow_that_installs_uv_is_read(script, osv, tmp_path: Path):
    other = _WORKFLOW.replace("1.2.3", "1.2.9")
    (tmp_path / ".github" / "workflows" / "release.yaml").write_text(other, encoding="utf-8")
    osv["PyPI", "uv", "1.2.9"] = ["GHSA-0000-0000-0000"]
    assert script.main() == 1


@pytest.mark.parametrize(
    ("name", "old", "new"),
    [
        # No version, a part of one, and one in another place
        (".github/workflows/ci.yml", '  UV_VERSION: "1.2.3"\n', ""),
        (".github/workflows/ci.yml", '"1.2.3"', '"1.2"'),
        (".github/workflows/ci.yml", '"1.2.3"', '"latest"'),
        ("scripts/stress/Dockerfile", ":1.2.4-python3.14-trixie-slim", ":python3.14-trixie-slim"),
        ("scripts/stress/Dockerfile", ":1.2.4-", ":1.2-"),
        ("scripts/stress/Dockerfile", ":1.2.4-python3.14-trixie-slim", "@sha256:0123"),
    ],
)
def test_a_uv_whose_version_cannot_be_read_fails(
    script, osv, capsys, tmp_path: Path, name: str, old: str, new: str
):
    text = _FILES[name]
    assert old in text
    (tmp_path / name).write_text(text.replace(old, new), encoding="utf-8")
    assert script.main() == 1
    assert f"{name}: " in capsys.readouterr().out


@pytest.mark.parametrize(
    "requires",
    [
        # uv would build the wheel with a version it picks at the build
        '"uv_build>=1.1.0,<1.2"',
        '"uv_build>=1.2.4,<1.3"',
        # Another backend, or something beside this one
        '"other-backend==1.0"',
        '"uv_build>=1.2.0,<1.3", "other-plugin"',
        "",
    ],
)
def test_a_build_with_a_version_that_nothing_names_fails(
    script, osv, capsys, tmp_path: Path, requires: str
):
    text = _FILES["pyproject.toml"].replace('"uv_build>=1.2.0,<1.3"', requires)
    (tmp_path / "pyproject.toml").write_text(text, encoding="utf-8")
    assert script.main() == 1
    assert "pyproject.toml: [build-system]" in capsys.readouterr().out


def test_no_answer_from_osv_is_a_failure(script, monkeypatch: pytest.MonkeyPatch, capsys):
    def refuse(request: urllib.request.Request, timeout: float) -> io.BytesIO:
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    assert script.main() == 1
    assert "Cannot ask osv.dev" in capsys.readouterr().out

    monkeypatch.setattr(urllib.request, "urlopen", lambda *_, **__: io.BytesIO(b'{"results": []}'))
    assert script.main() == 1
    assert "did not answer for each" in capsys.readouterr().out


def test_the_versions_of_this_project_are_read(script, monkeypatch: pytest.MonkeyPatch):
    # The files as they are, which a change of their form could make unreadable
    monkeypatch.setattr(script, "ROOT", _ROOT)
    workflow = (_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    (version,) = re.findall(r'UV_VERSION: "(.+)"', workflow)
    pyproject = script.tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert {("uv", version), ("uv-build", version)} <= script._pinned_uv(pyproject)
