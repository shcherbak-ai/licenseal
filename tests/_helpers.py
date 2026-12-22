"""Shared test helpers — small constructors that would otherwise duplicate."""

from __future__ import annotations

import json
import os
import stat
import textwrap
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from click.testing import CliRunner, Result

from licenseal.cli import main
from licenseal.discovery import discover_all_dependencies
from licenseal.discovery._read import ReadDiagnostic, collect_read_diagnostics
from licenseal.models import Dependency, DependencyGroup, Ecosystem
from licenseal.review import ReviewKey
from licenseal.transitive import resolve_transitive

# Path values a scan target could write into a manifest to point outside the
# local tree: UNC in both slash styles, the two device namespaces, drive-
# qualified (absolute and drive-relative) and rooted. Each carries the
# ``example.invalid`` marker so ``_record_path_io`` can spot it.
_NON_RELATIVE_PATH_VALUES = (
    r"\\example.invalid\share\target",
    "//example.invalid/share/target",
    r"\\?\UNC\example.invalid\share\target",
    r"\\.\pipe\example.invalid",
    r"C:\example.invalid\target",
    "C:/example.invalid/target",
    "C:example.invalid",
    "/example.invalid/target",
    r"\example.invalid\target",
)

# Nesting depth no supported interpreter's JSON / TOML / YAML parser can recurse
# through, whether it bounds recursion by a frame count or by stack space.
_DEEP = 200_000

_PATH_IO_METHODS = (
    "resolve",
    "exists",
    "is_file",
    "is_dir",
    "stat",
    "open",
    "read_bytes",
    "read_text",
)


def _record_path_io(monkeypatch: pytest.MonkeyPatch, marker: str) -> list[tuple[str, str]]:
    """Record every ``Path`` filesystem call as ``(method, path)``.

    A call on a path containing ``marker`` is recorded and then refused with
    ``OSError`` rather than delegated, so a regression fails the test without
    the path ever reaching the operating system.
    """
    calls: list[tuple[str, str]] = []

    def _install(name: str) -> None:
        original = getattr(Path, name)

        def recorder(self, *args, **kwargs):
            calls.append((name, str(self)))
            if marker in str(self):
                raise OSError(f"{name}() reached a forbidden path")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, name, recorder)

    for name in _PATH_IO_METHODS:
        _install(name)
    return calls


def _dirs(root: Path, *relative: str) -> None:
    """Create directories under ``root``: the path dependencies a scan walks."""
    for directory in relative:
        (root / directory).mkdir(parents=True, exist_ok=True)


def _write(path: Path, content: str) -> Path:
    """Write dedented ``content`` to ``path`` with LF line endings; return ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content), encoding="utf-8", newline="\n")
    return path


def _deny_listing(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Make the walk fail to list every directory called ``name``.

    The walk lists a directory with ``os.scandir``; the refusal is what Windows
    answers for a folder whose deletion waits on a handle another process holds.
    """
    real_scandir = os.scandir

    def scandir(path: str | os.PathLike[str] = ".") -> Iterator[os.DirEntry[str]]:
        """List ``path`` unless its name is ``name``."""
        if os.path.basename(os.fspath(path)) == name:
            raise PermissionError(13, "Access is denied", os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)


def _patch_stat(
    monkeypatch: pytest.MonkeyPatch, answer: Callable[[Path, os.stat_result | None], object]
) -> None:
    """Let ``answer`` replace what ``Path.stat`` gives when it does not follow links.

    ``answer`` gets the path and its real status (``None`` when there is no
    such file) and returns a status, returns ``None`` to leave the call as it
    is, or raises.
    """
    real_stat = Path.stat

    def patched_stat(self: Path, *, follow_symlinks: bool = True) -> object:
        if not follow_symlinks:
            try:
                real = real_stat(self, follow_symlinks=False)
            except FileNotFoundError:
                real = None
            answered = answer(self, real)
            if answered is not None:
                return answered
        return real_stat(self, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", patched_stat)


def _link(monkeypatch: pytest.MonkeyPatch, links: dict[Path, str]) -> None:
    """Make each path of ``links`` look like a symbolic link to the target given for it.

    Windows lets an ordinary user create no symbolic link, so the tests of
    what a link may lead to simulate them.
    """
    real_readlink = os.readlink
    status = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
    _patch_stat(monkeypatch, lambda path, _real: status if path in links else None)

    def readlink(path: Path) -> str:
        """The target of a simulated link, or what the system says."""
        return links[path] if path in links else real_readlink(path)

    monkeypatch.setattr(os, "readlink", readlink)


def _gaps(diags: list[ReadDiagnostic]) -> set[tuple[Path, str]]:
    """The ``(path, reason)`` pairs recorded, all of which must be gaps."""
    assert all(diag.is_gap for diag in diags)
    return {(diag.path, diag.reason) for diag in diags}


def _no_registry(url: str, client: httpx.Client) -> None:
    """Stand-in fetcher: every registry lookup fails, so only files are read."""
    return None


def _resolve(
    project: Path, *, include_dev: bool = True
) -> tuple[set[tuple[str, str, DependencyGroup]], list[ReadDiagnostic]]:
    """Scan ``project`` from its files alone: discovery, then transitive resolution.

    Returns the ``(name, version, group)`` rows and what was recorded on the
    read-diagnostics sink about the files themselves. No registry answers, so
    a direct dependency a lockfile does not pin comes back with its manifest
    constraint. Its manifest is then also recorded as lacking a lockfile, and
    for the dependencies the registry did not list. Those diagnostics are left
    out here (``tests/test_lockless_estimates.py`` and
    ``tests/test_unread_dependencies.py`` cover them), so a test sees only what
    it did to a file.
    """
    with collect_read_diagnostics() as diags:
        direct, _ = discover_all_dependencies(project)
        with httpx.Client() as client:
            deps = resolve_transitive(
                direct,
                project,
                include_dev=include_dev,
                max_depth=50,
                client=client,
                fetcher=_no_registry,
                pom_fetcher=_no_registry,
            )
    rows = {(d.name, d.version_constraint, d.group) for d in deps}
    return rows, [
        diag
        for diag in diags
        if not diag.missing_lockfile and "could not be read from the registry" not in diag.reason
    ]


def _mock_pypi(name: str, license_str: str, version: str = "1.0.0") -> None:
    """Answer PyPI's project and version endpoints for ``name``; no dependencies."""
    payload = {
        "info": {"license": license_str, "version": version, "classifiers": [], "requires_dist": []}
    }
    for url in (
        f"https://pypi.org/pypi/{name}/json",
        f"https://pypi.org/pypi/{name}/{version}/json",
    ):
        respx.get(url).mock(return_value=httpx.Response(200, json=payload))


def _mock_npm(name: str, license_str: str, version: str = "1.0.0") -> None:
    """Answer the npm registry's endpoints for ``name``; no dependencies."""
    meta = {"license": license_str, "version": version}
    respx.get(f"https://registry.npmjs.org/{name}").mock(
        return_value=httpx.Response(200, json={"versions": {version: meta}})
    )
    for suffix in ("latest", version):
        respx.get(f"https://registry.npmjs.org/{name}/{suffix}").mock(
            return_value=httpx.Response(200, json=meta)
        )


def _mock_gem(name: str, version: str, license_id: str = "MIT") -> None:
    """Answer RubyGems for ``name`` at ``version``; no dependencies."""
    respx.get(f"https://rubygems.org/api/v2/rubygems/{name}/versions/{version}.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "name": name,
                "number": version,
                "licenses": [license_id],
                "dependencies": {"runtime": [], "development": []},
            },
        )
    )


def _mock_hex(name: str, version: str, license_id: str = "MIT") -> None:
    """Answer hex.pm's package and release endpoints for ``name``; no dependencies."""
    respx.get(f"https://hex.pm/api/packages/{name}").mock(
        return_value=httpx.Response(
            200,
            json={
                "meta": {"licenses": [license_id], "links": {}},
                "latest_stable_version": version,
            },
        )
    )
    respx.get(f"https://hex.pm/api/packages/{name}/releases/{version}").mock(
        return_value=httpx.Response(200, json={"version": version, "requirements": {}})
    )


def _mock_cran(*packages: tuple[str, str, str]) -> None:
    """Answer with a CRAN index of ``(name, version, license)`` packages; no dependencies."""
    respx.get("https://cran.r-project.org/src/contrib/PACKAGES").mock(
        return_value=httpx.Response(
            200,
            text="\n".join(
                f"Package: {name}\nVersion: {version}\nLicense: {license_id}\n"
                for name, version, license_id in packages
            ),
        )
    )


def _check_json(project: Path, *flags: str) -> tuple[Result, dict]:
    """Run ``licenseal check`` on ``project``; return the result and the JSON report."""
    out = project / "report.json"
    result = CliRunner().invoke(
        main, ["check", "--path", str(project), *flags, "-f", "json", "-o", str(out)]
    )
    return result, json.loads(out.read_text(encoding="utf-8"))


def _assert_gap_fails_only_strict(
    project: Path,
    gapped: Path,
    reason: str,
    rows: list[tuple[str, str]],
    *,
    repair: Callable[[], object],
) -> None:
    """One analysis gap on ``gapped``, beside manifests that resolve to ``rows``.

    ``--no-strict`` passes and reports the ``(name, license)`` rows and the
    gap; ``--strict`` fails and names it on stderr. ``repair`` then removes
    the cause, and the same scan passes ``--strict`` with no gap: the control
    that shows the gap, and nothing else, is what failed it.

    Every scan runs with ``--no-require-lockfile``: the manifests here have
    no lockfile, or one the scan cannot use, and that must not be a second
    gap. It is reported as an estimate, which ``_file_diagnostics`` leaves out.
    """
    shown = gapped.relative_to(project).as_posix()
    accept_estimates = ("--dev", "--no-require-lockfile")

    lenient, data = _check_json(project, "--no-strict", *accept_estimates)
    assert lenient.exit_code == 0
    assert sorted((d["name"], d["license"]) for d in data["dependencies"]) == sorted(rows)
    assert data["summary"]["gaps"] == 1
    assert _file_diagnostics(data) == [{"path": shown, "reason": reason, "severity": "gap"}]

    strict, data = _check_json(project, "--strict", *accept_estimates)
    assert strict.exit_code == 1
    assert f"Warning: {shown}: {reason}" in strict.output
    assert "1 manifest(s) could not be fully analyzed" in strict.output
    assert "fails --strict" in strict.output
    assert data["summary"]["gaps"] == 1

    repair()
    control, data = _check_json(project, "--strict", *accept_estimates)
    assert control.exit_code == 0
    assert data["summary"]["gaps"] == 0
    assert _file_diagnostics(data) == []


def _file_diagnostics(report: dict) -> list[dict]:
    """A JSON report's diagnostics without the accepted estimates."""
    return [diag for diag in report["diagnostics"] if diag["severity"] != "estimate"]


def _java_dep(
    name: str = "com.example:simple",
    version: str = "1.0.0",
    group: DependencyGroup = DependencyGroup.PROD,
    source: str = "",
) -> Dependency:
    return Dependency(
        name=name,
        version_constraint=version,
        ecosystem=Ecosystem.JAVA,
        group=group,
        source=source,
    )


def _shown_keys(keys: Any) -> Any:
    """Review keys as messages show them: a dict's keys as text, or a list of texts."""
    assert all(isinstance(key, ReviewKey) for key in keys)
    if isinstance(keys, dict):
        return {str(key): value for key, value in keys.items()}
    return [str(key) for key in keys]
