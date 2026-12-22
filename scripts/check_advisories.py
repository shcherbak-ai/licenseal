"""Pre-commit check: new releases stay out of the lockfiles for a week, and no
locked or pinned version has an advisory at osv.dev.

A release enters the lockfiles only ``COOLDOWN_DAYS`` after its upload, when a
compromised one has been found and removed. uv takes the cutoff from
``[tool.uv] exclude-newer`` of ``pyproject.toml``, npm from ``min-release-age``
of ``.npmrc``, and the check fails when either is missing or is another span.
While the newest version of ``uv.lock`` is younger than the cooldown,
``exclude-newer`` can be a fixed date, past which nothing enters ``uv.lock``:
the check warns of it until every version of ``uv.lock`` is older than the
cooldown, and then fails until it is set to the span. A security fix, or a
release of the maintainer's own whose wheel matches its tag, taken inside the
cooldown is an ``exclude-newer-package`` entry with the date of its upload: the
check warns of it while the cooldown would hold the release out, and then fails
until it is removed.

It asks osv.dev for the advisories of each version of ``uv.lock``,
``package-lock.json`` and ``.github/docs-constraints.txt``, and of what the
project pins outside a lockfile: the uv of the workflows (``UV_VERSION``) and
of the stress image, and the ``uv_build`` of that uv, which builds the wheel. A
known vulnerability or a report of a malicious package fails the check, but for
the advisories of ``ACCEPTED_ADVISORIES``, with their reasons. A report of a
malicious package (``MAL-``) is never accepted, and an accepted advisory of
none of these versions fails the check. An advisory that osv.dev does not hold
for a version of a PyPI or npm package, such as one recorded for a source
repository alone or not reviewed yet, is not found here.

It runs at each commit, as an advisory can come out between two commits. CI
skips it (``SKIP``), where its result would depend on the day rather than on
the commit. Offline: ``SKIP=advisories git commit``.

Run directly::

    uv run python scripts/check_advisories.py
"""

from __future__ import annotations

import datetime
import json
import re
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parent.parent

# How many days a release stays out of the lockfiles after its upload:
# `[tool.uv] exclude-newer` of pyproject.toml and `min-release-age` of .npmrc.
COOLDOWN_DAYS = 7

# The advisories of checked versions that the check accepts, by their IDs at
# osv.dev, with the reasons: a vulnerability that no version the ranges admit
# fixes. A report of a malicious package (MAL-) is never accepted.
ACCEPTED_ADVISORIES: dict[str, str] = {
    "GHSA-238p-pmpm-9mq7": (
        "katex, through markdownlint: low severity, fixed in 0.18.2 only, which "
        "micromark-extension-math (^0.16.0) does not admit"
    ),
}

# The batch query of osv.dev, for the advisories of many versions at once.
OSV_QUERY_BATCH = "https://api.osv.dev/v1/querybatch"

# A pin of the documentation site's tools: `name==version`, with the environment
# marker that uv writes where the pinned version depends on the Python version.
_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)(?:\s*;.*)?")

# The uv of a workflow that installs it, and of the stress image.
_WORKFLOW_UV = re.compile(r'^  UV_VERSION: "(\d+\.\d+\.\d+)"$', re.MULTILINE)
_IMAGE_UV = re.compile(r"^FROM ghcr\.io/astral-sh/uv:(\d+\.\d+\.\d+)-", re.MULTILINE)


class _CheckError(Exception):
    """The check cannot run: a file or the answer of osv.dev cannot be read."""


def _is_date(value: object) -> bool:
    """Whether an ``exclude-newer`` value is a fixed date, not a span."""
    return isinstance(value, str) and re.match(r"\d{4}-\d{2}-\d{2}", value) is not None


def _newest_upload(lock: dict, exempt: dict) -> datetime.datetime:
    """When the newest file of ``uv.lock`` was uploaded, in UTC, but for the
    packages that ``exclude-newer-package`` exempts from the cooldown."""
    times = [
        file["upload-time"]
        for package in lock["package"]
        if package["name"] not in exempt
        for file in [*package.get("wheels", []), package.get("sdist", {})]
        if "upload-time" in file
    ]
    if not times:
        raise _CheckError("uv.lock holds no upload times.")
    return max(datetime.datetime.fromisoformat(time) for time in times)


def _cooldown(pyproject: dict, lock: dict, now: datetime.datetime) -> tuple[list[str], list[str]]:
    """Check that new releases stay out of the lockfiles for ``COOLDOWN_DAYS``.

    Returns what fails the check, and what it warns of.
    """
    span = f"{COOLDOWN_DAYS} days"
    cooldown = datetime.timedelta(days=COOLDOWN_DAYS)
    findings = []
    warnings = []
    settings = pyproject.get("tool", {}).get("uv", {})
    cutoff = settings.get("exclude-newer")
    exempt = settings.get("exclude-newer-package", {})
    for name, until in exempt.items():
        if not _is_date(until):
            findings.append(
                f"pyproject.toml: [tool.uv.exclude-newer-package] {name} = {until!r}: "
                "give it the date of the upload of the release"
            )
            continue
        moment = datetime.datetime.fromisoformat(until)
        # uv reads a date without an offset as UTC.
        moment = moment.replace(tzinfo=moment.tzinfo or datetime.UTC).astimezone(datetime.UTC)
        due = moment + cooldown
        if now >= due:
            findings.append(
                f"pyproject.toml: [tool.uv.exclude-newer-package] {name}: the cooldown "
                "admits the release now: remove the entry"
            )
        else:
            warnings.append(
                f"pyproject.toml: [tool.uv.exclude-newer-package] exempts {name} from the "
                f"cooldown up to {until}: remove the entry from {due:%Y-%m-%d %H:%M} UTC"
            )
    if cutoff is None:
        findings.append(f'pyproject.toml: set [tool.uv] exclude-newer = "{span}"')
    elif _is_date(cutoff):
        # A fixed date, until the newest version of uv.lock is as old as the
        # cooldown, from when the span changes nothing in uv.lock.
        due = _newest_upload(lock, exempt) + cooldown
        if now >= due:
            findings.append(
                f"pyproject.toml: [tool.uv] exclude-newer is the fixed date {cutoff}, "
                f'and every version of uv.lock is older than {span}: set it to "{span}"'
            )
        else:
            warnings.append(
                f"pyproject.toml: [tool.uv] exclude-newer is the fixed date {cutoff}, "
                f'past which nothing enters uv.lock: set it to "{span}" from '
                f"{due:%Y-%m-%d %H:%M} UTC"
            )
    elif cutoff != span:
        findings.append(
            f'pyproject.toml: [tool.uv] exclude-newer is "{cutoff}": set it to "{span}"'
        )
    npmrc = ROOT / ".npmrc"
    text = npmrc.read_text(encoding="utf-8") if npmrc.is_file() else ""
    match = re.search(r"^\s*min-release-age\s*=\s*(\d+)\s*$", text, re.MULTILINE)
    if match is None or int(match[1]) != COOLDOWN_DAYS:
        findings.append(f".npmrc: set min-release-age={COOLDOWN_DAYS}")
    return findings, warnings


def _pinned_uv(pyproject: dict) -> set[tuple[str, str]]:
    """The ``(name, version)`` of each uv that the project pins, in the
    workflows and in the stress image, and of the build backend.

    uv builds the wheel with the ``uv_build`` that it holds, of its own version,
    where ``[build-system] requires`` admits that version. Where not, it takes
    another at the build, which nothing names.
    """
    pins = {}
    for path in sorted((ROOT / ".github" / "workflows").iterdir()):
        text = path.read_text(encoding="utf-8")
        if "astral-sh/setup-uv@" in text:
            pins[path] = _WORKFLOW_UV.findall(text)
    image = ROOT / "scripts" / "stress" / "Dockerfile"
    pins[image] = _IMAGE_UV.findall(image.read_text(encoding="utf-8"))
    for path, found in pins.items():
        if not found:
            raise _CheckError(f"{path.relative_to(ROOT).as_posix()}: cannot read its uv version.")
    versions = {version for found in pins.values() for version in found}
    requires = [Requirement(text) for text in pyproject["build-system"]["requires"]]
    if [canonicalize_name(requirement.name) for requirement in requires] != ["uv-build"]:
        raise _CheckError("pyproject.toml: [build-system] requires: the check knows uv_build only.")
    for version in sorted(versions):
        if version not in requires[0].specifier:
            raise _CheckError(
                f"pyproject.toml: [build-system] requires {requires[0]}: admit {version}, the "
                "version of a pinned uv, which would otherwise pick another uv_build at the "
                "build, one that nothing checks."
            )
    return {(name, version) for name in ("uv", "uv-build") for version in versions}


def _checked_packages(pyproject: dict, lock: dict) -> list[tuple[str, str, str]]:
    """The ``(ecosystem, name, version)`` of each locked or pinned version: the
    registry packages of ``uv.lock``, the packages of ``package-lock.json``, the
    pins of the documentation site's tools in ``.github/docs-constraints.txt``,
    and uv with its build backend.
    """
    python = _pinned_uv(pyproject) | {
        (package["name"], package["version"])
        for package in lock["package"]
        if "registry" in package.get("source", {})
    }
    constraints = ROOT / ".github" / "docs-constraints.txt"
    for line in constraints.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PIN.fullmatch(line)
        if match is None:
            raise _CheckError(f"{constraints.name}: cannot read the pin {line!r}.")
        python.add((match[1].lower(), match[2]))
    entries = json.loads((ROOT / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    npm = {
        (path.rsplit("node_modules/", 1)[-1], entry["version"])
        for path, entry in entries.items()
        if path and "version" in entry and not entry.get("link")
    }
    return [("PyPI", *package) for package in sorted(python)] + [
        ("npm", *package) for package in sorted(npm)
    ]


def _advisories(packages: list[tuple[str, str, str]]) -> tuple[list[str], set[str]]:
    """Ask osv.dev for the advisories of the versions: known vulnerabilities,
    and reports of malicious packages.

    Returns each version with advisories that ``ACCEPTED_ADVISORIES`` does not
    accept, and the IDs of all the advisories found.
    """
    queries = [
        {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
        for ecosystem, name, version in packages
    ]
    request = urllib.request.Request(  # noqa: S310
        OSV_QUERY_BATCH,
        data=json.dumps({"queries": queries}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310  # nosec B310
            results = json.load(response)["results"]
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError) as e:
        raise _CheckError(
            f"Cannot ask osv.dev for advisories: {e}. Offline: SKIP=advisories git commit"
        ) from None
    if len(results) != len(packages):
        raise _CheckError("osv.dev did not answer for each version.")
    found = []
    seen: set[str] = set()
    for (ecosystem, name, version), result in zip(packages, results, strict=True):
        ids = [vuln["id"] for vuln in result.get("vulns", [])]
        seen.update(ids)
        listed = [
            advisory
            for advisory in ids
            if advisory.startswith("MAL-") or advisory not in ACCEPTED_ADVISORIES
        ]
        # osv.dev sends the advisories of a version in pages.
        if result.get("next_page_token"):
            listed.append("and more, at osv.dev")
        if listed:
            found.append(f"{name} {version} ({ecosystem}): {', '.join(listed)}")
    return found, seen


def main() -> int:
    try:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
        cooldown_findings, warnings = _cooldown(
            pyproject, lock, datetime.datetime.now(datetime.UTC)
        )
        advisories, seen = _advisories(_checked_packages(pyproject, lock))
    except _CheckError as e:
        print(e)
        return 1

    for line in warnings:
        print(f"Warning: {line}")
        print()
    findings = {
        f"The cooldown: a release enters the lockfiles {COOLDOWN_DAYS} days after its upload": (
            cooldown_findings
        ),
        "Advisories of locked and pinned versions (osv.dev)": advisories,
        "ACCEPTED_ADVISORIES: advisories of no locked or pinned version, to remove": sorted(
            ACCEPTED_ADVISORIES.keys() - seen
        ),
    }
    for title, lines in findings.items():
        if lines:
            print(f"{title}:")
            for line in lines:
                print(f"  {line}")
            print()
    if advisories:
        print(
            "An advisory: upgrade past it, or accept it in ACCEPTED_ADVISORIES with the "
            "reason, where no version that the ranges admit fixes it. A malicious package "
            "(MAL-): remove it, and treat each machine that installed it as compromised: "
            "rotate every credential it could reach."
        )
        print()
    if any(findings.values()):
        return 1
    print(
        f"New releases stay out of the lockfiles for {COOLDOWN_DAYS} days, and no locked or "
        "pinned version has an advisory"
        + (", but for those accepted." if ACCEPTED_ADVISORIES else ".")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
