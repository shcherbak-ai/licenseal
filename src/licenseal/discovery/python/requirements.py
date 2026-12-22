"""Discover Python dependencies from requirements*.txt files."""

from __future__ import annotations

import re
from collections import deque
from pathlib import Path

from licenseal.discovery._read import (
    decode_text,
    followed_inside,
    record_unfollowed_reference,
    rejected_path_reference,
)
from licenseal.discovery._walk import walk_project_files_matching
from licenseal.discovery.python import (
    DEV_GROUP_NAMES,
    requirement_dependency,
    requirement_lines,
)
from licenseal.models import Dependency, DependencyGroup

# ``-r <file>`` / ``--requirement <file>``: the named file's requirements are
# part of this one. The short option takes its value with or without a space,
# the long one after a space or ``=``. ``-c`` / ``--constraint`` is not an
# include: a constraints file only pins versions and adds no requirement.
_INCLUDE_RE = re.compile(r"^(?:-r\s*|--requirement(?:\s+|=))(?P<target>\S.*)$")

# ``-e <target>`` / ``--editable <target>``: an editable install of a path or
# a VCS URL. The target is read like any other requirement.
_EDITABLE_RE = re.compile(r"^(?:-e\s*|--editable(?:\s+|=))(?P<target>\S.*)$")

# Where the options of a requirement start on its line (``--hash=sha256:…``,
# ``--config-settings …``): pip ends the requirement at the first word that
# begins with a hyphen.
_LINE_OPTIONS_RE = re.compile(r"(?<!\S)-")
_HASH_OPTION_RE = re.compile(r"(?<!\S)--hash[=\s]\s*(?P<hash>\S+)")


def _is_dev_file(filename: str) -> bool:
    """Check if a requirements filename indicates dev dependencies."""
    stem = Path(filename).stem.lower()
    # requirements-dev.txt, requirements_test.txt, dev-requirements.txt, etc.
    parts = re.split(r"[-_]", stem)
    return bool(set(parts) & DEV_GROUP_NAMES)


def _is_requirements_file(filename: str) -> bool:
    """Whether ``filename`` matches the requirements*.txt or *-requirements.txt patterns."""
    return (filename.startswith("requirements") and filename.endswith(".txt")) or filename.endswith(
        "-requirements.txt"
    )


def _included_file(including: Path, value: str, scan_root: Path) -> Path | None:
    """Return the file a ``-r`` line names, or record why it is not followed.

    The checks that need only the text come first, so the filesystem is never
    asked about a value they refuse: a URL (which pip would download) and a
    rooted, drive-qualified, UNC, or device path. What is left is relative to
    the including file. It is followed when it resolves to a file inside the
    scanned directory, through any ``..`` segment or link on the way: a
    requirements file is turned into registry lookups, so one outside the
    scan is not read on a scanned file's say-so.
    """
    if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    if "://" in value:
        record_unfollowed_reference(including, value, "is a URL")
        return None
    if rejected_path_reference(including, value):
        return None
    why = "is not a file"
    try:
        target = followed_inside(including.parent.resolve() / value, scan_root)
        if target is None:
            why = "is outside the scanned directory"
        elif target.is_file():
            return target
    except (OSError, ValueError):
        pass  # Nothing there, or a name the filesystem rejects.
    record_unfollowed_reference(including, value, why)
    return None


class RequirementsFiles:
    """The requirements files of one scan, each read once for either group.

    Any number of manifests can name one file, and one manifest can name it
    any number of times; every reading gives the same rows.
    """

    def __init__(self, project_path: Path) -> None:
        """Start with no file read."""
        self._project_path = project_path
        self._scan_root = project_path.resolve()
        self._read: dict[tuple[Path, DependencyGroup], tuple[list[Dependency], list[Path]]] = {}
        self._referenced: dict[tuple[Path, DependencyGroup], list[Dependency]] = {}

    def listed(self, root: Path, group: DependencyGroup, seen: set[Path]) -> list[Dependency]:
        """The requirements of ``root`` and of every file it includes with ``-r``.

        ``root`` is a path below the project path. Each requirement takes
        ``group``, the classification of ``root``, however many includes lie
        between them; ``source`` names the file that declares it. Includes are
        read breadth-first. A file in ``seen`` is left out, and each one that
        is not is added to it, so a cycle ends.
        """
        deps: list[Dependency] = []
        pending = deque([root])
        while pending:
            path = pending.popleft()
            if path in seen:
                continue
            seen.add(path)
            if (path, group) not in self._read:
                self._read[path, group] = self._parse(path, group)
            requirements, includes = self._read[path, group]
            deps += requirements
            pending += includes
        return deps

    def referenced(self, manifest: Path, value: str, group: DependencyGroup) -> list[Dependency]:
        """The requirements of a file another manifest names, like a ``-r`` include.

        ``value`` is a path written in ``manifest`` (a setuptools ``file:``
        directive), relative to its directory. It is followed under the rules
        of an include, and one that is not followed is a gap on ``manifest``.
        Every reference to a file gives the same list object.
        """
        target = self._included(manifest, value)
        if target is None:
            return []
        if (target, group) not in self._referenced:
            self._referenced[target, group] = self.listed(target, group, set())
        return self._referenced[target, group]

    def _included(self, including: Path, value: str) -> Path | None:
        """The file ``value`` names, as a path below the project path (:func:`_included_file`)."""
        target = _included_file(including, value, self._scan_root)
        return target and self._project_path / target.relative_to(self._scan_root)

    def _parse(self, filepath: Path, group: DependencyGroup) -> tuple[list[Dependency], list[Path]]:
        """The requirements one file lists itself, and the files it includes.

        Decoding is handled by :func:`licenseal.discovery._read.decode_text`: a
        leading BOM picks the codec (so a UTF-16/UTF-32 ``requirements.txt`` — e.g.
        a Windows ``pip freeze > requirements.txt`` — parses instead of being
        dropped), then strict UTF-8, then a latin-1 fallback so a stray non-UTF-8
        byte in a comment can't take the whole file's ASCII dependency lines down
        with it. An unreadable file is skipped (returns no deps) without crashing
        the scan; the skip / fallback is surfaced as a read diagnostic.
        """
        deps: list[Dependency] = []
        includes: list[Path] = []
        source = filepath.relative_to(self._project_path).as_posix()
        for line in requirement_lines(decode_text(filepath) or ""):
            include = _INCLUDE_RE.match(line)
            if include:
                included = self._included(filepath, include.group("target").strip())
                if included is not None:
                    includes.append(included)
                continue
            editable = _EDITABLE_RE.match(line)
            if editable:
                line = editable.group("target").strip()
            # Skip every other option line
            elif line.startswith("-"):
                continue

            # A URL, a VCS URL, or a path is a requirement like any other: it
            # is a row with an origin, or the project's own code. A relative
            # path is taken from the directory of the file that names it.
            options = _LINE_OPTIONS_RE.search(line)
            end = options.start() if options else len(line)
            recorded = _HASH_OPTION_RE.search(line, end)
            dep = requirement_dependency(
                line[:end],
                group,
                source,
                filepath,
                self._scan_root,
                digest=recorded.group("hash") if recorded else "",
            )
            if dep is not None:
                deps.append(dep)
        return deps, includes


def discover_requirements_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Dependency]:
    """Discover dependencies from requirements*.txt files in the project tree.

    Walks the tree (mirroring pyproject / cargo / npm discovery) so nested
    requirements files — e.g. ``packages/foo/requirements-dev.txt`` in a
    monorepo — are picked up. Matches both ``requirements*.txt`` and
    ``*-requirements.txt`` filename conventions. Dev vs. prod is decided by
    :func:`_is_dev_file`, so ``requirements-dev.txt`` / ``-test.txt`` /
    ``-ci.txt`` / ``-lint.txt`` / ``-docs.txt`` flow to DEV automatically.

    A ``-r`` / ``--requirement`` line is followed, whatever the included file
    is called. Its requirements take the dev/prod classification of the file
    the walk found, not of their own name; a requirement reached from both a
    prod and a dev file is emitted once for each, and the aggregator keeps
    the prod one. An include that cannot be followed is a gap on the file
    that names it. ``-c`` / ``--constraint`` files are never read.

    Each emitted dep carries the project-relative path of its declaring
    file in ``source`` (e.g. ``packages/foo/requirements-dev.txt``), so
    callers can tell which of several same-named files declared a dep in
    monorepo layouts.
    """
    files = RequirementsFiles(project_path)
    seen: dict[DependencyGroup, set[Path]] = {group: set() for group in DependencyGroup}
    deps: list[Dependency] = []
    for req_file in walk_project_files_matching(
        project_path, _is_requirements_file, exclude_paths=exclude_paths
    ):
        group = DependencyGroup.DEV if _is_dev_file(req_file.name) else DependencyGroup.PROD
        deps += files.listed(req_file, group, seen[group])
    return deps
