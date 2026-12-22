"""Parse Gradle lockfiles (``gradle.lockfile``).

A Gradle lockfile is the precise pinned-version snapshot of every dep
resolved across every classpath configuration. When present (the project
opted into Gradle dependency locking), it's the source of truth — no
heuristic ``build.gradle`` parsing needed.

Format is line-based:

.. code-block::

    # This is a Gradle generated file for dependency locking.
    com.example:some-lib:1.2.3=compileClasspath,runtimeClasspath
    com.example:other-lib:1.2.3=compileClasspath,runtimeClasspath
    com.example:test-lib:4.13.2=testCompileClasspath,testRuntimeClasspath
    empty=annotationProcessor

The ``=<classpath-list>`` suffix tells us which classpaths the dep belongs
to. Mapping rule:

* Any classpath in the list that ships → PROD
* Only those of tests, checks, test fixtures, the debug build variant, or
  development alone → DEV

The ``empty=<classpath>`` form appears when Gradle records that a
classpath was resolved but contained no deps — informational, no deps to
emit; skip silently.

Group attribution is *direct from the classpath list*, not reachability-
based. Gradle lockfiles carry no edge information (just resolved versions
and classpath membership), so ``direct_ancestors`` is left empty — same
posture as ``Pipfile.lock`` in the Python ecosystem.

Multi-project Gradle builds can ship one lockfile per subproject (or a
single root lockfile in newer Gradle versions). :func:`find_gradle_lockfiles`
walks for any of them.
"""

from __future__ import annotations

import re
from pathlib import Path

from licenseal.discovery._read import decode_lockfile_text, record_unread_entries
from licenseal.discovery._walk import walk_project_files
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# The configurations that never ship: the dev configurations of a build file
# (``build_gradle.py``) and the classpaths they are resolved in. Any other
# name is production, ``annotationProcessor`` and ``kapt`` among them: what
# they generate is part of the artifact.
_DEV_CLASSPATHS = frozenset(
    {
        "developmentOnly",
        "checkstyle",
        "spotbugs",
        "pmd",
        "jacocoAgent",
        "jacocoAnt",
        "detekt",
    }
)
# ``releaseUnitTestRuntimeClasspath`` is the unit tests of an Android build
# variant.
_TEST_CLASSPATH_RE = re.compile(
    r"(?:test|androidTest|testFixtures|\w+UnitTest|\w+AndroidTest)(?:Compile|Runtime)Classpath"
)
_CLASSPATH_RE = re.compile(r"\w*(?:[cC]ompile|[rR]untime)Classpath")
_DEBUG_CLASSPATH_RE = re.compile(r"(?:debug|\w+Debug)(?:Compile|Runtime)Classpath")


def find_gradle_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return paths to every ``gradle.lockfile`` in the project tree."""
    return list(walk_project_files(project_path, "gradle.lockfile", exclude_paths=exclude_paths))


def _read_lines(path: Path) -> list[tuple[str, set[str]]]:
    """The lines of a lockfile: what each one locks, and the classpaths it is in.

    ``empty=annotationProcessor`` names the classpaths that hold nothing.
    """
    lines: list[tuple[str, set[str]]] = []
    for raw in (decode_lockfile_text(path) or "").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            locked, _, classpaths = line.partition("=")
            names = {name.strip() for name in classpaths.split(",")} - {""}
            lines.append((locked.strip(), names))
    return lines


def _dev_classpaths(lines: list[tuple[str, set[str]]]) -> set[str]:
    """The classpaths of a lockfile that never ship.

    That of the debug build variant holds the production dependencies too.
    A lockfile that locks no other variant is the only list of them, so it
    counts as production there.
    """
    names = {name for _, classpaths in lines for name in classpaths}
    debug = {name for name in names if _DEBUG_CLASSPATH_RE.fullmatch(name)}
    dev = {name for name in names if name in _DEV_CLASSPATHS or _TEST_CLASSPATH_RE.fullmatch(name)}
    others = names - dev - debug
    return dev | debug if any(map(_CLASSPATH_RE.fullmatch, others)) else dev


def locked_groups(path: Path) -> set[DependencyGroup]:
    """The groups whose compile or runtime classpath a lockfile lists, an empty one included."""
    lines = _read_lines(path)
    dev = _dev_classpaths(lines)
    return {
        DependencyGroup.DEV if name in dev else DependencyGroup.PROD
        for _, classpaths in lines
        for name in classpaths
        if _CLASSPATH_RE.fullmatch(name)
    }


def parse_gradle_lockfile(
    path: Path,
    *,
    prod_root_names: set[str] | None = None,  # noqa: ARG001 (parity with other lockfile parsers)
    dev_root_names: set[str] | None = None,  # noqa: ARG001
    include_dev: bool = True,
) -> list[Dependency]:
    """Parse a single ``gradle.lockfile`` into ``Dependency`` entries.

    Returns deduped deps (one entry per ``groupId:artifactId@version``
    combination). Group is derived directly from the classpath suffix list
    — see module docstring.

    The ``prod_root_names`` / ``dev_root_names`` arguments are accepted for
    signature parity with the other ecosystems' lockfile parsers (which
    use them for reachability-based attribution). Gradle lockfiles carry
    no edges, so attribution is direct from the classpath suffix; these
    parameters are unused here. ``include_dev`` is honored: when False,
    pure-DEV deps are dropped from the output.
    """
    lines = _read_lines(path)
    dev = _dev_classpaths(lines)
    seen: dict[tuple[str, str], DependencyGroup] = {}
    entries = 0
    for coord, classpaths in lines:
        # Gradle records empty classpaths as ``empty=<classpath>`` — no dep.
        if coord == "empty":
            continue
        entries += 1
        parts = coord.split(":")
        if not classpaths or len(parts) != 3:
            # Malformed line (lockfile vandalism, lockfile from a future
            # Gradle version with a different schema, etc.). Skip without
            # crashing — same defensive posture as the other lockfile
            # parsers.
            continue
        group_id, artifact_id, version = parts
        name = f"{group_id}:{artifact_id}"
        # DEV when *every* classpath this dep appears in is one. Any
        # production classpath promotes the dep to shipped.
        group = DependencyGroup.DEV if classpaths <= dev else DependencyGroup.PROD
        key = (name, version)
        # If the same dep appears multiple times (e.g. once per subproject
        # in a multi-project lockfile), promote to PROD if any sighting is
        # PROD — same reachability-style "PROD wins" rule used elsewhere.
        if key in seen and seen[key] == DependencyGroup.PROD:
            continue
        seen[key] = group
    record_unread_entries(path, entries, len(seen))

    out: list[Dependency] = []
    for (name, version), group in seen.items():
        if group == DependencyGroup.DEV and not include_dev:
            continue
        out.append(
            Dependency(
                name=name,
                version_constraint=f"=={version}",
                ecosystem=Ecosystem.JAVA,
                group=group,
            )
        )
    return out
