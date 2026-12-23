"""Parse NuGet lockfiles (``packages.lock.json`` and ``project.assets.json``).

NuGet's resolved-graph lockfiles come in two shapes, both produced by
``dotnet restore``:

* **``packages.lock.json``** — committed lockfile, opt-in via
  ``<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>``
  in the ``.csproj`` (NuGet 4.9+). Modern projects opt in for
  reproducible builds.
* **``project.assets.json``** — always emitted into the project's
  ``obj/`` directory after a successful restore. Typically gitignored
  but present in container scans (Dockerfiles often run
  ``dotnet restore`` before the COPY-into-runtime stage).

Both files have the resolved graph keyed by **target framework moniker
(TFM)**. A single project can target multiple TFMs simultaneously
(``net8.0``, ``net8.0-windows``, ``netstandard2.0``); each TFM gets its
own resolved subgraph because conditional ``<PackageReference
Condition="..." />`` entries and platform-specific transitives differ.

This parser **unions across all TFMs** (per the locked-in plan
decision): every package that appears in ANY TFM's resolved graph is
surfaced. The conservative posture is correct for license-scanning —
a GPL'd Windows-only library on a project that also targets Android
still matters for license-compliance even if Android builds skip it.

Both formats carry each package's ``dependencies`` map. That is the edge
graph :func:`parse_nuget_lockfile` runs ``_graph.compute_direct_ancestors``
over for reachability-based group and ancestor attribution.

Group attribution:

* The lockfile itself does NOT carry dev/prod metadata — that lives in
  the source ``.csproj``. The transitive walker passes in the names of the
  PROD and DEV direct dependencies discovery found, and those are the
  roots. A lockfile's own ``type: "Direct"`` marker is parsed but adds no
  roots.
* A package reachable from a PROD root is PROD. That includes a DEV root
  (``PrivateAssets="all"``) that a production package also depends on. A
  package reachable only from DEV roots is DEV. A package reachable from
  no root is PROD with no ancestors.
* A referenced project (``type: "project"``) is not a package, so its entry
  is no dependency. What it requires is reached through it all the same. A
  lockfile can name a project by its package ID, where discovery names it by
  its file; what such a project requires is PROD too. One of the scanned tree
  is no dependency, and its own manifest says what it requires for
  development.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from licenseal._graph import compute_direct_ancestors, production_nodes, reachable
from licenseal.discovery._read import (
    load_json,
    record_unexpected_type,
    record_unread_entries,
    root_table,
    typed_field,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.DOTNET.identity

_PACKAGES_LOCK = "packages.lock.json"
_PROJECT_ASSETS = "project.assets.json"
_DEPENDENCIES_ENTRY = 'an entry of "dependencies"'
_TARGETS_ENTRY = 'an entry of "targets"'


@dataclass
class _LockEntry:
    """One resolved entry from a NuGet lockfile: a package, or a referenced project.

    ``edges`` carries the names of this package's direct dependencies
    (lowercased, per NuGet case-insensitivity). Empty for direct-from-
    project entries that have no further outbound deps.
    """

    name: str
    version: str
    is_direct: bool
    edges: tuple[str, ...] = field(default_factory=tuple)
    is_project: bool = False


def find_nuget_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every ``packages.lock.json`` and ``project.assets.json`` under ``project_path``.

    Both filenames are returned in walk order. Callers may filter for
    one shape or the other when the difference matters; both formats
    carry the same kind of resolved-graph information at the
    representation this module exposes.
    """
    out: list[Path] = []
    out.extend(walk_project_files(project_path, _PACKAGES_LOCK, exclude_paths=exclude_paths))
    out.extend(walk_project_files(project_path, _PROJECT_ASSETS, exclude_paths=exclude_paths))
    return out


def _framework_entries(
    path: Path, data: dict[str, Any], section: str, entry_of: str
) -> Iterator[tuple[str, dict[str, Any], str, tuple[str, ...]]]:
    """Each entry of ``section``, which holds a table of them per target framework.

    With its key come its ``type`` in lower case and the keys of the packages
    it depends on. A value of the wrong type is recorded and read as absent.
    """
    frameworks = typed_field(path, data, section, dict, f'"{section}"') or {}
    for framework in frameworks:
        for key, entry in (typed_field(path, frameworks, framework, dict, entry_of) or {}).items():
            if not isinstance(entry, dict):
                record_unexpected_type(path, entry_of)
                continue
            kind = (typed_field(path, entry, "type", str, entry_of) or "").strip().lower()
            # Only the names: the version of each is in its own entry.
            required = typed_field(path, entry, "dependencies", dict, entry_of) or {}
            yield key, entry, kind, tuple(map(_key, required))


def parse_packages_lock_json(path: Path, data: dict[str, Any]) -> list[_LockEntry]:
    """Read the content of one ``packages.lock.json`` into a list of :class:`_LockEntry`.

    Format:

    .. code-block:: json

        {
          "version": 1,
          "dependencies": {
            "net8.0": {
              "Newtonsoft.Json": {
                "type": "Direct",
                "requested": "[13.0.1, )",
                "resolved": "13.0.1",
                "contentHash": "...",
                "dependencies": {}
              },
              "System.Text.Json": {
                "type": "Transitive",
                "resolved": "8.0.0",
                "dependencies": {
                  "System.Memory": "4.5.5"
                }
              }
            },
            "net8.0-windows": { ... }
          }
        }

    The outer ``dependencies`` object's keys are TFMs; each inner value
    is a ``{package_name → entry}`` map. We union across all TFMs and
    dedupe on ``(name_lower, version)``: if the same package@version
    appears in multiple TFMs (the common case for cross-platform deps),
    one entry covers them all, carrying the edges of every TFM.
    """
    entries: dict[tuple[str, str], _LockEntry] = {}
    listed = 0
    for name, entry, kind, edges in _framework_entries(
        path, data, "dependencies", _DEPENDENCIES_ENTRY
    ):
        listed += 1
        version = (typed_field(path, entry, "resolved", str, _DEPENDENCIES_ENTRY) or "").strip()
        is_project = kind == "project"
        if version or is_project:
            is_direct = kind in ("direct", "directreference")
            _add_entry(entries, _LockEntry(name, version, is_direct, edges, is_project))
    record_unread_entries(path, listed, len(entries))
    return list(entries.values())


def _add_entry(entries: dict[tuple[str, str], _LockEntry], entry: _LockEntry) -> None:
    """Record ``entry``, merging it into an earlier sighting of the same package@version.

    A package resolved under several target frameworks can depend on
    different packages in each, so the edges are unioned (and the entry is
    direct if any sighting is). Keeping only the first sighting would leave
    the other frameworks' children with no inbound edge.
    """
    key = (_key(entry.name), entry.version)
    seen = entries.get(key)
    if seen is None:
        entries[key] = entry
        return
    seen.is_direct = seen.is_direct or entry.is_direct
    seen.edges = tuple(dict.fromkeys((*seen.edges, *entry.edges)))


def parse_project_assets_json(path: Path, data: dict[str, Any]) -> list[_LockEntry]:
    """Read the content of one ``project.assets.json`` into a list of :class:`_LockEntry`.

    Format (simplified):

    .. code-block:: json

        {
          "version": 3,
          "targets": {
            "net8.0": {
              "Newtonsoft.Json/13.0.1": {
                "type": "package",
                "dependencies": {}
              },
              "System.Text.Json/8.0.0": {
                "type": "package",
                "dependencies": { "System.Memory": "4.5.5" }
              }
            }
          },
          "project": {
            "frameworks": {
              "net8.0": {
                "dependencies": {
                  "Newtonsoft.Json": { "version": "[13.0.1, )" }
                }
              }
            }
          }
        }

    The ``targets.{tfm}`` map keys are ``"PackageName/Version"`` strings;
    we split on ``/`` to get the parts. ``project.frameworks.{tfm}.dependencies``
    lists the direct deps (no version-pinning info there beyond range
    constraints; the resolved version lives in ``targets``).

    Same TFM-union + ``(name_lower, version)`` dedup as
    ``packages.lock.json``.
    """
    direct_names = _collect_assets_direct_names(data)
    entries: dict[tuple[str, str], _LockEntry] = {}
    listed = 0
    for coord, _, kind, edges in _framework_entries(path, data, "targets", _TARGETS_ENTRY):
        if kind not in ("", "package", "project"):
            continue
        listed += 1
        name, _, version = coord.partition("/")
        if name and version:
            is_direct = _key(name) in direct_names
            _add_entry(entries, _LockEntry(name, version, is_direct, edges, kind == "project"))
    record_unread_entries(path, listed, len(entries))
    return list(entries.values())


def _collect_assets_direct_names(data: dict) -> set[str]:
    """Return the union of direct-dep names declared across all framework sections."""
    project = data.get("project")
    if not isinstance(project, dict):
        return set()
    frameworks = project.get("frameworks")
    if not isinstance(frameworks, dict):
        return set()
    names: set[str] = set()
    for fw_value in frameworks.values():
        if not isinstance(fw_value, dict):
            continue
        deps = fw_value.get("dependencies")
        if not isinstance(deps, dict):
            continue
        names.update(_key(name) for name in deps)
    return names


def parse_nuget_lockfile(
    path: Path,
    *,
    prod_root_names: set[str],
    dev_root_names: set[str],
    include_dev: bool,
    own_projects: Collection[str] = frozenset(),
) -> list[Dependency]:
    """Parse one NuGet lockfile into dependencies with group + ancestor attribution.

    ``prod_root_names`` / ``dev_root_names`` are the lowercased names of the
    direct dependencies discovery found across the whole scan, and
    ``own_projects`` those of the projects in the scanned tree. The
    lockfile's edges decide every package's group by reachability:

    * a PROD root, or reachable from one → PROD. A DEV root that a PROD
      root reaches is PROD too: production wins.
    * otherwise a DEV root, or reachable from one → DEV, dropped when
      ``include_dev`` is false.
    * reachable from no root → PROD with no ancestors, the conservative
      default, and so is what it requires.

    A root is depth 0 and any other package depth 1. Each lists every other
    root in the report that reaches it. Edges are keyed by name, so they are
    unioned across the versions of a package the lockfile holds.

    A file that cannot be read yields nothing. That is an analysis gap, and so
    are a value of the wrong type and a file without one readable entry.
    """
    data = root_table(path, load_json(path))
    if data is None:
        return []
    is_lock = path.name == _PACKAGES_LOCK
    entries = (parse_packages_lock_json if is_lock else parse_project_assets_json)(path, data)

    name_case: dict[str, str] = {}
    edges: dict[str, set[str]] = {}
    for entry in entries:
        lower = _key(entry.name)
        name_case.setdefault(lower, entry.name)
        edges.setdefault(lower, set()).update(entry.edges)
    # A DEV root that a project of the scanned tree requires is what the
    # manifests say it is: one for a Debug build is in the lockfile as well. No
    # manifest was read of a project outside the tree, and what NuGet lists of
    # it is what it passes on: production, whatever the scanned project says of
    # the same package.
    own = {_key(entry.name) for entry in entries if entry.is_project}.intersection(own_projects)
    for project in own - reachable(edges, prod_root_names | dev_root_names):
        edges[project] -= dev_root_names
    production = production_nodes(edges, name_case, prod_root_names, dev_root_names)
    # Without the DEV dependencies, a DEV root is in the report only when
    # production needs it.
    reported_roots = prod_root_names | (
        dev_root_names if include_dev else dev_root_names & production
    )
    ancestors = compute_direct_ancestors(
        edges, {n: name_case[n] for n in reported_roots if n in name_case}
    )

    out: list[Dependency] = []
    for entry in entries:
        if entry.is_project:
            continue
        lower = _key(entry.name)
        is_root = lower in prod_root_names or lower in dev_root_names
        group = DependencyGroup.PROD if lower in production else DependencyGroup.DEV
        if group == DependencyGroup.DEV and not include_dev:
            continue

        out.append(
            Dependency(
                name=entry.name,
                version_constraint=entry.version,
                ecosystem=Ecosystem.DOTNET,
                group=group,
                depth=0 if is_root else 1,
                direct_ancestors=ancestors.get(lower, ()),
            )
        )
    return out
