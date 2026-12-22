"""Gemfile.lock parser (``gems.locked`` beside a ``gems.rb``).

Bundler's lockfile is a fully-static plain-text format with a well-defined
2/4/6-space indent contract that downstream dependency scanners all
parse identically. We mirror that grammar.

Top-level shape::

    GIT
      remote: <url>
      revision: <sha>
      specs:
        <name> (<version>)
          <child> (<constraint>)

    GEM
      remote: <url>
      specs:
        <name> (<version>[-<platform>])
          <child> (<constraint>)

    PATH
      remote: <relative-path>
      specs:
        <name> (<version>)

    DEPENDENCIES
      <name>[!]
      <name> (<constraint>)[!]

    PLATFORMS
      <platform>

    RUBY VERSION
    BUNDLED WITH
    CHECKSUMS

The ``!`` suffix on a DEPENDENCIES line means "pinned to a non-rubygems
source" (GIT/PATH); the resolved spec lives in its corresponding source
section. Platform-suffixed versions (``nokogiri (1.16.0-x86_64-linux)``)
canonicalize to the base version.

A GIT or PLUGIN SOURCE spec, and a PATH spec that the scan does not read,
is not a rubygems.org gem: it is emitted with an ``origin`` (``remote`` plus
``revision`` for GIT, the path for PATH) and is never looked up. A PATH spec
that the scan reads is the project's own code: it gets no row, and what
it requires is required by the project itself.

Group attribution is the load-bearing reason for the ``dev_direct_names``
parameter. ``Gemfile.lock`` carries no dev/prod marker; the Gemfile-discovered
dev-name set is used as the DEV-root for reverse-BFS through the edge graph.
A dep reachable from any PROD root becomes PROD; otherwise from a DEV root
becomes DEV; otherwise (orphan) PROD by conservative default — matches the
posture used elsewhere for orphan attribution. DEPENDENCIES names the gems
that the Gemfile declares, in no group: one that was not read from the Gemfile
is a direct dep, and PROD.

A name that the lockfile holds at two versions (one for each platform) or
from two sources has a row for each.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from licenseal._graph import compute_direct_ancestors
from licenseal.discovery._origin import UNRECORDED, git_origin, path_origin, url_origin
from licenseal.discovery._read import decode_lockfile_text, record_unread_entries
from licenseal.discovery._walk import walk_project_files_matching
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a gem name in the name sets and graphs below. Gem names are compared
# as written: two that differ only in case are two gems.
_key = Ecosystem.RUBY.identity

# Bundler's lockfile, and its name beside a ``gems.rb``.
LOCKFILE_NAMES = ("Gemfile.lock", "gems.locked")

# RubyGems platform suffixes we recognize on lockfile spec lines. The
# Bundler regex strips ``-platform`` from ``version-platform`` so a spec
# like ``nokogiri (1.16.0-x86_64-linux)`` becomes name=nokogiri,
# version=1.16.0, platform=x86_64-linux. We discard the platform.
# A version segment cannot contain ``-`` per RubyGems version grammar,
# so the first ``-`` (if present) introduces the platform.


def find_gemfile_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every Gemfile.lock and gems.locked in the project tree.

    Monorepos sometimes ship multiple lockfiles (per-app Gemfile.lock plus
    the root one); walk the full tree.
    """
    return walk_project_files_matching(
        project_path,
        LOCKFILE_NAMES.__contains__,
        exclude_paths=exclude_paths,
    )


def _split_version_and_platform(token: str) -> tuple[str, str]:
    """Split ``1.16.0-x86_64-linux`` → (``1.16.0``, ``x86_64-linux``).

    A RubyGems version segment is ``[0-9]+(?:\\.[0-9]+)*(?:\\.?[a-z0-9]+)*``
    plus optional pre-release tags. The first ``-`` that separates the
    version from a platform suffix is the boundary. If there's no ``-``,
    the token is the version with empty platform.
    """
    if "-" not in token:
        return token, ""
    head, _, tail = token.partition("-")
    return head, tail


def _is_section_header(line: str) -> bool:
    """A section header starts at column 0, is all-uppercase / spaces."""
    if not line or line[0] in " \t":
        return False
    stripped = line.rstrip()
    return stripped == stripped.upper() and bool(stripped)


def _indent_level(line: str) -> int:
    """Return leading-space count of ``line``."""
    n = 0
    for ch in line:
        if ch == " ":
            n += 1
        else:
            break
    return n


def _section_origin(
    section: str, options: dict[str, str], lock_dir: Path, scan_root: Path
) -> str | None:
    """Origin of the specs of one source section; ``None`` for the project's own code.

    ``options`` holds the section's ``key: value`` lines (``remote``,
    ``revision``, ...). GEM specs are registry gems and have no origin.
    """
    if section == "GEM":
        return ""
    remote = options.get("remote", "")
    if not remote:
        return UNRECORDED
    if section == "GIT" or "revision" in options:
        return git_origin(remote, options.get("revision", ""))
    if section == "PATH" or "://" not in remote:
        return path_origin(remote, lock_dir, scan_root)
    return url_origin(remote)


@dataclass
class _Lock:
    """What the lines of a lockfile hold."""

    # The specs: (name, version, origin), each once. The origin is empty for
    # a registry gem and None for a PATH spec of this project.
    specs: dict[tuple[str, str, str | None], None] = field(default_factory=dict)
    # Name key -> set of child name keys.
    edges: dict[str, set[str]] = field(default_factory=dict)
    # Name keys of the gems under DEPENDENCIES.
    listed: set[str] = field(default_factory=set)

    @property
    def own(self) -> set[str]:
        """Name keys of the project's own gems."""
        return {_key(name) for name, _version, origin in self.specs if origin is None}


def _read_lock(path: Path, scan_root: Path) -> _Lock:
    """Read the lines of a lockfile; one that cannot be used holds nothing."""
    lock = _Lock()
    text = decode_lockfile_text(path)
    if text is None:
        return lock

    section: str = ""
    options: dict[str, str] = {}
    in_specs = False
    current_spec: str | None = None  # name key of the most recent 4-space spec
    # Lines where the lockfile names a gem: inside a ``specs:`` block, or
    # under DEPENDENCIES. A lockfile that has some and yields no spec was
    # not read.
    entries = 0

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line:
            in_specs = False
            current_spec = None
            continue

        if _is_section_header(line):
            section = line.strip()
            options = {}
            in_specs = False
            current_spec = None
            continue

        if section in ("GEM", "GIT", "PATH", "PLUGIN SOURCE"):
            stripped = line.strip()
            if stripped == "specs:":
                in_specs = True
                current_spec = None
                continue
            if not in_specs:
                # Source-options lines (``remote:``, ``revision:``, ...).
                key, _, value = stripped.partition(":")
                options[key.strip()] = value.strip()
                continue
            entries += 1
            indent = _indent_level(line)
            content = stripped
            if indent == 4:
                # ``<name> (<version>[-<platform>])`` — a top-level spec
                # node in this source section.
                name, version = _parse_spec_line(content)
                if not name:
                    continue
                origin = _section_origin(section, options, path.parent, scan_root)
                lock.specs[name, version, origin] = None
                current_spec = _key(name)
                lock.edges.setdefault(current_spec, set())
            elif indent == 6 and current_spec is not None:
                # ``<child> (<constraint>)`` — edge from current_spec.
                child_name = _parse_dep_line(content)
                # pragma: no branch - 6-space lines always carry a name
                if child_name:  # pragma: no branch
                    lock.edges[current_spec].add(_key(child_name))
            continue

        # ``DEPENDENCIES`` section: each line is ``name`` or
        # ``name (constraint)``, optional trailing ``!``.
        if section == "DEPENDENCIES":
            entries += 1
            lock.listed.add(_key(_parse_dep_line(line)))

        # Other sections (PLATFORMS / RUBY VERSION / BUNDLED WITH / CHECKSUMS)
        # are informational — no per-line action needed.

    record_unread_entries(path, entries, len(lock.specs))
    return lock


def locked_own_gems(path: Path, scan_root: Path) -> set[str]:
    """Identity keys of the project's own gems that a lockfile holds, with what they require."""
    return _read_lock(path, scan_root).own


def parse_gemfile_lock(
    path: Path,
    *,
    direct_names: set[str],
    dev_direct_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse ``Gemfile.lock`` into a list of Dependencies.

    ``direct_names`` is the set of gem names (identity keys) declared at the
    top level of any Gemfile in the project. Used to mark entries as
    depth=0 vs depth=1 and as roots for direct-ancestor attribution. The
    lockfile's own DEPENDENCIES are added to it: a Gemfile is code, and can
    declare a gem in a form that is not read.

    ``dev_direct_names`` is the subset of ``direct_names``
    declared only in dev groups (``:development``, ``:test``). Used to
    attribute group via reverse-BFS through the edge graph.

    With ``include_dev=False``, DEV-attributed entries are filtered out
    (mirrors the PHP / Python posture).

    ``scan_root`` is the scanned directory, the lockfile's own directory when
    omitted. A PATH spec that the scan reads gets no row.
    """
    lock = _read_lock(path, scan_root or path.parent)
    specs, edges = lock.specs, lock.edges
    if not specs:
        return []

    # What the project's own gems require is in their gemspecs, which are code
    # and can declare it in a form that is not read. The lockfile lists it: it
    # is a production dependency of the project, whatever else needs it.
    own = lock.own
    own_requirements = {child for name in own for child in edges[name]}
    direct_names = direct_names | (lock.listed - own) | own_requirements
    dev_direct_names = dev_direct_names - own_requirements

    # Attribute group via reverse-BFS. PROD roots first (a dep reachable
    # from any PROD root is PROD); then DEV roots; remainder defaults to PROD.
    name_case = {_key(name): name for name, _version, _origin in specs}

    prod_root_names = direct_names - dev_direct_names
    dev_root_names = dev_direct_names & direct_names

    prod_reachable = _reachable(edges, prod_root_names)
    dev_reachable = _reachable(edges, dev_root_names) - prod_reachable

    # Ancestor attribution: BFS from each direct root through edges.
    # Every root with a row in the report: without the dev dependencies, none
    # that only they need.
    reported_roots = direct_names if include_dev else direct_names - dev_reachable
    roots_for_attribution = {n: name_case[n] for n in reported_roots if n in name_case}
    ancestors = compute_direct_ancestors(edges, roots_for_attribution)

    out: list[Dependency] = []
    for orig_name, version, origin in specs:
        if origin is None:
            continue
        normalized = _key(orig_name)
        is_direct = normalized in direct_names
        if normalized in dev_reachable:
            group = DependencyGroup.DEV
        elif normalized in prod_reachable:
            group = DependencyGroup.PROD
        elif is_direct:  # pragma: no cover - direct deps are always reachable from their own root
            # Defensive fallback for a hypothetical direct dep that wasn't
            # placed in either reachable set. By construction every direct
            # name is in exactly one of prod_root_names or dev_root_names,
            # and `_reachable` includes the roots themselves, so this
            # branch is unreachable in practice.
            group = DependencyGroup.DEV if normalized in dev_root_names else DependencyGroup.PROD
        else:
            # Orphan transitive (no path from any root). Default to PROD —
            # conservative; matches Go's posture for proxy-fetch failures.
            group = DependencyGroup.PROD

        if group == DependencyGroup.DEV and not include_dev:
            continue

        version_constraint = f"=={version}" if version else ""
        dep = Dependency(
            name=orig_name,
            version_constraint=version_constraint,
            ecosystem=Ecosystem.RUBY,
            group=group,
            depth=0 if is_direct else 1,
            direct_ancestors=() if is_direct else ancestors.get(normalized, ()),
            origin=origin,
        )
        out.append(dep)
    return out


def _parse_spec_line(content: str) -> tuple[str, str]:
    """Parse a 4-space-indent spec line ``<name> (<version>[-<platform>])``.

    Returns ``("", "")`` on malformed input. Defensive against malformed
    Bundler output — real lockfiles always carry a name and parenthesized
    version on spec lines.
    """
    body = content.rstrip("!").rstrip()
    if not body:
        return "", ""
    if "(" not in body or ")" not in body:
        return body.strip(), ""
    name_part, _, rest = body.partition("(")
    version_part, _, _ = rest.partition(")")
    version, _platform = _split_version_and_platform(version_part.strip())
    return name_part.strip(), version


def _parse_dep_line(content: str) -> str:
    """Parse a 6-space-indent dep line ``<child> (<constraint>)``.

    Only the name is load-bearing for the edge graph; the constraint is
    discarded (the child's resolved version lives where it appears as its
    own 4-space spec). Defensive against missing parens / empty body.
    """
    body = content.strip().rstrip("!").rstrip()
    if not body:
        return ""
    if "(" not in body:
        return body
    name_part, _, _ = body.partition("(")
    return name_part.strip()


def _reachable(edges: dict[str, set[str]], roots: set[str]) -> set[str]:
    """Return every node reachable from any node in ``roots`` (BFS)."""
    if not roots:
        return set()
    reachable: set[str] = set(roots)
    front: set[str] = set(roots)
    while front:
        new_front: set[str] = set()
        for node in front:
            for child in edges.get(node, ()):
                if child in reachable:
                    continue
                reachable.add(child)
                new_front.add(child)
        front = new_front
    return reachable
