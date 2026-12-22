"""mix.lock parser.

Elixir's ``mix.lock`` is a static Elixir map literal — licenseal never executes
it (same rule that applies to every scan target). ``mix deps.get`` writes an
entry for each dependency::

    %{
      "phoenix": {:hex, :phoenix, "1.7.10", "innerhash", [:mix],
                  [{:plug, "~> 1.14", [...]}, ...], "hexpm", "outerhash"},
      "my_fork": {:git, "https://github.com/me/dep.git", "commitsha", [branch: "main"]},
    }

Mix writes one entry per line today, and wrote the first one on the line of the
``%{`` before; it reads the map whatever its layout, and so does the parser.

A ``:hex`` tuple is a registry dep; its version is the third element and its
child-dependency edges are the list of ``{:child, "req", [opts]}`` tuples.
Any other tuple (``:git``, ``:path``, another SCM) is not a hex.pm package: it
is emitted with an ``origin`` (the repository URL plus the locked commit for
``:git``) and is never looked up. A ``:path`` that the scan reads is
the project's own code and gets no row.

``mix.lock`` carries no license and no dev/prod env — both live in ``mix.exs``.
So group attribution mirrors the Bundler model: the Mix-discovered dev-name set
is the DEV-root for reverse-BFS propagation through the lock's edge graph (a dep
reachable from any PROD root is PROD; otherwise from a DEV root is DEV;
otherwise — an orphan — PROD by conservative default, with what it requires).

Mix locks what a git dependency requires without saying that it does: only a
``:hex`` tuple has a list of requirements. While production needs a package
whose requirements are not listed, any other can be one of them and is PROD,
but for what the ``mix.exs`` beside the lockfile declares for ``:dev`` and
``:test`` only. Mix locks nothing while another dependency requires one of
those without the restriction.

A name that the map holds twice, as an unfinished merge leaves it, has a row for
each version and source.
"""

from __future__ import annotations

from collections.abc import Set
from pathlib import Path
from typing import NamedTuple

from licenseal._graph import compute_direct_ancestors, production_nodes
from licenseal.discovery._origin import UNRECORDED, git_origin, path_origin
from licenseal.discovery._read import (
    decode_lockfile_text,
    record_parse_failure,
    record_unread_entries,
)
from licenseal.discovery._tokens import Code, Kind, Range
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.hex._elixir import read_elixir

# An atom, a string, and a tuple have the same tokens in the two languages.
from licenseal.discovery.hex._erlang import read_atom, read_text, tuple_parts
from licenseal.discovery.hex.mix_exs import own_dev_names
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.HEX.identity

# What a gap names when the map is read and an entry of it is not.
_UNREAD_ENTRY = "an entry in a form that Mix does not write"


class _Locked(NamedTuple):
    """What the tuple of an entry says of its package.

    ``hex_name`` is the name of the package on hex.pm, which differs from the
    lock key when the dep was renamed via ``hex:`` in ``mix.exs``. Only a
    ``:hex`` entry has one, with a version and an empty origin. The origin is
    ``None`` for a path that the scan reads. ``children`` is ``None`` for an
    entry that does not list what its package requires.
    """

    hex_name: str
    version: str
    origin: str | None
    children: tuple[str, ...] | None = None


def find_mix_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every ``mix.lock`` in the project tree (umbrella roots ship one)."""
    return walk_project_files(project_path, "mix.lock", exclude_paths=exclude_paths)


def _map_entries(path: Path, code: Code) -> list[Range]:
    """The entries of the map that a ``mix.lock`` is.

    A file that holds anything else, or whose map is cut off, is a gap. One
    without any code is an empty map.
    """
    start, end = code.trimmed(0, len(code.tokens))
    if start == end:
        return []
    if not (code.ended and code.paired and code.enclosed(start, end, "%{")):
        record_parse_failure(path, "Elixir")
        return []
    return code.split(start + 1, end - 1)


def _key_and_value(code: Code, start: int, end: int) -> tuple[str, Range]:
    """The name an entry is for, empty when it has none that can be read, and its value.

    ``"name": value``, which Mix writes, and ``"name" => value`` alike.
    """
    key = code.tokens[start]
    if key.kind is Kind.LABEL:
        value = start + 1, end
    elif key.kind in (Kind.STRING, Kind.SYMBOL) and code.text(start + 1) == "=>":
        value = start + 2, end
    else:
        return "", (start, end)
    return key.text if key.readable else "", value


def _children(code: Code, parts: list[Range]) -> tuple[str, ...] | None:
    """The names in the ``{:child, "req", [opts]}`` tuples of the lists among ``parts``.

    A ``:hex`` tuple holds a list of build tools before it (``[:mix]``), whose
    elements are not tuples. ``None`` when that is its only list, or it has
    none, as Hex wrote its first lockfiles.
    """
    lists = [(start, end) for start, end in parts if code.enclosed(start, end, "[")]
    if len(lists) < 2:
        return None
    children = (
        tuple_parts(code, *element)
        for start, end in lists
        for element in code.split(start + 1, end - 1)
    )
    names = (read_atom(code, *child[0]) for child in children if child)
    return tuple(name for name in names if name)


def _read_tuple(code: Code, value: Range, lock_dir: Path, scan_root: Path) -> _Locked | None:
    """Read the tuple of an entry, ``None`` for a value that is none Mix writes.

    ``{:hex, :name, "version", …}`` is a registry dep. In any other tuple the
    first atom names what fetched the dep: ``{:git, "url", "commit", …}`` is
    the repository and the locked commit, ``{:path, "dir", …}`` the path, and
    another SCM is read as ``:git`` is, under its own name. A tuple without a
    string for its location has an unrecorded source.
    """
    parts = tuple_parts(code, *value)
    scm = read_atom(code, *parts[0]) if parts else ""
    if scm == "hex":
        name = read_atom(code, *parts[1]) if len(parts) > 1 else ""
        version = read_text(code, *parts[2]) if len(parts) > 2 else ""
        return _Locked(name, version, "", _children(code, parts[3:])) if name and version else None
    if not scm:
        return None
    location = read_text(code, *parts[1]) if len(parts) > 1 else ""
    if not location:
        return _Locked("", "", UNRECORDED)
    if scm == "path":
        return _Locked("", "", path_origin(location, lock_dir, scan_root))
    revision = read_text(code, *parts[2]) if len(parts) > 2 else ""
    # The one string of an SCM that is not known need not be a location.
    if scm != "git" and not revision:
        return None
    return _Locked("", "", git_origin(location, revision, vcs=scm))


def parse_mix_lock(
    path: Path,
    *,
    direct_names: set[str],
    dev_direct_names: set[str],
    unlocated: Set[str] = frozenset(),
    on_a_path: bool = False,
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse ``mix.lock`` into Dependencies with edge-aware group attribution.

    ``direct_names`` is the lowercased set of dep names declared at the top
    level of any ``mix.exs`` in the project; ``dev_direct_names`` is the subset
    declared only in ``:dev`` / ``:test`` (``only:``) envs. Both feed the
    reverse-BFS that attributes group + direct ancestors per package. With
    ``include_dev=False`` the DEV-attributed entries are filtered out.
    ``unlocated`` names the production dependencies whose source could not be
    read. One without an entry is on a path, for which Mix writes none;
    ``on_a_path`` says that production has one that is.

    ``scan_root`` is the scanned directory, the lockfile's own directory when
    omitted. A ``:path`` entry that the scan reads gets no row.
    """
    text = decode_lockfile_text(path)
    if text is None:
        return []
    scan_root = scan_root or path.parent

    # The entries: (orig_name, registry_name, version, origin), each once. The
    # origin is empty for a hex.pm package and None for a path entry of this
    # project.
    specs: dict[tuple[str, str, str, str | None], None] = {}
    edges: dict[str, set[str]] = {}
    # The packages whose requirements the lockfile does not list. Those of a
    # path that the scan reads are in its own mix.exs.
    unlisted: set[str] = set()
    code = read_elixir(text)
    entries = _map_entries(path, code)
    read = 0
    for entry in entries:
        name, value = _key_and_value(code, *entry)
        locked = _read_tuple(code, value, path.parent, scan_root) if name else None
        if locked is None:
            continue
        read += 1
        normalized = _key(name)
        # The graph + display stay keyed on the lock key (the app name) — edges
        # and the mix.exs direct/dev root sets all reference it, and
        # `_walk_uncovered` covers it — while a renamed dep carries the hex name
        # as `registry_name` so license resolution targets the right package.
        # Empty when not renamed.
        reg_name = locked.hex_name if _key(locked.hex_name) != normalized else ""
        specs[name, reg_name, locked.version, locked.origin] = None
        edges.setdefault(normalized, set()).update(map(_key, locked.children or ()))
        if locked.children is None and locked.origin is not None:
            unlisted.add(normalized)

    record_unread_entries(path, len(entries), read, _UNREAD_ENTRY)
    if not specs:
        return []

    name_case = {_key(name): name for name, _reg, _version, _origin in specs}
    production = production_nodes(
        edges, name_case, direct_names - dev_direct_names, dev_direct_names
    )
    if on_a_path or production & unlisted or unlocated - name_case.keys():
        dev_names = dev_direct_names & own_dev_names(path.with_name("mix.exs"), scan_root)
        production |= name_case.keys() - dev_names

    # Every root with a row in the report: without the dev dependencies, none
    # that only they need.
    reported_roots = direct_names if include_dev else direct_names & production
    roots_for_attribution = {n: name_case[n] for n in reported_roots if n in name_case}
    ancestors = compute_direct_ancestors(edges, roots_for_attribution)

    out: list[Dependency] = []
    for orig_name, reg_name, version, origin in specs:
        if origin is None:
            continue
        normalized = _key(orig_name)
        is_direct = normalized in direct_names
        group = DependencyGroup.PROD if normalized in production else DependencyGroup.DEV
        if group == DependencyGroup.DEV and not include_dev:
            continue

        out.append(
            Dependency(
                name=orig_name,
                version_constraint=f"=={version}" if version else "",
                ecosystem=Ecosystem.HEX,
                group=group,
                depth=0 if is_direct else 1,
                direct_ancestors=ancestors.get(normalized, ()),
                origin=origin,
                registry_name=reg_name,
            )
        )
    return out
