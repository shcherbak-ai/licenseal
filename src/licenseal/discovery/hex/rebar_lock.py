"""rebar.lock parser (Erlang / rebar3).

``rebar.lock`` is an Erlang-terms file. Unlike Elixir's ``mix.lock`` it carries
a per-entry **depth level** but **no parent→child edges**, so a transitive
names no direct ancestors (the Pipfile.lock shape):

    {"1.2.0",
    [{<<"cowlib">>,{pkg,<<"cowlib">>,<<"2.12.1">>},0},
     {<<"telemetry">>,{pkg,<<"telemetry">>,<<"1.2.1">>},1}]}.
    [{pkg_hash,[{<<"cowlib">>,<<"...">>}]},{pkg_hash_ext,[...]}].

The first term holds the entries, in the oldest format without a version
around them; any term after it holds hashes. Each entry is
``{<<"name">>, <source>, Level}``, with the dependency level as an integer
(0 = direct, ≥1 = transitive). ``{pkg, …}`` sources are registry-backed. Any
other source is emitted with an ``origin`` and is never
looked up: a source-control one (``{git, …}``, ``{git_subdir, …}``,
``{hg, …}``) with the repository URL plus the locked ``{ref, …}``, and
``{path, …}`` with the path. A path that the scan reads is the project's own
code and gets no row.

Every entry is PROD: rebar3 locks the dependencies of the default profile
only, so a dependency of the ``test`` profile is here when a production one
needs it too.
"""

from __future__ import annotations

import re
from pathlib import Path

from licenseal.discovery._read import (
    check_lockfile_version,
    decode_lockfile_text,
    record_parse_failure,
    record_unread_entries,
)
from licenseal.discovery._tokens import Code
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.hex._erlang import (
    read_atom,
    read_terms,
    read_text,
    source_origin,
    tuple_parts,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# The major format versions the parser was written for.
_KNOWN_VERSIONS = frozenset({1})

# A dependency level: ASCII digits only, and few of them. ``str.isdigit`` also
# accepts characters ``int()`` rejects, and ``int()`` refuses very long digit
# strings.
_LEVEL_RE = re.compile(r"[0-9]{1,9}")

# What a gap names when the lockfile is read and an entry of it is not.
_UNREAD_ENTRY = "an entry in a form that rebar3 does not write"


def find_rebar_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every ``rebar.lock`` in the project tree."""
    return walk_project_files(project_path, "rebar.lock", exclude_paths=exclude_paths)


def _parse_lock_entry(
    code: Code, start: int, end: int, lock_dir: Path, scan_root: Path
) -> tuple[str, str, int, str | None] | None:
    """The entry that ``tokens[start:end]`` is → (name, version, level, origin).

    ``None`` unless it is ``{<<"name">>, <source>, Level}``, with a name and a
    version in a ``{pkg, …}`` source. The origin is empty for such a source
    and ``None`` for a ``{path, …}`` source that the scan reads.
    """
    parts = tuple_parts(code, start, end)
    name = read_text(code, *parts[0]) if len(parts) == 3 else ""
    if not name:
        return None
    level = code.tokens[slice(*parts[2])]
    if len(level) != 1 or not _LEVEL_RE.fullmatch(level[0].text):
        return None
    source = tuple_parts(code, *parts[1])
    if source and read_atom(code, *source[0]) == "pkg":
        # {pkg, <<"hexname">>, <<"version">>[, <<"hash">>]}
        name, version = (read_text(code, *source[at]) if len(source) > at else "" for at in (1, 2))
        return (name, version, int(level[0].text), "") if name and version else None
    # {git, ...} / other → not a hex.pm package, keyed by the entry name.
    return name, "", int(level[0].text), source_origin(code, *parts[1], lock_dir, scan_root)


def parse_rebar_lock(path: Path, *, scan_root: Path | None = None) -> list[Dependency]:
    """Parse ``rebar.lock`` into Dependencies, all PROD and without ``direct_ancestors``.

    ``scan_root`` is the scanned directory, the lockfile's own directory when
    omitted. A ``{path, …}`` entry that the scan reads gets no row.
    """
    text = decode_lockfile_text(path)
    terms = read_terms(text) if text is not None else []
    if not terms:
        return []
    scan_root = scan_root or path.parent

    code = terms[0]
    locked = 0, len(code.tokens)
    versioned = tuple_parts(code, *locked)
    if len(versioned) == 2:
        locked = versioned[1]
    whole = all(term.ended and term.paired for term in terms)
    if not (whole and code.enclosed(*locked, "[")):
        record_parse_failure(path, "Erlang")
        return []
    if versioned:
        check_lockfile_version(path, read_text(code, *versioned[0]), _KNOWN_VERSIONS)

    entries = code.split(locked[0] + 1, locked[1] - 1)
    parsed = [_parse_lock_entry(code, *entry, path.parent, scan_root) for entry in entries]
    read = [entry for entry in parsed if entry is not None]
    record_unread_entries(path, len(entries), len(read), _UNREAD_ENTRY)
    return [
        Dependency(
            name=name,
            version_constraint=f"=={version}" if version else "",
            ecosystem=Ecosystem.HEX,
            group=DependencyGroup.PROD,
            depth=0 if level == 0 else 1,
            origin=origin,
        )
        for name, version, level, origin in read
        if origin is not None
    ]
