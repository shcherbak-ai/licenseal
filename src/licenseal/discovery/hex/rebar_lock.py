"""rebar.lock parser (Erlang / rebar3).

``rebar.lock`` is an Erlang-terms file. Unlike Elixir's ``mix.lock`` it carries
a per-entry **depth level** but **no parent→child edges**, so attribution is
level/section-based (the Pipfile.lock shape), not edge-aware:

    {"1.2.0",
    [{<<"cowlib">>,{pkg,<<"cowlib">>,<<"2.12.1">>},0},
     {<<"meck">>,{pkg,<<"meck">>,<<"0.9.2">>},1}]}.
    [{pkg_hash,[{<<"cowlib">>,<<"...">>}]},{pkg_hash_ext,[...]}].

Each lock entry is ``{<<"name">>, <source>, Level}`` — a 3-tuple whose last
element is the integer dependency level (0 = direct, ≥1 = transitive). The
2-tuple ``{<<"name">>,<<"hash">>}`` entries in the trailing ``pkg_hash``
sections are distinguished by arity and skipped. ``{pkg, …}`` sources are
registry-backed. Any other source is emitted with an ``origin`` and is never
looked up: a source-control one (``{git, …}``, ``{git_subdir, …}``,
``{hg, …}``) with the repository URL plus the locked ``{ref, …}``, and
``{path, …}`` with the path. A path that the scan reads is the project's own
code and gets no row.

Group attribution: level-0 (direct) entries are PROD unless the name is in the
``rebar.config`` test/dev-profile set; level-≥1 transitives default to PROD with
no ancestors (no edge data — same conservative posture as Pipfile.lock).
"""

from __future__ import annotations

import re
from pathlib import Path

from licenseal.discovery._read import decode_text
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

# Key of a package name in the name sets and graphs below (see
# ``Ecosystem.identity``).
_key = Ecosystem.HEX.identity

# A dependency level: ASCII digits only, and few of them. ``str.isdigit`` also
# accepts characters ``int()`` rejects, and ``int()`` refuses very long digit
# strings.
_LEVEL_RE = re.compile(r"[0-9]{1,9}")


def find_rebar_lockfiles(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every ``rebar.lock`` in the project tree."""
    return walk_project_files(project_path, "rebar.lock", exclude_paths=exclude_paths)


def _parse_lock_entry(
    code: Code, start: int, lock_dir: Path, scan_root: Path
) -> tuple[str, str, int, str | None] | None:
    """The tuple that starts at ``start`` → (name, version, level, origin).

    ``None`` unless it is an entry, ``{<<"name">>, <source>, Level}``. The
    origin is empty for a ``{pkg, …}`` source and ``None`` for a
    ``{path, …}`` source that the scan reads.
    """
    parts = tuple_parts(code, start, code.closes[start] + 1)
    name = read_text(code, *parts[0]) if len(parts) == 3 else ""
    if not name:
        return None
    level = code.tokens[slice(*parts[2])]
    if len(level) != 1 or not _LEVEL_RE.fullmatch(level[0].text):
        return None
    source = tuple_parts(code, *parts[1])
    if source and read_atom(code, *source[0]) == "pkg":
        # {pkg, <<"hexname">>, <<"version">>[, <<"hash">>]}
        name = (read_text(code, *source[1]) if len(source) > 1 else "") or name
        version = read_text(code, *source[2]) if len(source) > 2 else ""
        return name, version, int(level[0].text), ""
    # {git, ...} / other → not a hex.pm package, keyed by the entry name.
    return name, "", int(level[0].text), source_origin(code, *parts[1], lock_dir, scan_root)


def parse_rebar_lock(
    path: Path,
    *,
    dev_direct_names: set[str],
    include_dev: bool,
    scan_root: Path | None = None,
) -> list[Dependency]:
    """Parse ``rebar.lock`` into Dependencies (level/section-based attribution).

    ``dev_direct_names`` is the lowercased set of names declared in a
    ``rebar.config`` test/dev profile; a level-0 entry in that set is DEV.
    Level-≥1 transitives are PROD (no edge data to attribute them otherwise),
    with empty ``direct_ancestors``.

    ``scan_root`` is the scanned directory, the lockfile's own directory when
    omitted. A ``{path, …}`` entry that the scan reads gets no row.
    """
    text = decode_text(path)
    if text is None:
        return []
    scan_root = scan_root or path.parent

    # A lock entry is a 3-tuple that ends in the integer level; the 2-tuple
    # ``{<<"name">>,<<"hash">>}`` hash entries are skipped by arity.
    entries = [
        _parse_lock_entry(code, at, path.parent, scan_root)
        for code in read_terms(text)
        for at in range(len(code.tokens))
        if code.text(at) == "{" and code.text(at + 1) == "<<"
    ]
    out: list[Dependency] = []
    for name, version, level, origin in filter(None, entries):
        if origin is None:
            continue
        is_direct = level == 0
        if is_direct and _key(name) in dev_direct_names:
            group = DependencyGroup.DEV
        else:
            group = DependencyGroup.PROD
        if group == DependencyGroup.DEV and not include_dev:
            continue
        out.append(
            Dependency(
                name=name,
                version_constraint=f"=={version}" if version else "",
                ecosystem=Ecosystem.HEX,
                group=group,
                depth=0 if is_direct else 1,
                direct_ancestors=(),
                origin=origin,
            )
        )
    return out
