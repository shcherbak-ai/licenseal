"""Static *.gemspec parser.

A ``Gem::Specification.new do |spec| ... end`` block is Ruby source — same
no-execution rule applies. The tokens of the source (``_code.py``) are
searched for the load-bearing fields:

* ``<receiver>.license = "X"`` (singular) and
  ``<receiver>.licenses = ["X", "Y"]`` (plural) — project license signal.
* ``<receiver>.add_dependency "name", "constraint"`` and
  ``<receiver>.add_runtime_dependency "name", "constraint"`` — PROD deps.
* ``<receiver>.add_development_dependency "name", "constraint"`` — DEV deps.
* ``<receiver>.name = "X"`` — for the workspace-internal filter (monorepo
  gemspecs reference each other; we shouldn't try to resolve a sibling gem
  against rubygems.org).

Every spelling of a string literal is read, the ``%q<name>.freeze`` that
RubyGems itself writes included. A name, license, or dependency that isn't
one (a constant, an ENV read, a method call, an interpolated string) is not
read: the name and the license count as undeclared, and a dependency is
recorded as an analysis gap.
"""

from __future__ import annotations

from pathlib import Path

from licenseal.discovery._read import decode_text, record_unread_declaration
from licenseal.discovery._tokens import UNENDED, Code
from licenseal.discovery._walk import walk_project_files_matching
from licenseal.discovery.ruby._code import (
    assigned_value,
    read_call,
    read_ruby,
    read_string,
    read_strings,
)
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a gem name in the name sets and graphs below. Gem names are compared
# as written: two that differ only in case are two gems.
_key = Ecosystem.RUBY.identity

# The calls that add a dependency. ``add_dependency`` and
# ``add_runtime_dependency`` are one method under two names.
_DEPENDENCY_CALLS = {
    "add_dependency": DependencyGroup.PROD,
    "add_runtime_dependency": DependencyGroup.PROD,
    "add_development_dependency": DependencyGroup.DEV,
}


def _extract_license_from_text(text: str) -> str:
    """Return the license gemspec source declares, as one expression.

    ``license =`` and ``licenses =`` set the same field, so the last of them
    decides. An array is disjunctive (the consumer picks one) and is joined
    with ``OR``, as for PHP. A value that is not made of string literals is
    no license: one arm that could not be read may be the strictest one.
    """
    code = read_ruby(text)
    value = assigned_value(code, ("license", "licenses"))
    return " OR ".join(read_strings(code, *value) or ()) if value else ""


def _extract_name_from_text(text: str) -> str:
    """Return the gem's declared name (``spec.name = "..."``) if a literal."""
    code = read_ruby(text)
    value = assigned_value(code, ("name",))
    return read_string(code, *value) if value else ""


def _read_dependency(
    code: Code, method: str, arguments: list[tuple[int, int]], source: str
) -> tuple[Dependency | None, str]:
    """The dependency one call adds, and what of it could not be read."""
    name = read_string(code, *arguments[0]) if arguments else ""
    if not name:
        return None, "a dependency whose name is not a string literal"
    constraints: list[str] = []
    unread = ""
    for argument in arguments[1:]:
        strings = read_strings(code, *argument)
        if strings is None:
            unread = "a version requirement that is not a string literal"
        else:
            constraints.extend(strings)
    dependency = Dependency(
        name=name,
        version_constraint=", ".join(constraints),
        ecosystem=Ecosystem.RUBY,
        group=_DEPENDENCY_CALLS[method],
        source=source,
    )
    return dependency, unread


def _parse_gemspec_text(
    text: str, source: str, workspace_names: frozenset[str] = frozenset()
) -> tuple[list[Dependency], int, list[str]]:
    """Read the dependencies of a gemspec source body.

    Returns the dependencies, how many were left out because
    ``workspace_names`` holds them, and the constructs that could not be
    read. A gemspec cannot say where a gem comes from, so a dependency on a
    gem of the tree is taken for that gem, and nothing about it is missing.
    """
    out: list[Dependency] = []
    filtered = 0
    code = read_ruby(text)
    unread = [] if code.ended else [UNENDED]
    at = 0
    while at < len(code.tokens):
        method = code.text(at)
        if method not in _DEPENDENCY_CALLS or code.text(at - 1) not in (".", "&."):
            at += 1
            continue
        call = read_call(code, at)
        dependency, missing = _read_dependency(code, method, call.positional, source)
        if dependency is not None and dependency.identity in workspace_names:
            filtered += 1
        else:
            out.extend([dependency] if dependency else [])
            unread.extend([missing] if missing else [])
        at = call.end
    return out, filtered, unread


def workspace_gemspec_names(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> frozenset[str]:
    """Return the in-tree gemspec ``spec.name`` values, as identity keys.

    Used as the workspace-internal filter by the Gemfile and Gemfile.lock
    discovery paths so monorepo siblings (one in-tree gem referencing
    another) are dropped before any registry lookup.
    """
    names: set[str] = set()
    for gemspec in _walk_gemspecs(project_path, exclude_paths=exclude_paths):
        text = decode_text(gemspec)
        if text is None:
            continue
        # Without a readable name, the file's: ``activerecord.gemspec`` →
        # ``activerecord``.
        names.add(_key(_extract_name_from_text(text) or gemspec.stem))
    return frozenset(names)


def _walk_gemspecs(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Return every ``*.gemspec`` file in the tree."""
    return walk_project_files_matching(
        project_path,
        lambda fname: fname.endswith(".gemspec"),
        exclude_paths=exclude_paths,
    )


def discover_gemspec_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    workspace_names: frozenset[str] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover deps from every ``*.gemspec`` in the tree.

    ``workspace_names`` filters out monorepo sibling references (the gemspecs
    of a multi-gem repo reference each other). The filter count is returned alongside.
    """
    out: list[Dependency] = []
    filtered = 0
    for gemspec in _walk_gemspecs(project_path, exclude_paths=exclude_paths):
        text = decode_text(gemspec)
        if text is None:
            continue
        source = gemspec.relative_to(project_path).as_posix()
        deps, own, unread = _parse_gemspec_text(text, source, workspace_names)
        out.extend(deps)
        filtered += own
        for what in unread:
            record_unread_declaration(gemspec, what)
    return out, filtered


def detect_project_license_gemspec(gemspec: Path) -> str:
    """Return the ``license`` / ``licenses`` value of one gemspec, or ``""``."""
    text = decode_text(gemspec)
    return "" if text is None else _extract_license_from_text(text)
