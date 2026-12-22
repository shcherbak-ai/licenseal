"""Parse ``go.mod`` files into direct Dependency entries.

Go modules declare their direct deps in ``go.mod``'s ``require`` directives.
The file is read by its grammar (:func:`_directives`), a line at a time:

    module example.com/myproject

    go 1.22

    require (
        github.com/foo/bar v1.2.3
        github.com/baz/qux v0.4.5 // indirect
    )

    require github.com/single/dep v1.0.0

    replace github.com/old/path => github.com/new/path v2.0.0
    replace github.com/local/dep => ../local-dir

    replace (
        github.com/pinned/dep v1.0.0 => github.com/fork/dep v1.0.1
        github.com/other/local => ../other-dir
    )

    exclude github.com/bad/dep v9.9.9

    // Go 1.24+: development tools
    tool (
        golang.org/x/tools/cmd/stringer
        example.com/build/cmd/generator
    )

The ``// indirect`` marker on a ``require`` line means Go's tooling added the
entry because a transitive needed it but no direct code references it — still
a real dependency the project ships. It is NOT a dev marker.

The ``tool`` directive (Go 1.24+) IS the dev marker: it lists *import paths*
of developer tools used at build / test time but not bundled into the main
binary. Each tool import path is a sub-path of a module path that also
appears in ``require``, or of one of the project's own modules; we match each
tool entry to its module by longest-prefix lookup and mark that direct dep as
``DependencyGroup.DEV``.

``replace`` directives rewrite a module reference, in the single-line and the
``replace ( ... )`` block form. A ``replace`` to another module/version is
followed (the dep is resolved under the replacement's identity). A ``replace``
to a local filesystem path (no version) means the dep is satisfied locally:
nothing is looked up for it. When the scan reads that path (a directory of the
scanned tree that the walk enters) the module is the project's own code, its
own ``go.mod`` is scanned, and it is no dependency. Any other path makes the
module a dependency with that path as its origin. A version after the module path on
the left of ``=>`` restricts the replacement to a requirement on that version;
without one it covers every version. Go honours ``replace`` only in the main
module, so the directives of a dependency's own ``go.mod`` are never applied.

A ``go.work`` in the scanned directory can hold ``replace`` directives too.
They apply to the modules it lists with ``use`` and, as in Go, override the
``go.mod`` directives of those modules: one that names a module, at the
required version or at every version, decides that requirement. A local path
in ``go.work`` is relative to the directory of ``go.work``.

``exclude`` directives drop a specific module@version from the build. The
resolver wouldn't see it anyway (it's not in ``require``); ignored here.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from licenseal.discovery._origin import path_origin
from licenseal.discovery._read import (
    decode_text,
    followed_inside,
    record_unfollowed_reference,
    record_unread_declaration,
    rejected_path_reference,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# ``(old_path, old_version)`` → ``(new_path, new_version)``; ``new_version`` is
# ``None`` for a local-path replacement, where ``new_path`` is that path.
# ``old_version`` is ``None`` when the directive names no version and so covers
# every version of the module.
_Replaces = dict[tuple[str, str | None], tuple[str, str | None]]

# The ``replace`` directives of ``go.work``, keyed by the ``go.mod`` of each
# module they apply to, as the directory walk spells it.
WorkReplaces = dict[Path, _Replaces]

# What comes next on a line, by the lexical rules of the Go modules reference: a
# token, a comment, or the end. A token is an interpreted or a raw string, a
# punctuation mark, or a run of other characters, which a comment ends. A quote
# that nothing closes starts such a run, and :func:`_value` refuses it. The
# possessive quantifiers keep the scan linear in the length of the line.
_LEXEME_RE = re.compile(
    r"[ \t\r]*+(?://.*|$|"
    r'(?P<token>"(?:[^"\\]|\\.)*+"|`[^`]*+`|[()\[\]{},]|(?:(?!//)[^\s()\[\]{},])++))'
)

# The directives read here, and the ones that name no dependency.
_DIRECTIVES = frozenset({"module", "go", "require", "replace", "tool", "use"})
_OTHER_DIRECTIVES = frozenset({"exclude", "retract", "toolchain", "godebug", "ignore"})

# What the path of a directory starts with, on any system. After ``=>`` it tells
# a directory from a module.
_DIRECTORY_RE = re.compile(r"\.{1,2}(?:$|[/\\])|[/\\]|[A-Za-z]:")

# The first element of a module path, a host name, and each of its elements.
_HOST_RE = re.compile(r"[a-z0-9][a-z0-9.-]*")
_PATH_ELEMENT_RE = re.compile(r"[A-Za-z0-9._~-]+")


def is_module_path(path: str) -> bool:
    """Whether ``path`` can name a published module, by the rules of the Go modules reference.

    Go downloads nothing under any other path, so no registry is asked about one.
    """
    elements = path.split("/")
    return (
        "." in elements[0]
        and _HOST_RE.fullmatch(elements[0]) is not None
        and all(
            _PATH_ELEMENT_RE.fullmatch(element) and element.strip(".") == element
            for element in elements
        )
    )


@dataclass
class GoMod:
    """What a ``go.mod`` or a ``go.work`` declares.

    ``requires`` holds ``(module_path, version)`` pairs; an ``// indirect``
    comment on one is no different from any other comment. ``replaces`` maps
    ``(old_path, old_version)`` → ``(new_path, new_version)``, see
    :data:`_Replaces`. ``tools`` holds import paths and ``uses`` the
    directories of a ``go.work``. ``unread`` names the lines that could not be
    read, for :func:`record_unread_declaration`.
    """

    module: str = ""
    go: str = ""
    requires: list[tuple[str, str]] = field(default_factory=list)
    replaces: _Replaces = field(default_factory=dict)
    tools: list[str] = field(default_factory=list)
    uses: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)

    def take(self, directive: str, args: list[str | None]) -> bool:
        """Add one directive, or return False when it does not have the form Go gives it.

        An argument is ``None`` when it could not be read. Of ``module`` and
        ``go``, which a file holds once, the first one counts.
        """
        match directive, args:
            case "module", [str(path)]:
                self.module = self.module or path
            case "go", [str(version)]:
                self.go = self.go or version
            case "require", [str(path), str(version)]:
                self.requires.append((path, version))
            case "tool", [str(path)]:
                self.tools.append(path)
            case "use", [str(directory)]:
                self.uses.append(directory)
            case "replace", [str(old), "=>", *new] | [str(old), str(_), "=>", *new]:
                old_version = None if args[1] == "=>" else args[1]
                match new:
                    case [str(path)] if _DIRECTORY_RE.match(path):
                        self.replaces[old, old_version] = (path, None)
                    case [str(path), str(version)] if not _DIRECTORY_RE.match(path):
                        self.replaces[old, old_version] = (path, version)
                    case _:
                        return False
            case _:
                return False
        return True


def _tokens(line: str) -> list[str] | None:
    """The tokens of a line as written, or ``None`` when it holds a character Go refuses."""
    tokens: list[str] = []
    position = 0
    while position < len(line):
        lexeme = _LEXEME_RE.match(line, position)
        if lexeme is None:
            return None
        if lexeme["token"]:
            tokens.append(lexeme["token"])
        position = lexeme.end()
    return tokens


def _value(written: str) -> str | None:
    """What a token stands for, or ``None`` when that is nothing.

    A punctuation mark, an empty string, a string with an escape that is not
    one, and a quote inside an unquoted token stand for nothing. An empty token
    is a line that could not be read.
    """
    if written in "()[]{},":
        return None
    if len(written) > 1 and written[0] == written[-1] == "`":
        return written[1:-1] or None
    if written.startswith('"'):
        try:
            # Go has escapes that JSON has not (``\x41``); a path needs none.
            return json.loads(written, strict=False) or None
        except ValueError:
            return None
    return None if re.search("[\"'`]", written) else written


def _directives(text: str) -> Iterator[tuple[str, list[str]]]:
    """The directives of ``text``, each with its arguments as written.

    A directive in a block comes with the keyword of the block. A line that
    cannot be read, or a block that does not end, is one empty argument.
    """
    block = ""
    for line in text.split("\n"):
        tokens = _tokens(line)
        if tokens is None:
            yield block, [""]
        elif block and tokens[:1] == [")"]:
            if len(tokens) > 1:
                yield block, [""]
            block = ""
        elif block and tokens:
            yield block, tokens
        elif tokens[1:] == ["("]:
            block = tokens[0]
        elif tokens and tokens[1:] != ["(", ")"]:
            yield tokens[0], tokens[1:]
    if block:
        yield block, [""]


def _parse_go_mod(text: str) -> GoMod:
    """Read the text of a ``go.mod`` or a ``go.work``, whose syntax is the same.

    A line that cannot be read is noted in ``unread``, and the rest is read.
    """
    parsed = GoMod()
    for directive, tokens in _directives(text):
        if directive in _DIRECTIVES:
            if not parsed.take(directive, [_value(token) for token in tokens]):
                parsed.unread.append(f"a malformed `{directive}` directive")
        elif directive not in _OTHER_DIRECTIVES:
            # Go refuses a keyword it does not know, so ``Require`` is none.
            known = "an unknown directive" if directive.isalpha() else "a malformed line"
            parsed.unread.append(known)
    return parsed


# The version a ``go`` directive names: ``1.22``, ``1.21.0``, ``1.21rc1``. Its
# major and minor decide how much a ``go.mod`` lists. Both are bounded, so a run
# of digits no interpreter will convert is simply not a version.
_GO_VERSION_RE = re.compile(r"(\d{1,9})\.(\d{1,9})(?!\d)")

# First Go version at which ``go.mod`` lists every module needed to build the
# main module's packages and tests, indirect requirements included.
_LISTS_ALL_REQUIREMENTS_SINCE = (1, 17)


def lists_all_requirements(go_mod: GoMod) -> bool:
    """Whether a ``go.mod`` lists every module its packages and tests need.

    From ``go 1.17`` on it does: there is a ``require`` for each module that
    provides a package the main module's packages or tests import, directly
    or not. At ``go 1.16`` and below it lists direct requirements only, and a
    file with no ``go`` directive is read as ``go 1.16``. A directive that is
    not a version is treated like a missing one.
    """
    m = _GO_VERSION_RE.match(go_mod.go)
    return m is not None and (int(m[1]), int(m[2])) >= _LISTS_ALL_REQUIREMENTS_SINCE


def _replacement(
    path: str, version: str, replaces: _Replaces, work_replaces: _Replaces
) -> tuple[str, str | None, bool]:
    """Return what the requirement ``path`` at ``version`` is replaced by.

    ``replaces`` holds the directives of the requiring ``go.mod`` and
    ``work_replaces`` those of the ``go.work`` that applies to it, if any.
    ``go.work`` is consulted first: a directive there that names the module,
    at the required version or at every version, overrides the ``go.mod``
    directives for it, as in Go. Within one file a directive naming the
    required version takes precedence over one covering every version.

    The returned version is ``None`` when the requirement is replaced by a
    local path, which is then returned in place of the module path. The flag
    is True when the directive is one of ``work_replaces``, whose local paths
    are relative to the directory of ``go.work``.
    """
    for from_work, directives in ((True, work_replaces), (False, replaces)):
        for key in ((path, version), (path, None)):
            if key in directives:
                return (*directives[key], from_work)
    return path, version, False


def apply_replaces(
    requires: list[tuple[str, str]], replaces: _Replaces, work_replaces: _Replaces
) -> list[tuple[str, str]]:
    """Return the ``(module, version)`` requirements once the directives are applied.

    ``replaces`` and ``work_replaces`` are read as in :func:`_replacement`.
    A requirement replaced by another module becomes that module and version;
    one replaced by a local path is dropped, having no registry identity.
    """
    resolved: list[tuple[str, str]] = []
    for path, version in requires:
        new_path, new_version, _ = _replacement(path, version, replaces, work_replaces)
        if new_version is not None:
            resolved.append((new_path, new_version))
    return resolved


def _is_test_fixture_go_mod(gm_path: Path, project_path: Path) -> bool:
    """True if ``gm_path`` lives under a Go ``testdata/`` fixtures directory of the project.

    Go convention: any path component named ``testdata`` holds ancillary
    data for tests and is ignored by the Go toolchain itself (``go build``
    skips it). Tools that parse ``go.mod`` for their own test suite ship
    fixture ``go.mod`` files declaring fake or intentionally-colliding
    module paths inside ``testdata/`` — when those declarations get added
    to the workspace-local set they shadow real third-party requires of
    the same path and the dep silently disappears from the report. The path
    the project itself is kept under says nothing about it.
    """
    return "testdata" in gm_path.relative_to(project_path).parts


def _used_go_mod(project_path: Path, use_dir: str) -> Path | None:
    """The ``go.mod`` of the module that ``go.work`` names ``use_dir``, or ``None``.

    Only a relative path is followed, out of the scanned directory as well: a
    ``use`` can name a checkout beside the project. One that stays inside must
    do so through its links too, and is returned as the directory walk spells
    it. A directory that is not there, or holds no ``go.mod``, is passed over.
    Any other reason not to look at one is a gap on ``go.work``.
    """
    go_work = project_path / "go.work"
    # Lexical, and ahead of every filesystem call.
    if rejected_path_reference(go_work, use_dir):
        return None
    root = project_path.resolve()
    target = root / use_dir
    try:
        directory = root / os.path.relpath(target, root)
        if ".." not in directory.parts:
            inside = followed_inside(target, root)
            if inside is None:
                record_unfollowed_reference(go_work, use_dir, "links out of the scanned directory")
                return None
            directory = project_path / inside.relative_to(root)
        (directory / "go.mod").stat(follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, ValueError):
        record_unfollowed_reference(go_work, use_dir, "cannot be looked at")
        return None
    return directory / "go.mod"


def read_go_workspace(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> tuple[set[str], WorkReplaces]:
    """Return the workspace-local module paths and the ``go.work`` ``replace`` directives.

    The first item holds the module paths that are locally-developed inside
    this workspace. A module is workspace-local if it satisfies either of:

    1. Its ``module <path>`` declaration appears in any ``go.mod`` inside
       the project tree (covers implicit-monorepo layouts — multiple
       ``go.mod`` files declaring sibling modules — even without an explicit
       go.work file).
    2. The repo root has a ``go.work`` whose ``use ./dir`` directive points
       at a directory containing a ``go.mod`` (covers explicit multi-module
       workspaces, including ``use ../sibling`` targets outside the project
       tree). Which directories are followed is up to :func:`_used_go_mod`.

    These modules are filtered from registry resolution: licenseal can't
    fetch their license from deps.dev because they aren't published
    publicly. Without this filter, every cross-module require in a monorepo
    would surface as UNKNOWN.

    ``go.mod`` files under ``testdata/`` are excluded — see
    :func:`_is_test_fixture_go_mod`.

    The second item maps the ``go.mod`` of each ``use`` directory to the
    ``replace`` directives of ``go.work``, which apply to those files and to
    no other of the scanned tree. It is empty when ``go.work`` holds no
    ``replace``.
    """
    go_mods = [
        gm
        for gm in walk_project_files(project_path, "go.mod", exclude_paths=exclude_paths)
        if not _is_test_fixture_go_mod(gm, project_path)
    ]
    work_replaces: WorkReplaces = {}
    # The walk lists go.work without looking at what a link there points at.
    for go_work in walk_project_files(project_path, "go.work", exclude_paths=exclude_paths):
        if go_work.parent != project_path:
            continue
        work = _parse_go_mod(decode_text(go_work) or "")
        for what in work.unread:
            record_unread_declaration(go_work, what)
        used = [gm for use in work.uses if (gm := _used_go_mod(project_path, use)) is not None]
        go_mods += used
        if work.replaces:
            work_replaces = dict.fromkeys(used, work.replaces)
    local = {_parse_go_mod(decode_text(gm) or "").module for gm in go_mods}
    return local - {""}, work_replaces


def _tool_modules(tools: list[str], module_paths: Collection[str]) -> set[str]:
    """The modules that hold the packages ``tools`` names.

    Tool entries in ``go.mod`` are *import paths* like
    ``golang.org/x/tools/cmd/stringer``; the module that holds one is the
    longest of ``module_paths`` that is a prefix of it, by path elements
    (``golang.org/x/tools``). A tool of none of them is left out.

    The module paths are kept as a tree of their elements, so that the cost
    grows with the length of the paths and not with the number of pairs.
    """
    tree: dict[str | None, Any] = {}
    for module_path in module_paths:
        node = tree
        for element in module_path.split("/"):
            node = node.setdefault(element, {})
        node[None] = module_path
    found: set[str] = set()
    for tool in tools:
        node, module = tree, None
        for element in tool.split("/"):
            node = node.get(element, {})
            module = node.get(None, module)
        if module is not None:
            found.add(module)
    return found


def discover_go_mod_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover direct dependencies from every ``go.mod`` in the project tree.

    Returns ``(deps, filtered_count)``. ``deps`` is a flat list of
    ``Dependency`` entries (one per ``require`` directive, after applying
    ``replace`` rewrites). A requirement replaced by a local path that the
    scan reads is not a dependency; replaced by any other local path it is
    one with that path as its origin and no version, whatever modules the
    project holds. ``filtered_count`` is the number of the other require
    entries dropped because their name matches a workspace-local module
    path (sibling go.mod in a monorepo, or a target of a ``go.work``
    ``use`` directive — see :func:`read_go_workspace`). The ``replace``
    directives of ``go.work`` are applied to the modules it lists with ``use``.

    Tool deps surface as ``DependencyGroup.DEV``; everything else is
    ``DependencyGroup.PROD``. A tool belongs to one of the required modules or
    to a module of the project, all under the names they have before
    ``replace``: what a requirement is replaced by keeps its group.

    A line that cannot be read, and a module path under which Go downloads
    nothing, is a gap on the ``go.mod``.

    Polyglot setups commonly nest Go modules (e.g. ``cli/go.mod`` next to a
    web frontend's ``package.json``); each nested ``go.mod`` is the truth
    for its own subtree, so all are walked.
    """
    workspace_local, work_replaces = read_go_workspace(project_path, exclude_paths=exclude_paths)

    out: list[Dependency] = []
    filtered = 0
    for gm in walk_project_files(project_path, "go.mod", exclude_paths=exclude_paths):
        parsed = _parse_go_mod(decode_text(gm) or "")
        unread = parsed.unread
        from_work = work_replaces.get(gm, {})
        tool_modules = _tool_modules(
            parsed.tools, {path for path, _ in parsed.requires} | {parsed.module} | workspace_local
        )
        for path, version in parsed.requires:
            name, new_version, in_go_work = _replacement(path, version, parsed.replaces, from_work)
            origin = ""
            if new_version is None:
                # Replaced by a local path, relative to the file that holds the
                # directive. One the scan reads is the project's own module; any
                # other is a dependency no registry describes.
                base_dir = project_path if in_go_work else gm.parent
                local_origin = path_origin(name, base_dir, project_path)
                if local_origin is None:
                    continue
                name, new_version, origin = path, "", local_origin
            if not origin and name in workspace_local:
                filtered += 1
            elif not origin and not is_module_path(name):
                unread.append("a malformed module path")
            else:
                out.append(
                    Dependency(
                        name=name,
                        version_constraint=new_version,
                        ecosystem=Ecosystem.GO,
                        group=DependencyGroup.DEV if path in tool_modules else DependencyGroup.PROD,
                        source=gm.relative_to(project_path).as_posix(),
                        origin=origin,
                    )
                )
        for what in unread:
            record_unread_declaration(gm, what)
    return out, filtered
