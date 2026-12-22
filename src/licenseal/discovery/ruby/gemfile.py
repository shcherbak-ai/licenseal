"""Static Gemfile parser.

Bundler's ``Gemfile`` (or ``gems.rb``, its other name) is Ruby source code
evaluated at install time. licenseal
must not execute it — same rule that applies to every scan target. We read
its tokens (``_code.py``): the ``gem`` calls, and the ``group`` and source
blocks around them. A declaration that is known only when the code runs (a
``gem`` call in a loop, options in a variable, ``eval_gemfile``) is recorded
as an analysis gap, and whatever can be read of it is still reported.

A gem declared from a git repository or a path is emitted with an ``origin``
rather than skipped: an inline ``git:`` / ``github:`` / ``path:`` option, in
the keyword (``git: "…"``) or the hash-rocket (``:git => "…"``) spelling, an
option that a ``git_source`` of the Gemfile defines, or an enclosing
``git "…" do`` / ``github "…" do`` / ``path "…" do`` block. A path
can be computed from the place of the Gemfile (``_paths.py``). Such
a gem is not a rubygems.org gem and is never looked up there, but emitting it
keeps its group and direct-ness — so a git-sourced dev tool is still
attributed DEV and dropped under ``--no-dev`` instead of leaking in as a PROD
UNKNOWN. ``Gemfile.lock`` carries no group of its own, so the Gemfile is the
only place that signal exists. A path that the scan reads is the
project's own code: a gem declared from one is not emitted. A ``source "…"
do`` block names another gem server, not a repository or a path; its gems
stay registry gems.

Group attribution is the load-bearing reason to parse the Gemfile at all —
``Gemfile.lock`` carries no dev/prod marker, only the Gemfile does (via
``group :development`` / ``group :test`` blocks or per-line ``group:`` kwargs).
A gem is DEV only when every group it belongs to is ``development`` or
``test``; any other group (``production``, ``staging``, a custom one) puts it
in a deployed bundle, so it is PROD. A group name is read from a ``:symbol``,
a quoted string, or a ``%i[...]`` / ``%w[...]`` word list; a name written any
other way (a constant, a method call) is unreadable and keeps the gem PROD,
and so does a file whose blocks do not pair up with their ``end``. A
``plugin`` is a gem that extends Bundler itself, and is DEV.
The lockfile parser uses the dev-name set emitted here as roots for
reverse-BFS group propagation.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from licenseal.discovery._origin import (
    UNRECORDED,
    git_origin,
    hosted_git_origin,
    is_own_by_name,
    off_registry_names,
    path_origin,
)
from licenseal.discovery._paths import static_path
from licenseal.discovery._read import decode_text, record_unread_declaration
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE, UNENDED, UNPAIRED, Kind, Range
from licenseal.discovery._walk import walk_project_files_matching
from licenseal.discovery.ruby._code import (
    Call,
    read_call,
    read_requirements,
    read_ruby,
    read_string,
    read_strings,
)
from licenseal.discovery.ruby.gemspec import read_gemspecs
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# Key of a gem name in the name sets and graphs below. Gem names are compared
# as written: two that differ only in case are two gems.
_key = Ecosystem.RUBY.identity

# The git hosting shorthands Bundler expands, and the host each one names.
_HOSTED_GIT_OPTIONS = {
    "github": "github.com",
    "gist": "gist.github.com",
    "bitbucket": "bitbucket.org",
    "gitlab": "gitlab.com",
}
# The options, and the calls with a block, that say where a gem comes from
# when that is not rubygems.org.
_SOURCE_KINDS = ("git", *_HOSTED_GIT_OPTIONS, "path")
# The other options of a ``gem`` call. An option that is none of these is a
# source the Gemfile defines itself (``git_source(:internal) { … }``).
_OTHER_OPTIONS = frozenset(
    {
        "group",
        "groups",
        "glob",
        "name",
        "branch",
        "ref",
        "tag",
        "require",
        "submodules",
        "platform",
        "platforms",
        "source",
        "install_if",
        "force_ruby_platform",
        "type",
    }
)

# The names in an argument that takes a version from the environment or a file:
# ``ENV["RAILS"] || "~> 7.0"``, ``File.read("VERSION").strip``.
_VERSION_NAMES = frozenset(
    {
        *("ENV", "fetch", "File", "read", "strip", "chomp", "to_s"),
        *("expand_path", "join", "dirname", "__dir__", "__FILE__"),
    }
)

# Calls that run other Ruby code as part of the Gemfile.
_EVALUATING_CALLS = frozenset({"eval_gemfile", "instance_eval", "eval"})
_CALLS = frozenset(
    {
        *("gem", "plugin", "group", "git_source", "gemspec"),
        *_SOURCE_KINDS,
        *_EVALUATING_CALLS,
    }
)

# The calls that say where gems come from, one of which every Gemfile has.
_SOURCE_CALLS = frozenset({"source", "gemspec", "eval_gemfile"})

# The only groups that keep a gem out of a deployed bundle. Every other group
# — ``default``, ``production``, ``staging``, or a custom one for a database
# adapter, app server, or asset pipeline — ships.
_DEV_GROUPS: frozenset[str] = frozenset({"development", "test"})


class _Block(NamedTuple):
    """What a block, and those around it, say of the gems declared inside it."""

    # The position of the token that closes it.
    end: int
    # Whether every group is a dev group; ``None`` in no group at all.
    dev_only: bool | None
    # The origin a source block gives its gems, ``None`` for a path that the
    # scan reads. Empty outside a source block.
    origin: str | None


def _dev_only(around: bool | None, groups: list[str]) -> bool | None:
    """Whether a gem in ``groups``, added to the groups ``around`` it, is in dev groups only.

    ``None`` for no group at all, which is Bundler's implicit ``default``
    group (PROD). One non-dev group in a mixed list is enough to install the
    gem outside development.
    """
    if not groups:
        return around
    return around is not False and all(group in _DEV_GROUPS for group in groups)


class _GemfileReader:
    """One pass over the tokens of a Gemfile."""

    def __init__(self, text: str, source: str, gemfile_dir: Path, scan_root: Path) -> None:
        self.code = read_ruby(text)
        self.source = source
        self.gemfile_dir = gemfile_dir
        self.scan_root = scan_root
        self.deps: list[Dependency] = []
        # The names of the ``path:`` gems inside the scanned directory, which
        # are the project's own code.
        self.own: list[str] = []
        # The directories they are in, and those of the ``gemspec`` calls, each
        # with whether every gemspec there is used, which ``glob:`` can narrow.
        self.own_directories: list[tuple[Path, bool]] = []
        # What could not be read, in the words of a gap.
        self.unread: list[str] = []
        # The sources ``git_source`` defines, each with the text its URL has
        # before and after the value of the option.
        self.git_sources: dict[str, tuple[str, str]] = {}
        # The blocks around the current token, innermost last. The first one
        # is the file.
        self.blocks = [_Block(len(self.code.tokens), dev_only=None, origin="")]

    def read(self) -> None:
        """Read every declaration of the file."""
        code = self.code
        if not code.ended:
            self.unread.append(UNENDED)
        if not code.paired:
            self.unread.append(UNPAIRED)
        at = 0
        while at < len(code.tokens):
            while self.blocks[-1].end <= at:
                self.blocks.pop()
            name = code.text(at)
            if not self._is_call(at):
                at += 1
                continue
            call = read_call(code, at)
            at = call.end
            has_block = code.text(at) in ("do", "{")
            if name in ("gem", "plugin"):
                self._gem(name, call)
            elif name == "gemspec":
                self._gemspec(call)
            elif name in _EVALUATING_CALLS:
                self.unread.append(f"a call of `{name}`")
            elif name == "group" and has_block:
                dev_only = _dev_only(self.blocks[-1].dev_only, self._groups(call.positional))
                self.blocks.append(self.blocks[-1]._replace(end=code.closes[at], dev_only=dev_only))
            elif name == "git_source" and has_block:
                self._git_source(call, at)
            elif name in _SOURCE_KINDS and has_block:
                origin = self._origin(name, next(iter(call.positional), None), call)
                self.blocks.append(self.blocks[-1]._replace(end=code.closes[at], origin=origin))
            elif name in _SOURCE_KINDS and call.positional:
                self.unread.append(f"a `{name}` source without a block")

    def is_gemfile(self) -> bool:
        """Whether the file declares a gem or says where gems come from.

        A ``gems.rb`` that does neither is a source file of the project.
        """
        tokens = range(len(self.code.tokens))
        return bool(self.deps or self.own) or any(self._is_call(at, _SOURCE_CALLS) for at in tokens)

    def _is_call(self, at: int, methods: frozenset[str] = _CALLS) -> bool:
        """Whether the token at ``at`` calls one of ``methods``, by default those that are read.

        A Gemfile can have a variable of the same name: ``path = "…"``,
        ``|gem|``.
        """
        code = self.code
        return (
            code.kind(at) is Kind.NAME
            and code.text(at) in methods
            and code.text(at - 1) not in (".", "&.", "def")
            and (code.kind(at + 1) is not Kind.OPERATOR or code.text(at + 1) in ("*", "**"))
        )

    def _string(self, value: Range | None) -> str:
        return read_string(self.code, *value) if value else ""

    def _path(self, value: Range | None) -> str:
        return static_path(self.code, *value, read_ruby) if value else ""

    def _groups(self, values: list[Range]) -> list[str]:
        """The group names in ``values``, with an empty one for a name that can't be read."""
        read = [read_strings(self.code, *value) for value in values]
        return [name for names in read for name in ([""] if names is None else names)]

    def _gem(self, method: str, call: Call) -> None:
        if not call.positional:
            return
        name = self._string(call.positional[0])
        if not name:
            self.unread.append(f"a `{method}` call whose name is not a string literal")
            return
        requirements, unread = read_requirements(self.code, call.positional[1:])
        if unread or call.unread_options:
            self.unread.append(f"a `{method}` call with an argument that is not a literal")
        # Whether the call has an argument that can hold a source option.
        may_hold_source = call.unread_options or not all(
            self.code.is_text(*argument, _VERSION_NAMES) for argument in unread
        )

        # Bundler adds the gem to every enclosing ``group`` block plus its
        # own per-line groups, so the whole list decides. Where a block ends
        # is not known in a file whose blocks do not pair up.
        block = self.blocks[-1]
        groups = self._groups([call.options[o] for o in ("group", "groups") if o in call.options])
        is_dev = method == "plugin" or (
            self.code.ended and self.code.paired and _dev_only(block.dev_only, groups)
        )

        # A git / path / github gem is not on rubygems.org: it carries an
        # origin and is never looked up, while its group and direct-ness
        # still feed attribution. A path gem of this project is not a
        # dependency at all. The line's own source option decides; without
        # one, the innermost enclosing source block does.
        kinds = [o for o in (*_SOURCE_KINDS, *call.options) if o in call.options]
        kind = next((o for o in kinds if o not in _OTHER_OPTIONS), None)
        if kind:
            origin = self._origin(kind, call.options[kind], call)
        else:
            origin = UNRECORDED if may_hold_source and block.origin == "" else block.origin
        if origin is None:
            self.own.append(name)
            return
        self.deps += [
            Dependency(
                name=name,
                version_constraint=", ".join(constraints),
                ecosystem=Ecosystem.RUBY,
                group=DependencyGroup.DEV if is_dev else DependencyGroup.PROD,
                source=self.source,
                origin=origin,
            )
            for constraints in requirements
        ]

    def _origin(self, kind: str, value: Range | None, call: Call) -> str | None:
        """Origin of one declared source.

        ``kind`` is an option or the name of a source block, ``value`` the
        repository or path given for it. The other options of ``call`` name
        the revision. ``None`` is a path that the scan reads. A source whose
        value cannot be read still takes the gem off the registry; its
        origin then says only that the source is not recorded.
        """
        written = self._path(value) if kind == "path" else self._string(value)
        if not written:
            if kind in _SOURCE_KINDS:
                self.unread.append(f"a `{kind}` source that is not a literal")
            return UNRECORDED
        if kind == "path":
            origin = path_origin(written, self.gemfile_dir, self.scan_root)
            if origin is None:
                self._own_directory(written, call)
            return origin
        revisions = (self._string(call.options.get(option)) for option in ("ref", "tag", "branch"))
        revision = next(filter(None, revisions), "")
        host = _HOSTED_GIT_OPTIONS.get(kind)
        if kind in self.git_sources:
            before, after = self.git_sources[kind]
            return git_origin(f"{before}{written}{after}", revision)
        if kind == "git" or (host and "://" in written):
            return git_origin(written, revision)
        if host is None:
            return UNRECORDED
        # ``github: "name"`` is Bundler's shorthand for ``name/name``.
        if kind != "gist" and "/" not in written:
            written = f"{written}/{written}"
        return hosted_git_origin(host, f"{written}.git", revision)

    def _git_source(self, call: Call, opener: int) -> None:
        """Read ``git_source(:name) { |repo| "https://…/#{repo}.git" }``.

        A block that does anything else leaves the source undefined here, and
        a gem declared with it has an unrecorded source.
        """
        code = self.code
        names = read_strings(code, *call.positional[0]) if call.positional else None
        body = code.trimmed(opener + 4, code.closes[opener])
        if names and body[1] - body[0] == 1 and code.kind(body[0]) is Kind.STRING:
            interpolated = f"#{{{code.text(opener + 2)}}}"
            before, found, after = code.tokens[body[0]].text.partition(interpolated)
            fixed = before + after
            if found and "#{" not in fixed and len(fixed) <= LONGEST_NAMED_VALUE:
                self.git_sources[names[0]] = (before, after)

    def _gemspec(self, call: Call) -> None:
        """``gemspec path: "…"``: the gemspecs of the tree are read, and no others."""
        directory = "."
        if "path" in call.options:
            directory = self._path(call.options["path"])
            if not directory or path_origin(directory, self.gemfile_dir, self.scan_root):
                self.unread.append("a `gemspec` call for a directory that is not scanned")
                return
        self._own_directory(directory, call)

    def _own_directory(self, written: str, call: Call) -> None:
        directory = Path(os.path.normpath(self.gemfile_dir / written))
        self.own_directories.append((directory, "glob" not in call.options))


def _parse_gemfile_text(
    text: str, source: str, gemfile_dir: Path, scan_root: Path
) -> _GemfileReader:
    """Read the dependencies of a Gemfile's text.

    ``source`` is the Gemfile's project-relative path, reported as the file
    that declares each gem. ``gemfile_dir`` is the directory a ``path:``
    option is relative to and ``scan_root`` the scanned directory.
    """
    reader = _GemfileReader(text, source, gemfile_dir, scan_root)
    reader.read()
    return reader


def _read_gemfiles(
    project_path: Path, exclude_paths: frozenset[Path]
) -> Iterator[tuple[Path, _GemfileReader]]:
    """Read every ``Gemfile`` and ``gems.rb`` of the tree."""
    for gemfile in walk_project_files_matching(
        project_path, lambda name: name in ("Gemfile", "gems.rb"), exclude_paths=exclude_paths
    ):
        text = decode_text(gemfile)
        if text is None:
            continue
        source = gemfile.relative_to(project_path).as_posix()
        gems = _parse_gemfile_text(text, source, gemfile.parent, project_path)
        if gemfile.name == "Gemfile" or gems.is_gemfile():
            yield gemfile, gems


def off_registry_gems(
    project_path: Path, *, exclude_paths: frozenset[Path] = frozenset()
) -> dict[str, frozenset[str]]:
    """The ``off_registry_names`` of each Gemfile and gemspec, by its ``source``.

    Bundler looks for a gem at the paths of the Gemfile before it asks a
    server, whoever requires the gem. A path has the gems of each gemspec there
    and up to two directories below. A gemspec has its own gem, those of the
    tree that it requires, and what every Gemfile has that takes its gem from a
    path.
    """
    gemspecs = read_gemspecs(project_path, exclude_paths=exclude_paths)
    in_tree = frozenset(gem.name for gem in gemspecs.values())
    names: dict[Path, frozenset[str]] = {}
    bundles: dict[Path, list[frozenset[str]]] = {}
    for gemfile, gems in _read_gemfiles(project_path, exclude_paths):
        own = set(map(_key, gems.own))
        at_paths: set[Path] = set()
        for gemspec, gem in gemspecs.items():
            used = [every for path, every in gems.own_directories if path in gemspec.parents[:3]]
            if used:
                at_paths.add(gemspec)
            if any(used):
                own.add(gem.name)
        others = [d for d in gems.deps if not is_own_by_name(d.identity, d.origin, in_tree)]
        own |= {d.identity for d in gems.deps} - {d.identity for d in others}
        names[gemfile] = off_registry_names(own, others)
        for gemspec in at_paths:
            bundles.setdefault(gemspec, []).append(names[gemfile])
    for gemspec, gem in gemspecs.items():
        in_every_bundle = frozenset.intersection(*bundles.get(gemspec, [frozenset()]))
        names[gemspec] = in_every_bundle | {gem.name} | (gem.required & in_tree)
    return {path.relative_to(project_path).as_posix(): found for path, found in names.items()}


def discover_gemfile_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    workspace_names: frozenset[str] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover Ruby dependencies declared in ``Gemfile`` and ``gems.rb`` files.

    ``workspace_names`` is the set of gem names (identity keys) declared by
    in-tree gemspecs. A gem declared from a path inside the scanned directory
    is the project's own code, and so is one of the set whose source could not
    be read; the count of those that are in the set is returned as the int in
    the tuple. A declaration without a source asks for the gem on
    rubygems.org, whatever gems the tree holds.
    """
    out: list[Dependency] = []
    filtered = 0
    for gemfile, gems in _read_gemfiles(project_path, exclude_paths):
        filtered += sum(_key(name) in workspace_names for name in gems.own)
        for dep in gems.deps:
            if is_own_by_name(dep.identity, dep.origin, workspace_names):
                filtered += 1
                continue
            out.append(dep)
        for what in gems.unread:
            record_unread_declaration(gemfile, what)
    return out, filtered


def collect_dev_direct_names(deps: list[Dependency]) -> set[str]:
    """Return the identity keys of the Ruby deps whose only declaration is DEV.

    A gem can appear in two groups across nested Gemfiles (or even on two
    lines of the same Gemfile); a single PROD declaration outranks any DEV
    one. The lockfile parser uses this set as the DEV-root for reverse-BFS
    group propagation.
    """
    prod_names: set[str] = set()
    dev_names: set[str] = set()
    for dep in deps:
        if dep.ecosystem != Ecosystem.RUBY:
            continue
        if dep.group == DependencyGroup.DEV:
            dev_names.add(dep.identity)
        else:
            prod_names.add(dep.identity)
    return dev_names - prod_names
