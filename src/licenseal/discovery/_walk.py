"""Shared filesystem walker for ecosystem discovery.

Every ecosystem (Python, Rust, npm) walks the project tree looking for a
specific manifest file (``pyproject.toml``, ``Cargo.toml``, ``package.json``,
``setup.py``). The skip set is the same for all of them — VCS dirs, virtual
envs, caches, common build/dist outputs, and the conventional ``examples``
/ ``fixtures`` / ``vendor`` directories.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import inspect
import os
import re
from collections.abc import Callable, Generator
from fnmatch import fnmatchcase
from pathlib import Path
from typing import ParamSpec, TypeVar

from licenseal.discovery._read import is_link, links_inside, read_bytes, record_walk_error

_P = ParamSpec("_P")
_T = TypeVar("_T")

# Names auto-skipped at every depth during discovery. Unified across all
# ecosystems so a name like ``vendor`` or ``build`` is treated consistently
# whether the project is Python, Rust, or npm. Virtualenvs are *not* in this
# list — they're detected structurally via the ``pyvenv.cfg`` marker so we
# also catch non-conventional names (``env/``, ``env-3.11/``, ``.venv-dev/``,
# …) without false-positive risk on legitimately-named source dirs.
BASE_SKIP_DIRS: frozenset[str] = frozenset(
    {
        # VCS / caches
        ".git",
        ".tox",
        ".nox",
        "__pycache__",
        "node_modules",
        # Test, linter, type-checker, and notebook caches, which never hold a
        # manifest. Matched by exact name only: a generic ``.cache`` may hold
        # anything.
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        ".pytype",
        ".ipynb_checkpoints",
        # Sample / fixture trees that frequently carry intentionally-broken or
        # frozen manifests not representative of the project's real deps.
        "examples",
        "fixtures",
        "__fixtures__",
        # Build / distribution / vendoring outputs.
        "build",
        "dist",
        "target",
        ".eggs",
        "site-packages",
        "vendor",
        # Mix and rebar3 compile the project and every fetched package into
        # ``_build``; Bundler can be told to install into ``.bundle``.
        "_build",
        ".bundle",
        # PEP 582 (pdm) installs the full package tree — each with its own
        # ``pyproject.toml`` — under this directory at the project root. Same
        # failure mode as ``node_modules`` for npm.
        "__pypackages__",
        ".pdm-build",
        # JS framework build outputs that ship a synthetic ``package.json`` in
        # their bundle dir (``{"type": "module"}`` / ``"commonjs"``) and would
        # otherwise pollute discovery.
        ".next",
        ".nuxt",
        ".svelte-kit",
        # Yarn Berry state/cache (``.yarn/sdks`` carries TS SDK package.json
        # files) and legacy package-manager install trees.
        ".yarn",
        "bower_components",
        "jspm_packages",
    }
)

# Directories that hold the packages a package manager fetched, by the name of
# the directory they are in. Read as project source, the manifest of a fetched
# package makes it one of the project's own packages, which are not reported.
# Unlike the names above, these are common names for a project's own source, so
# where they are is part of the evidence. ``deps`` and Go's ``pkg/mod`` need a
# look at what is there (:func:`_is_install_directory`).
_INSTALL_DIRS: dict[str, tuple[str, ...]] = {
    # CARGO_HOME, which CI jobs put into the checkout to cache it.
    ".cargo": ("git", "registry"),
    "packrat": ("lib*", "src"),
    "renv": ("cache", "library", "python", "sandbox", "staging"),
    # revdepcheck: the project's reverse dependencies and all they require.
    "revdep": ("checks*", "library*"),
}

# The line that makes a Makefile an erlang.mk project, and the path it takes
# erlang.mk from.
_ERLANG_MK_INCLUDE_RE = re.compile(rb"include\s+(\S*)erlang\.mk")


# Context-scoped cache for a single full-tree walk, shared across every
# ecosystem predicate within one discovery pass. Each ecosystem looks for its
# own manifest names, but the traversal and skip logic are identical — so
# without this cache an N-ecosystem scan walks the whole tree N times, and the
# wall time grows roughly linearly as ecosystems are added. Inside
# ``shared_walk_cache()`` the first walk materializes the full file list and
# every later ``walk_project_files*`` call filters that list in memory. The
# contextvar auto-clears on context exit (no cross-scan staleness) and defaults
# to ``None``, so callers *outside* the context walk fresh exactly as before.
_WALK_CACHE: contextvars.ContextVar[dict[tuple[str, frozenset[Path]], list[Path]] | None] = (
    contextvars.ContextVar("_WALK_CACHE", default=None)
)


@contextlib.contextmanager
def shared_walk_cache() -> Generator[None]:
    """Reuse one full-tree walk across all ``walk_project_files*`` calls within.

    Re-entrant: if a cache is already active (e.g. the CLI wraps both
    ``detect_project_license`` and ``discover_all_dependencies`` so they share a
    single walk), the inner context reuses the outer cache rather than starting
    a fresh — and otherwise empty — one.
    """
    if _WALK_CACHE.get() is not None:
        yield
        return
    token = _WALK_CACHE.set({})
    try:
        yield
    finally:
        _WALK_CACHE.reset(token)


# The ``exclude_paths`` of the scan in progress. A path dependency is the
# project's own code only when the walk enters its directory, and the parsers
# that decide it are handed the scan root, not the exclusions.
_EXCLUDED: contextvars.ContextVar[frozenset[Path]] = contextvars.ContextVar(
    "_EXCLUDED", default=frozenset()
)


@contextlib.contextmanager
def scan_scope(project_path: Path, exclude_paths: frozenset[Path]) -> Generator[None]:
    """Scan ``project_path`` without ``exclude_paths`` in the enclosed block.

    ``exclude_paths``, pre-resolved absolute paths as for the walk, are the
    exclusions :func:`is_walked_directory` applies, and a symbolic link to a
    file inside ``project_path`` is read. Outside this context no directory
    is excluded and no link is followed.
    """
    token = _EXCLUDED.set(exclude_paths)
    try:
        with links_inside(project_path):
            yield
    finally:
        _EXCLUDED.reset(token)


def with_scan_scope(func: Callable[_P, _T]) -> Callable[_P, _T]:
    """Run ``func`` in the :func:`scan_scope` its ``project_path`` and ``exclude_paths`` name."""
    signature = inspect.signature(func)

    @functools.wraps(func)
    def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        """Call ``func`` in its scope."""
        given = signature.bind(*args, **kwargs).arguments
        with scan_scope(given["project_path"], given.get("exclude_paths", frozenset())):
            return func(*args, **kwargs)

    return wrapper


def _holds(directory: Path, name: str) -> bool:
    """True when ``directory`` has an entry at ``name``; a link there is not followed.

    ``Path.exists`` would do, but what it makes of a directory it may not
    look into depends on the Python version: some answer False, some raise.
    Here every error but "not found" is raised.
    """
    try:
        (directory / name).stat(follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _erlang_mk_include(directory: Path) -> bytes | None:
    """Where the Makefile of ``directory`` takes erlang.mk from, or ``None`` if it does not."""
    if not _holds(directory, "Makefile"):
        return None
    include = _ERLANG_MK_INCLUDE_RE.search(read_bytes(directory / "Makefile") or b"")
    return None if include is None else include.group(1)


def _is_install_directory(directory: Path, project_path: Path) -> bool:
    """True when ``directory`` holds packages a package manager fetched, or is one of them.

    Mix, rebar, and erlang.mk fetch into a ``deps`` directory beside the
    project file. A large erlang.mk project can keep its own applications
    there as well, next to the fetched ones: they include the erlang.mk of a
    directory above them, where a fetched package brings its own.
    """
    name, parent = directory.name, directory.parent
    if parent == project_path:
        # What the scanned directory is called says nothing about it.
        return False
    if parent.name == "deps":
        project = parent.parent
        fetches = (
            _holds(project, "mix.exs")
            or _holds(project, "rebar.config")
            or _erlang_mk_include(project) is not None
        )
        return fetches and b".." not in (_erlang_mk_include(directory) or b"")
    if parent.name == "pkg" and name == "mod":
        # Go's module cache, in a GOPATH inside the project.
        return _holds(directory, "cache/download")
    return any(fnmatchcase(name, pattern) for pattern in _INSTALL_DIRS.get(parent.name, ()))


def _is_skipped(child: Path, project_path: Path, exclude_paths: frozenset[Path]) -> bool:
    """True when a walk of ``project_path`` does not enter the directory ``child``.

    Skipped: a name in ``BASE_SKIP_DIRS``; a symlinked directory or a
    Windows directory junction; a directory whose resolved path is in
    ``exclude_paths``; a directory with its own ``.git`` (file or dir: a
    nested repository or a submodule, which scanned as part of the parent
    almost always produces noise); a directory with a ``pyvenv.cfg`` (the
    PEP 405 marker every virtualenv carries at its root, so ``.venv/``,
    ``venv/``, ``env-3.11/`` are caught by marker rather than by name); and
    a directory a package manager installs into
    (:func:`_is_install_directory`).

    A directory that cannot be looked into is skipped too, and recorded as a
    gap unless it is skipped for its name or excluded by the user.
    """
    if child.name in BASE_SKIP_DIRS:
        return True
    try:
        if is_link(child) or (exclude_paths and child.resolve() in exclude_paths):
            return True
        return (
            _holds(child, ".git")
            or _holds(child, "pyvenv.cfg")
            or _is_install_directory(child, project_path)
        )
    except OSError as exc:
        record_walk_error(child, exc)
        return True


def is_walked_directory(directory: Path, project_path: Path) -> bool:
    """True when ``directory`` exists and a walk of ``project_path`` enters it.

    Both are resolved paths, and ``directory`` is ``project_path`` or below
    it. The manifests of such a directory are read by the scan. A file, a
    path that does not exist, and a directory under one the walk skips (see
    :func:`_is_skipped`; the exclusions are those of the active
    :func:`scan_scope`) are not.
    """
    if not directory.is_dir():
        return False
    exclude_paths = _EXCLUDED.get()
    if project_path in exclude_paths:
        return False
    current = project_path
    for part in directory.relative_to(project_path).parts:
        current /= part
        if _is_skipped(current, project_path, exclude_paths):
            return False
    return True


def _cached_project_files(
    project_path: Path,
    exclude_paths: frozenset[Path],
) -> list[Path] | None:
    """Full file list under ``project_path``, walked once per active context.

    Returns ``None`` when no :func:`shared_walk_cache` context is active, so
    the caller falls back to its own predicate-filtered walk (the historical
    behavior — identical results, no full-list materialization).
    """
    cache = _WALK_CACHE.get()
    if cache is None:
        return None
    key = (str(project_path), exclude_paths)
    files = cache.get(key)
    if files is None:
        files = _walk(project_path, lambda _name: True, exclude_paths=exclude_paths)
        cache[key] = files
    return files


def _walk(
    project_path: Path,
    predicate: Callable[[str], bool],
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Walk ``project_path`` returning every file whose name matches ``predicate``.

    Does not enter the directories :func:`_is_skipped` names. A symbolic link
    is listed among the files, by its own name: whether it leads to one that
    may be read is settled when it is read. ``exclude_paths`` must contain
    pre-resolved absolute paths; the CLI handler is responsible for resolving
    relative user input against ``--path``.
    """
    if exclude_paths and project_path.resolve() in exclude_paths:
        return []

    results: list[Path] = []
    pending = [project_path]
    while pending:
        directory = pending.pop()
        # ``os.walk`` would do, but it looks at what a symbolic link points at
        # to tell whether it is a directory, and a link can point at a network
        # share. Listing order is filesystem-dependent (hash order on ext4,
        # stable on APFS): sorted, so first-match-wins consumers
        # (project-license detection) and reports are deterministic.
        try:
            with os.scandir(directory) as entries:
                listed = sorted((e.name, e.is_dir(follow_symlinks=False)) for e in entries)
        except OSError as exc:
            record_walk_error(directory, exc)
            continue
        entered: list[Path] = []
        for name, is_directory in listed:
            if not is_directory:
                if predicate(name):
                    results.append(directory / name)
            elif not _is_skipped(directory / name, project_path, exclude_paths):
                entered.append(directory / name)
        pending.extend(reversed(entered))
    return results


def walk_project_files(
    project_path: Path,
    filename: str,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Walk ``project_path`` returning every path to a file named ``filename``.

    Exact-match form. For glob-style matching (e.g. ``requirements*.txt``)
    use :func:`walk_project_files_matching` with a predicate.

    Returns paths in top-down order (root first, then depth-first, files
    within each directory sorted by name), so the root manifest — if
    present — sorts ahead of nested ones and ties resolve deterministically
    on every filesystem.
    """
    cached = _cached_project_files(project_path, exclude_paths)
    if cached is not None:
        return [path for path in cached if path.name == filename]
    return _walk(project_path, lambda fname: fname == filename, exclude_paths=exclude_paths)


def walk_project_files_matching(
    project_path: Path,
    name_predicate: Callable[[str], bool],
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> list[Path]:
    """Walk ``project_path`` returning every file whose basename matches the predicate.

    Used by ecosystems that look for multiple filename shapes (e.g.
    Python's ``requirements*.txt`` and ``*-requirements.txt``). Same skip
    behavior as :func:`walk_project_files`.
    """
    cached = _cached_project_files(project_path, exclude_paths)
    if cached is not None:
        return [path for path in cached if name_predicate(path.name)]
    return _walk(project_path, name_predicate, exclude_paths=exclude_paths)
