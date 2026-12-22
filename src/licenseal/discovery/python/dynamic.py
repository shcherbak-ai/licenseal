"""The dependency lists that a pyproject.toml leaves to its build backend.

``[project] dynamic`` names the fields that the backend fills in when it
builds the project. Such a list is known when a file that the scan reads
holds it: the requirements files that ``[tool.setuptools.dynamic]`` names, the
project's Poetry tables, the ``setup.cfg`` or ``setup.py`` beside the
pyproject.toml, or a lockfile that records the project's own requirements.
One that only a build plugin or its own files know is an analysis gap.
"""

from __future__ import annotations

from functools import cache
from itertools import product
from pathlib import Path

from licenseal.discovery._read import load_toml, record_unread_declaration, typed_field
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.python import setup_cfg, setup_py
from licenseal.discovery.python.lockfiles import find_python_lockfiles, locked_projects

# The lists, each with the option that holds it in setup.cfg and setup.py and
# the table that does in ``[tool.poetry]``.
_LISTS = {
    "dependencies": ("install_requires", "dependencies"),
    "optional-dependencies": ("extras_require", "extras"),
}

# The lists that a lockfile holds of a project it has an entry for. What an
# extra adds is not read as a requirement of its own from poetry.lock, and
# Pipfile.lock has no such entry.
_LOCKED = {"uv.lock": tuple(_LISTS), "poetry.lock": ("dependencies",)}

_SETUP_FILES = {
    "setup.cfg": setup_cfg.declared_options,
    "setup.py": setup_py.declared_options,
}


def _named_by_setuptools(manifest: Path, tool: dict, field: str) -> bool:
    """Whether ``[tool.setuptools.dynamic]`` names the files that hold a list, all of it."""
    setuptools = typed_field(manifest, tool, "setuptools", dict, "tool.setuptools") or {}
    section = "tool.setuptools.dynamic"
    entry = (typed_field(manifest, setuptools, "dynamic", dict, section) or {}).get(field)
    extras = field == "optional-dependencies" and isinstance(entry, dict)
    # A value of another type is a gap already.
    return entry is not None and all(
        not isinstance(files, dict) or "file" in files
        for files in (entry.values() if extras else [entry])
    )


def record_dynamic_lists(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    lockfiles_read: bool = True,
) -> None:
    """Record each dynamic list of dependencies that no file the scan reads holds.

    ``lockfiles_read`` is false for a scan that does not read lockfiles.
    """
    walked = {
        path
        for name in _SETUP_FILES
        for path in walk_project_files(project_path, name, exclude_paths=exclude_paths)
    }

    @cache
    def locked() -> set[tuple[str, str]]:
        """The directory of each project a lockfile records, with the lists that it holds."""
        found: set[tuple[str, str]] = set()
        if lockfiles_read:
            for lockfile in find_python_lockfiles(project_path, exclude_paths=exclude_paths):
                if lockfile.name in _LOCKED:
                    places = locked_projects(lockfile, project_path)
                    found.update(product(places, _LOCKED[lockfile.name]))
        return found

    for manifest in walk_project_files(project_path, "pyproject.toml", exclude_paths=exclude_paths):
        data = load_toml(manifest) or {}
        project = typed_field(manifest, data, "project", dict) or {}
        dynamic = typed_field(manifest, project, "dynamic", list, "project.dynamic") or []
        tool = typed_field(manifest, data, "tool", dict) or {}
        poetry = typed_field(manifest, tool, "poetry", dict, "tool.poetry") or {}
        fields = [
            field
            for field, (_, table) in _LISTS.items()
            if field in dynamic
            and table not in poetry
            and not _named_by_setuptools(manifest, tool, field)
        ]
        options = {
            option
            for name, declared in _SETUP_FILES.items()
            if fields and manifest.with_name(name) in walked
            for option in declared(manifest.with_name(name))
        }
        place = manifest.parent.relative_to(project_path).as_posix()
        for field in fields:
            if _LISTS[field][0] not in options and (place, field) not in locked():
                record_unread_declaration(manifest, f"a dynamic list of {field}")
