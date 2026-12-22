"""Discover Python dependencies from setup.cfg files."""

from __future__ import annotations

import configparser
from collections import ChainMap
from collections.abc import Callable, Mapping, MutableMapping
from functools import cache, partial
from itertools import chain
from pathlib import Path
from typing import cast

from licenseal.discovery._read import (
    decode_text,
    record_parse_failure,
    record_unread_declaration,
)
from licenseal.discovery._walk import walk_project_files
from licenseal.discovery.python import (
    group_for,
    parse_requirement,
    project_license,
    requirement_dependency,
    requirement_lines,
    with_own_extras,
)
from licenseal.discovery.python.requirements import RequirementsFiles
from licenseal.models import Dependency, DependencyGroup, Ecosystem

# What starts an option value that names files instead of listing requirements.
_FILE_DIRECTIVE = "file:"

# How much the references of one file may expand to, in characters. Options
# that refer to each other several times over multiply at every level.
_MAX_EXPANDED = 1_000_000


class _LimitedValues(ChainMap[str, str]):
    """The values a reference can name, up to ``_MAX_EXPANDED`` characters in all."""

    left = _MAX_EXPANDED

    def __getitem__(self, key: str) -> str:
        """The value of the option ``key``, unless the references read so far reach the limit."""
        value = super().__getitem__(key)
        self.left -= len(value) + 1
        if self.left < 0:
            raise configparser.InterpolationError(key, "", "expands to too much")
        return value


class _Interpolation(configparser.BasicInterpolation):
    """``%(name)s`` references as setuptools reads them, with a limit on what they expand to."""

    def __init__(self) -> None:
        """Start with nothing expanded; one instance reads one file."""
        self._values = _LimitedValues()

    def before_get(
        self,
        parser: MutableMapping[str, Mapping[str, str]],
        section: str,
        option: str,
        value: str,
        defaults: Mapping[str, str],
    ) -> str:
        """``value`` with its references expanded."""
        self._values.maps[0] = cast("MutableMapping[str, str]", defaults)
        return super().before_get(parser, section, option, value, self._values)


def _load_ini(setup_cfg: Path) -> configparser.ConfigParser | None:
    """The parsed file, or ``None`` when it cannot be read or parsed (a gap)."""
    text = decode_text(setup_cfg)
    if text is None:
        return None
    config = configparser.ConfigParser(interpolation=_Interpolation())
    try:
        config.read_string(text)
    except configparser.Error:
        record_parse_failure(setup_cfg, "INI")
        return None
    return config


def _spellings(config: configparser.ConfigParser, name: str) -> list[str]:
    """The options of ``[options]`` that are the one called ``name``, as the file writes them.

    setuptools reads a dash in the name of an option as an underscore.
    """
    options = config.options("options") if config.has_section("options") else []
    return [option for option in options if option.replace("-", "_") == name]


def _option(config: configparser.ConfigParser, name: str) -> str:
    """The value of an option of ``[options]``, ``""`` when the file does not set it.

    Of two spellings of one option, the last in the file counts.
    """
    spellings = _spellings(config, name)
    return config.get("options", spellings[-1]) if spellings else ""


def _parse_setup_cfg(
    setup_cfg: Path, source: str, scan_root: Path, files: RequirementsFiles
) -> list[Dependency]:
    """Parse a single setup.cfg file into Dependencies."""
    config = _load_ini(setup_cfg)
    if config is None:
        return []
    try:
        # Values are interpolated when read, so a stray ``%`` raises here
        # rather than in ``read_string``.
        name = config.get("metadata", "name", fallback="")
        install_requires = _option(config, "install_requires")
        tests_require = _option(config, "tests_require")
        extras_require = (
            config.items("options.extras_require")
            if config.has_section("options.extras_require")
            else []
        )
        if _option(config, "extras_require") or config.has_section("options.extras-require"):
            # setuptools refuses to build a project that has either.
            record_unread_declaration(setup_cfg, "extras outside of [options.extras_require]")
    except configparser.InterpolationError:
        record_parse_failure(setup_cfg, "INI")
        return []

    # Many options can hold one list, by reference: each line is read once.
    requirement = cache(
        partial(requirement_dependency, source=source, manifest=setup_cfg, scan_root=scan_root)
    )
    main = _option_deps(install_requires, DependencyGroup.PROD, setup_cfg, requirement, files)
    tests = _option_deps(tests_require, DependencyGroup.DEV, setup_cfg, requirement, files)
    extras: dict[str, list[list[Dependency]]] = {}
    for extra, value in extras_require:
        required = _option_deps(value, group_for(extra), setup_cfg, requirement, files)
        extras.setdefault(Ecosystem.PYTHON.identity(extra), []).extend(required)
    owners = {Ecosystem.PYTHON.identity(name)}
    return with_own_extras(main, chain(tests, *extras.values()), owners, extras, setup_cfg)


def _option_deps(
    value: str,
    group: DependencyGroup,
    setup_cfg: Path,
    requirement: Callable[[str, DependencyGroup], Dependency | None],
    files: RequirementsFiles,
) -> list[list[Dependency]]:
    """The dependencies one option value declares, read as setuptools reads it.

    ``requirement`` reads one requirement, and ``files`` a file that holds
    some. The result is one list, or one for each file read.

    A value that starts with ``file:`` names the files that hold the
    requirements, separated by commas, on one line or several, and relative
    to the directory of the setup.cfg. Each is read like a ``-r`` include of
    a requirements file. (``file://`` starts a URL, which is a requirement.)

    Any other value lists requirements: one to a line, or, on a single line,
    separated by ``;``. A single line that is one requirement with an
    environment marker is read as that.
    """
    value = value.strip()
    if value.startswith(_FILE_DIRECTIVE) and not value.startswith("file://"):
        names = [name.strip() for name in value[len(_FILE_DIRECTIVE) :].split(",")]
        named = [files.referenced(setup_cfg, name, group) for name in names if name]
        return list(chain(*named))
    if "\n" not in value and parse_requirement(value) is None:
        value = value.replace(";", "\n")
    found = [requirement(line, group) for line in requirement_lines(value)]
    return [[dep for dep in found if dep is not None]]


def discover_setup_cfg_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    files: RequirementsFiles | None = None,
) -> list[Dependency]:
    """Discover dependencies from every setup.cfg in the project tree.

    Walks recursively (mirroring the other Python manifest walkers) so a
    nested legacy package's ``setup.cfg`` is covered. Each emitted dep carries
    the project-relative path of its declaring file in ``source``. ``files``
    holds the requirements files the scan has read so far.
    """
    files = files or RequirementsFiles(project_path)
    deps: list[Dependency] = []
    for setup_cfg in walk_project_files(project_path, "setup.cfg", exclude_paths=exclude_paths):
        # Paths come from os.walk rooted at project_path, so relative_to is safe.
        source = setup_cfg.relative_to(project_path).as_posix()
        deps.extend(_parse_setup_cfg(setup_cfg, source, project_path, files))
    return deps


def declared_options(setup_cfg: Path) -> set[str]:
    """Which of ``install_requires`` and ``extras_require`` a setup.cfg holds.

    Both when the file cannot be read, which is a gap of its own.
    """
    options = {"install_requires", "extras_require"}
    config = _load_ini(setup_cfg)
    if config is None:
        return options
    sections = {section.replace("-", "_") for section in config.sections()}
    return {
        option
        for option in options
        if _spellings(config, option) or f"options.{option}" in sections
    }


def detect_project_license_setup_cfg(setup_cfg: Path) -> str:
    """Return the license one ``setup.cfg`` declares for its project, or ``""``.

    Reads ``[metadata] license`` (a raw SPDX-ish string) and falls back to
    the license classifiers in ``[metadata] classifiers`` if the bare
    license field is empty, or states no version (:func:`project_license`).

    A value is interpolated when it is read, as setuptools reads it. One that
    cannot be (a stray ``%``, as in ``license = 100% free``, or a reference
    to an option that is not there) declares no usable license. Nothing is
    recorded for it: dependency discovery reads the same file, and records a
    gap when a value it needs cannot be read.
    """
    config = _load_ini(setup_cfg)
    if config is None:
        return ""
    try:
        license_val = config.get("metadata", "license", fallback="").strip()
    except configparser.InterpolationError:
        return ""
    try:
        classifiers = config.get("metadata", "classifiers", fallback="")
    except configparser.InterpolationError:
        classifiers = ""
    # One to a line, or on a single line separated by commas.
    listed = classifiers.splitlines() if "\n" in classifiers else classifiers.split(",")
    return project_license(license_val, (line.strip() for line in listed))
