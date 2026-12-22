"""Evaluate MSBuild files as far as their own text decides the outcome.

MSBuild goes over a project twice. The first pass reads every property, in the
project file and in each file imported into it, at the point where the import
stands; a later definition replaces an earlier one. The second pass reads the
items, which see the properties as the first pass left them. An
:class:`Evaluation` does the same for the files it is given.

What the text does not decide is kept open:

* A property that no file sets stays in a value as ``$(Name)``.
* A definition under a ``Condition`` that cannot be evaluated is one more
  possible value beside the earlier ones. A value that names such a property
  has several readings too.
* An ``<Import>`` that cannot be followed is a gap on the file that holds it.

Names of elements, attributes, properties, and metadata are compared in lower
case, as MSBuild compares the last two without regard to case.
"""

from __future__ import annotations

import itertools
import math
import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import TypeVar
from xml.etree.ElementTree import Element  # nosec B405

from defusedxml import ElementTree as DefusedET

from licenseal.discovery._read import (
    followed_inside,
    read_xml_bytes,
    record_parse_failure,
    record_unfollowed_reference,
    rejected_path_reference,
)
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE
from licenseal.models import strip_url_credentials

# The namespace of project files written before the SDK style, which has none.
_NAMESPACE = "{http://schemas.microsoft.com/developer/msbuild/2003}"

# Stands for the scanned directory at the start of a path that MSBuild would
# give in full (``$(MSBuildThisFileDirectory)``). An XML document cannot hold
# this character, so no path that a file writes passes for one of these.
SCAN_ROOT = "\0"

# The item types that declare a dependency or a version.
_ITEM_KINDS = frozenset(
    {"packagereference", "packageversion", "globalpackagereference", "projectreference"}
)

# The most readings one value has. A version that a build chooses by its
# target framework has one per framework.
MOST_READINGS = 32
_Reading = TypeVar("_Reading", bound="str | None")

_PARENTHESIS_RE = re.compile(r"[()]")

# A condition that is one comparison: a quoted text or a bare word on each side.
_COMPARISON_RE = re.compile(r"\s*('[^']*'|[^\s'=!]+)\s*([=!])=\s*('[^']*'|[^\s'=!]+)\s*")
# Properties whose value is chosen when a build is started, whatever default a
# file gives them.
_CHOSEN_BY_THE_BUILD = frozenset({"configuration", "platform"})
# A value of nothing but properties that no file sets. It is empty in a build
# that is not given them. Those that a build chooses are always given.
_UNSET_RE = re.compile(
    r"(?:\$\((?!(?:configuration|platform|targetframework)\))\w+\))+", re.IGNORECASE
)

# What a comparison takes for a boolean or a number.
_BOOLEANS = {
    **dict.fromkeys(("true", "on", "yes", "!false", "!off", "!no"), "true"),
    **dict.fromkeys(("false", "off", "no", "!true", "!on", "!yes"), "false"),
}
_HEXADECIMAL_RE = re.compile(r"0x0*[0-9a-f]{1,8}")
_DECIMAL_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")

# A path into the installed toolchain, whose files declare no package of the
# project.
_TOOLCHAIN_RE = re.compile(
    r"\$\((?:MSBuild(?!Project|Startup|ThisFile)\w*|VSToolsPath)\)", re.IGNORECASE
)
_TOOLCHAIN_SDK = "microsoft.net.sdk"

# The property functions that look for a file in a directory and those above
# it, with the positions of the file name and of the directory among their
# arguments.
_FILE_ABOVE = {
    "[msbuild]::getpathoffileabove": (0, 1),
    "[msbuild]::getdirectorynameoffileabove": (1, 0),
}


_FILE_NAME_RE = re.compile(r"[\w.-]+")


@lru_cache(maxsize=1024)
def local_name(tag: str) -> str:
    """The name of an element in lower case, without the MSBuild namespace."""
    return tag.removeprefix(_NAMESPACE).lower()


def attribute(element: Element, name: str) -> str:
    """The attribute ``name`` (in lower case) of ``element``, or ``""``."""
    for key, value in element.items():
        if key.lower() == name:
            return value.strip()
    return ""


def read_document(path: Path) -> Element | None:
    """The root element of an MSBuild file; one that cannot be read or parsed is a gap."""
    raw = read_xml_bytes(path)
    if raw is None:
        return None
    try:
        return DefusedET.fromstring(raw)
    except Exception:  # noqa: BLE001 - defusedxml raises many entity classes
        record_parse_failure(path, "XML")
        return None


def split_list(value: str) -> list[str]:
    """The entries of a list that MSBuild writes with semicolons."""
    return [entry for part in value.split(";") if (entry := part.strip())]


def _add_reading(
    held: dict[_Reading, None], values: Iterable[_Reading], holds: bool | None
) -> None:
    """Take a definition of ``values`` into the readings ``held``, in place.

    ``holds`` is what its condition comes to: a definition that applies
    replaces the readings, one that may apply adds to them.
    """
    if holds:
        held.clear()
    if holds is not False:
        held.update(dict.fromkeys(values))


def _looks_for_a_file(element: Element) -> bool:
    """Whether the ``Condition`` of an element makes it depend on a file being there."""
    return "exists(" in attribute(element, "condition").lower()


def _both(first: bool | None, second: bool | None) -> bool | None:
    """Whether two conditions hold together, ``None`` when that is not known."""
    if first is False or second is False:
        return False
    return None if first is None or second is None else True


# A file that every project imports is evaluated once for each of them, and its
# conditions and values are the same text every time.
@lru_cache(maxsize=4096)
def _comparison(condition: str) -> tuple[str, bool, str] | bool | None:
    """A condition that is one comparison: its two sides, and whether they are to be equal.

    ``True`` and ``False`` for a condition that says so, ``None`` for one that
    is not evaluated.
    """
    if condition.lower() in ("", "true", "false"):
        return condition.lower() != "false"
    match = _COMPARISON_RE.fullmatch(condition)
    return match and (match[1].strip("'"), match[2] == "=", match[3].strip("'"))


def _compared(value: str) -> str | float:
    """``value`` as a comparison takes it: ``8.0`` is ``8``, ``On`` is ``true``.

    MSBuild compares two numbers as numbers, then two booleans as booleans,
    and anything else as text without regard to case. A version of three
    parts is text.
    """
    value = value.lower()
    if value in _BOOLEANS:
        return _BOOLEANS[value]
    if _HEXADECIMAL_RE.fullmatch(value):
        # A signed number of 32 bits.
        number = int(value, 16)
        return float(number - (number >> 31 << 32))
    if _DECIMAL_RE.fullmatch(value) and math.isfinite(float(value)):
        return float(value)
    return value


@lru_cache(maxsize=4096)
def _pieces(value: str) -> tuple[tuple[str, bool], ...]:
    """``value`` in pieces, each with whether it is the inside of a ``$(…)``.

    A ``$(`` that is not closed is text, and so is everything behind it.
    """
    out: list[tuple[str, bool]] = []
    at = 0
    while (start := value.find("$(", at)) >= 0:
        depth = 0
        for parenthesis in _PARENTHESIS_RE.finditer(value, start):
            depth += 1 if parenthesis[0] == "(" else -1
            if not depth:
                break
        else:
            break
        out += (value[at:start], False), (value[start + 2 : parenthesis.start()], True)
        at = parenthesis.end()
    out.append((value[at:], False))
    return tuple(piece for piece in out if piece[0])


class Files:
    """The MSBuild files of one scan: each imported one is read once, whatever imports it."""

    def __init__(self, scan_root: Path) -> None:
        """``scan_root`` is the scanned directory."""
        self.scan_root = scan_root
        self._documents: dict[Path, Element | None] = {}
        self._there: dict[Path, bool] = {}

    def document(self, path: Path) -> Element | None:
        """:func:`read_document`, remembered."""
        if path not in self._documents:
            self._documents[path] = read_document(path)
        return self._documents[path]

    def is_there(self, path: Path) -> bool:
        """Whether there is something at ``path``.

        In the scanned directory, no link that leads out of it is followed.
        """
        if path not in self._there:
            try:
                if path.is_relative_to(self.scan_root):
                    root = self.scan_root.resolve()
                    inside = followed_inside(root / path.relative_to(self.scan_root), root)
                    self._there[path] = inside is not None
                else:
                    path.stat(follow_symlinks=False)
                    self._there[path] = True
            except (OSError, ValueError):
                # Nothing there, or a path that the filesystem does not take.
                self._there[path] = False
        return self._there[path]

    def written(self, path: Path) -> str:
        """``path`` as an evaluation writes it, from :data:`SCAN_ROOT`."""
        return SCAN_ROOT + os.path.relpath(path, self.scan_root).replace("\\", "/")


@dataclass(frozen=True)
class _File:
    """A file in an evaluation."""

    path: Path
    # The file that the evaluation was given, when this one is imported.
    source: Path
    # The properties that say where the file is.
    place: dict[str, str]


@dataclass(frozen=True)
class _Section:
    """The children of an element that are still to be read."""

    elements: Iterator[Element]
    file: _File
    # Whether the conditions around them hold.
    holds: bool | None
    # Whether one of those conditions looks for a file.
    optional: bool = False


@dataclass(frozen=True)
class Item:
    """An item that declares a dependency or a version."""

    kind: str
    element: Element
    # The conditions of the item and of its group.
    conditions: tuple[str, str]
    # Whether the conditions around the group hold.
    around: bool | None
    file: _File

    @property
    def is_update(self) -> bool:
        """Whether it changes items that are there and adds none."""
        return not attribute(self.element, "include")

    @property
    def spec(self) -> str:
        """What it names, as written."""
        return attribute(self.element, "include") or attribute(self.element, "update")


class Evaluation:
    """The properties and the items of a project."""

    def __init__(
        self, files: Files, project: Path | None = None, *, per_framework: bool = False
    ) -> None:
        """``project`` is the project file, ``None`` when only shared files are evaluated.

        ``per_framework`` is for a project that :attr:`targets_several`
        frameworks: the target framework is then one of them, not the one
        that a file sets.
        """
        self._files = files
        self._chosen = _CHOSEN_BY_THE_BUILD | ({"targetframework"} if per_framework else set())
        self._properties: dict[str, dict[str, None]] = {}
        # The files read, each with whether its definitions apply.
        self._read: set[tuple[Path, bool]] = set()
        self.items: list[Item] = []
        if project is not None:
            directory = files.written(project.parent)
            for name, value in {
                "msbuildprojectdirectory": directory,
                "msbuildprojectextension": project.suffix,
                "msbuildprojectfile": project.name,
                "msbuildprojectfullpath": f"{directory}/{project.name}",
                "msbuildprojectname": project.stem,
                "projectdir": f"{directory}/",
            }.items():
                self._properties[name] = {value: None}

    @property
    def paths(self) -> set[Path]:
        """Every file that was read."""
        return {path for path, _ in self._read}

    @property
    def targets_several(self) -> bool:
        """Whether a build evaluates the project per target framework, though a file sets one.

        A restore goes by ``TargetFrameworks`` when that has a value, and
        gives the project each of them in turn.
        """
        return "targetframework" in self._properties and any(
            self._properties.get("targetframeworks", ())
        )

    def add(self, path: Path, root: Element, *, follow_imports: bool = True) -> None:
        """Read the properties of a file and of what it imports, and collect the items.

        The files are to be added in the order a build imports them. The
        items are attributed to ``path``, also those of an imported file.
        """
        if (path, True) in self._read:
            return
        # A stack in place of recursion: how deep files nest comes from them.
        stack = [self._section(path, path, root, True)]
        while stack:
            section = stack[-1]
            element = next(section.elements, None)
            if element is None:
                stack.pop()
                continue
            match local_name(element.tag):
                case "propertygroup":
                    self._set_properties(element, section)
                case "itemgroup":
                    self._collect_items(element, section)
                case "choose":
                    stack.extend(reversed(self._branches(element, section)))
                case "importgroup":
                    holds = _both(section.holds, self._holds(element, section.file))
                    optional = _looks_for_a_file(element)
                    stack.append(_Section(iter(element), section.file, holds, optional))
                case "import" if follow_imports:
                    stack.extend(reversed(self._imported(element, section)))

    def applies(self, item: Item) -> bool | None:
        """Whether the conditions of an item hold, ``None`` when the files do not say."""
        holds = item.around
        for condition in item.conditions:
            holds = _both(holds, self._evaluate(condition, item.file))
        return holds

    def expand(self, value: str, item: Item) -> tuple[str, ...]:
        """Every reading of a value that belongs to ``item``."""
        return self._expand(value, item.file)

    def metadata(self, item: Item, name: str) -> dict[str | None, None]:
        """Every reading of the metadata ``name`` (in lower case) of ``item``.

        Metadata is written as an attribute or as a child element. ``None``
        is the reading in which the item does not set it.
        """
        held: dict[str | None, None] = {None: None}
        definitions: list[tuple[str, bool | None]] = [
            (value.strip(), True) for key, value in item.element.items() if key.lower() == name
        ]
        definitions.extend(
            ((child.text or "").strip(), self._holds(child, item.file))
            for child in item.element
            if local_name(child.tag) == name
        )
        for written, holds in definitions:
            # A path says nothing here, so one keeps the text it was written as.
            readings = (
                written if SCAN_ROOT in value else value
                for value in self._expand(written, item.file)
            )
            _add_reading(held, readings, holds)
        return held

    def _section(self, path: Path, source: Path, root: Element, holds: bool | None) -> _Section:
        """The content of a file, which counts as read from here on."""
        self._read.add((path, holds is not False))
        directory = self._files.written(path.parent)
        place = {
            "msbuildthisfile": path.name,
            "msbuildthisfiledirectory": f"{directory}/",
            "msbuildthisfileextension": path.suffix,
            "msbuildthisfilefullpath": f"{directory}/{path.name}",
            "msbuildthisfilename": path.stem,
        }
        return _Section(iter(root), _File(path, source, place), holds)

    def _set_properties(self, group: Element, section: _Section) -> None:
        """Read the definitions of a ``<PropertyGroup>``."""
        holds = _both(section.holds, self._holds(group, section.file))
        if holds is False:
            return
        for element in group:
            name = local_name(element.tag)
            applies = _both(holds, self._holds(element, section.file))
            if applies is False or name in self._chosen:
                continue
            values = self._expand((element.text or "").strip(), section.file)
            held = self._properties.setdefault(name, {})
            _add_reading(held, values, applies)
            if len(held) > MOST_READINGS:
                self._properties[name] = {f"$({name})": None}

    def _collect_items(self, group: Element, section: _Section) -> None:
        """Keep the items of an ``<ItemGroup>`` that declare something."""
        around = attribute(group, "condition")
        for element in group:
            kind = local_name(element.tag)
            if kind in _ITEM_KINDS:
                conditions = (attribute(element, "condition"), around)
                self.items.append(Item(kind, element, conditions, section.holds, section.file))

    def _branches(self, choose: Element, section: _Section) -> list[_Section]:
        """The branches of a ``<Choose>``, of which a build takes the first that holds."""
        out: list[_Section] = []
        reached = section.holds
        for branch in choose:
            holds = self._holds(branch, section.file)
            out.append(_Section(iter(branch), section.file, _both(reached, holds)))
            if holds is not False:
                reached = False if holds else _both(reached, None)
        return out

    def _imported(self, element: Element, section: _Section) -> list[_Section]:
        """The files that an ``<Import>`` names. One that is not followed is a gap.

        One whose condition does not hold is read too, for the dependencies
        it declares; what it defines does not apply. A file of the installed
        toolchain is left out: it declares no dependency of the project.
        """
        sdk = attribute(element, "sdk")
        if sdk.lower().startswith(_TOOLCHAIN_SDK):
            return []
        file = section.file
        holds = _both(section.holds, self._holds(element, file))
        written = attribute(element, "project")
        out: list[_Section] = []
        for target in dict.fromkeys(
            entry for value in self._expand(written, file) for entry in split_list(value)
        ):
            if _TOOLCHAIN_RE.match(target):
                continue
            why = "is a file of another SDK" if sdk else self._why_not_located(target)
            path = None if why else self._path(target, file)
            if path is not None and not self._files.is_there(path):
                path = None
                if "*" in target or "?" in target:
                    why = "is a pattern"
                elif not (section.optional or _looks_for_a_file(element)):
                    why = "is not there"
            if why and holds is not False:
                # Before the cut, which can leave a password without its host.
                shown = strip_url_credentials(written)
                shown = shown if len(shown) <= 100 else f"{shown[:100]}..."
                record_unfollowed_reference(file.path, shown, why)
            if path is None or (path, holds is not False) in self._read:
                continue
            root = self._files.document(path)
            if root is not None:
                out.append(self._section(path, file.source, root, holds))
        return out

    @staticmethod
    def _why_not_located(written: str) -> str:
        """Why the place of the path ``written`` is not known, ``""`` when it is."""
        if len(written) > LONGEST_NAMED_VALUE:
            return "is too long"
        if "$(" in written or SCAN_ROOT in written[1:]:
            return "holds a property that is not known"
        return ""

    def _path(self, written: str, file: _File) -> Path | None:
        """The path that ``written`` names in ``file``, ``None`` for one that is not followed."""
        directory = file.path.parent
        if written.startswith(SCAN_ROOT):
            directory, written = self._files.scan_root, written[1:]
        if rejected_path_reference(file.path, written):
            return None
        return Path(os.path.normpath(directory / written.replace("\\", "/")))

    def _holds(self, element: Element, file: _File) -> bool | None:
        """Whether the ``Condition`` of an element holds, ``None`` when the files do not say."""
        return self._evaluate(attribute(element, "condition"), file)

    def _evaluate(self, condition: str, file: _File) -> bool | None:
        """Whether a condition holds, ``None`` when the files do not say."""
        comparison = _comparison(condition)
        if not isinstance(comparison, tuple):
            return comparison
        left, equal, right = comparison
        readings, others = self._expand(left, file), self._expand(right, file)
        if others == ("",):
            readings = tuple("" if _UNSET_RE.fullmatch(value) else value for value in readings)
        if any("$(" in value for value in (*readings, *others)):
            return None
        first, second = set(map(_compared, readings)), set(map(_compared, others))
        if first.isdisjoint(second):
            return not equal
        return equal if len(first) == len(second) == 1 else None

    def _expand(self, value: str, file: _File, *, functions: bool = True) -> tuple[str, ...]:
        """Every reading of ``value``, with the properties that are known now filled in.

        A value with too many readings, or one that grows too long, is
        returned as written.
        """
        if "$(" not in value:
            return (value,)
        choices: list[list[str]] = []
        readings = 1
        for piece, is_expression in _pieces(value):
            choices.append(self._look_up(piece, file, functions) if is_expression else [piece])
            readings *= len(choices[-1])
            if readings > MOST_READINGS:
                return (value,)
        if sum(max(map(len, choice)) for choice in choices) > LONGEST_NAMED_VALUE:
            return (value,)
        return tuple(dict.fromkeys(map("".join, itertools.product(*choices))))

    def _look_up(self, expression: str, file: _File, functions: bool) -> list[str]:
        """What the inside of a ``$(…)`` stands for, itself when that is not known."""
        name = expression.strip().lower()
        if name in file.place:
            return [file.place[name]]
        if name in self._properties:
            return list(self._properties[name])
        found = self._file_above(expression, file) if functions else None
        return [f"$({expression})" if found is None else found]

    def _file_above(self, expression: str, file: _File) -> str | None:
        """The value of a property function of :data:`_FILE_ABOVE`, ``None`` for any other."""
        function, _, rest = expression.partition("(")
        positions = _FILE_ABOVE.get(function.strip().lower())
        if positions is None:
            return None
        arguments = [
            part.strip().strip("'\"") for part in rest.rstrip().removesuffix(")").split(",")
        ]
        # Without the second argument, the search starts beside the file.
        name, start = ((*arguments, "")[position] for position in positions)
        starts = self._expand(start, file, functions=False)
        if len(starts) > 1 or self._why_not_located(starts[0]) or not _FILE_NAME_RE.fullmatch(name):
            return None
        directory = self._path(starts[0], file)
        if directory is None:
            return None
        for holder in (directory, *directory.parents):
            if self._files.is_there(holder / name):
                return self._files.written(holder if positions[0] else holder / name)
        return ""
