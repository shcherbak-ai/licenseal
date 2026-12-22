"""Parse Maven ``pom.xml`` files into direct ``Dependency`` entries.

A Maven project declares its direct dependencies in ``<dependencies>``
blocks of ``pom.xml``. The schema is XML with a stable namespace
(``http://maven.apache.org/POM/4.0.0``):

.. code-block:: xml

    <project xmlns="http://maven.apache.org/POM/4.0.0">
        <groupId>com.example</groupId>
        <artifactId>myproject</artifactId>
        <version>1.0.0</version>
        <parent>
            <groupId>com.example</groupId>
            <artifactId>my-parent</artifactId>
            <version>1.0.0</version>
        </parent>
        <properties>
            <lib.version>1.2.3</lib.version>
        </properties>
        <modules>
            <module>core</module>
            <module>web</module>
        </modules>
        <dependencies>
            <dependency>
                <groupId>com.example.other</groupId>
                <artifactId>some-lib</artifactId>
                <version>${lib.version}</version>
                <scope>compile</scope>
            </dependency>
        </dependencies>
        <licenses>
            <license>
                <name>Apache License, Version 2.0</name>
                <url>https://www.apache.org/licenses/LICENSE-2.0.txt</url>
            </license>
        </licenses>
    </project>

Maven's resolution model is the most complex of the ecosystems licenseal
covers — parent-POM inheritance, ``<dependencyManagement>`` version
centralization, BOM imports via ``<scope>import</scope>``, and ``${…}``
property expansion across the inheritance chain. licenseal intentionally
does NOT reimplement that resolution engine: discovery emits direct deps
with what the scanned POMs say of them, and the transitive walker offloads
full resolution to ``deps.dev``'s ``:dependencies`` endpoint (which
mirrors the algorithm ``mvn`` itself uses).

What the scanned POMs say includes what a POM inherits from the parents
that the scan reads (:class:`_PomModel`). A parent, and a BOM, that only a
registry holds is read in the next stage (``licenseal.transitive``), which
goes through every POM again with all of its parents.

XML parsing uses ``defusedxml.ElementTree`` to neutralize XML-bomb and
external-entity attack vectors — necessary because pom.xml in a scan
target is, by definition, untrusted input.

Scope-to-group mapping (per the Maven scope semantics):

* ``compile`` / ``runtime`` / empty (defaults to ``compile``) → PROD
* ``test`` / ``provided`` / ``system`` → DEV
* ``import`` → skipped entirely (a BOM-import marker, valid only inside
  ``<dependencyManagement>``; not a real dependency)

A ``system``-scoped dependency is a JAR on the local filesystem, named by
``<systemPath>``; no repository is asked for it, and a JAR is not scanned
wherever it lies. It is emitted with that path, as written, as its origin.

Profiles are unioned, not evaluated. A ``<dependency>`` declared under
``<profiles><profile><dependencies>`` is emitted like a top-level one,
with the same scope mapping, whether the profile is active by default or
activated by JDK, OS, or property. A scan cannot know which profiles a
build will activate, and a license obligation does not depend on it. A
profile's ``<properties>`` are a fallback for those dependencies only: a
name defined in the POM's own ``<properties>`` wins, and among profiles
the first definition wins.

Multi-module workspaces are detected via the in-tree ``<modules>`` graph
plus each module's own ``<artifactId>`` + ``<groupId>`` (with the Maven
spec's fallback to the parent's ``<groupId>`` when the child omits it).
Workspace-local module coordinates are filtered before emission so a
sibling reference like ``com.example:core`` in another module's pom.xml
doesn't try to register-resolve. As in Maven, a reference is to the module,
the parent, or the BOM of the tree only at the version that one has; at any
other it is to the published artifact.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from functools import cached_property, partial
from pathlib import Path
from typing import NamedTuple

from defusedxml import ElementTree as DefusedET

from licenseal.analysis.spdx import versions_stated_beside
from licenseal.discovery._origin import UNRECORDED
from licenseal.discovery._read import (
    read_xml_bytes,
    record_parse_failure,
    record_unread_declaration,
)
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE
from licenseal.discovery._walk import walk_project_files
from licenseal.models import Dependency, DependencyGroup, Ecosystem, strip_url_credentials
from licenseal.resolvers.version_selection import concrete_maven_version, satisfies

# Maven POM XML lives in this namespace (stable since Maven 2).
_POM_NS = "http://maven.apache.org/POM/4.0.0"
_POM_NS_PREFIX = "{" + _POM_NS + "}"

# ``${name}`` substitution token. Captures the inner name. Matches Maven's
# real property syntax (single ``$`` followed by ``{…}``).
_PROPERTY_RE = re.compile(r"\$\{([^}]*+)\}")

# Cap on recursive property-substitution passes. Maven's resolution is
# multi-pass (a property's value can itself reference another property —
# e.g., a BOM's ``${jackson.version.dataformat}`` expands to
# ``${jackson.version}`` which expands to ``"2.20.2"``). Single-pass
# would leave the intermediate literal behind and the version-extractor
# would route the dep to UNKNOWN. Cap is a safety net against circular
# references (``foo=${bar}; bar=${foo}``) — Maven itself caps similarly.
_MAX_PROPERTY_EXPANSION_PASSES = 5

# Cap parent-chain traversal. Maven itself permits unbounded inheritance
# but real-world chains rarely exceed 2-3 levels
# (``app → org-parent → super-parent``). A small cap also bounds the
# blast-radius of a maliciously-constructed circular parent reference
# in a scan-target POM tree.
_MAX_PARENT_DEPTH = 5

_UNREAD = "a dependency with a coordinate that is missing or holds a property that is not known"


@dataclass
class _PomDep:
    """One ``<dependency>`` entry extracted from a pom.xml.

    ``is_import`` flags BOM-import markers (``<type>pom</type>`` +
    ``<scope>import</scope>``). Per Maven semantics these belong inside
    ``<dependencyManagement>``; the parser sets the flag wherever the
    shape appears so the discovery loop filters them out regardless of
    block — they declare *managed versions for other deps*, not deps
    themselves.

    ``from_profile`` flags an entry declared inside a
    ``<profiles><profile>`` block rather than at the top level.

    ``file`` is the ``<type>`` and the ``<classifier>``. They belong to what a
    managed entry applies to: one for the test JAR of an artifact says
    nothing about its main JAR.

    ``system_path`` is the ``<systemPath>`` of a ``system``-scoped entry, as
    written.
    """

    group_id: str
    artifact_id: str
    version: str
    scope: str
    is_import: bool
    from_profile: bool = False
    file: tuple[str, str] = ("jar", "")
    system_path: str = ""


@dataclass
class _PomData:
    """Structured pom.xml content used by the discovery + license paths.

    ``path`` is the file of a POM in the scanned tree, None for one that a
    registry serves.
    """

    path: Path | None = None
    group_id: str = ""
    artifact_id: str = ""
    version: str = ""
    parent_group_id: str = ""
    parent_artifact_id: str = ""
    parent_version: str = ""
    properties: dict[str, str] = field(default_factory=dict)
    # ``<profiles><profile><properties>`` entries, first definition wins
    # across profiles. Kept apart from ``properties`` because they are only a
    # fallback: discovery consults them for profile-declared dependencies,
    # and only for names nothing else defines.
    profile_properties: dict[str, str] = field(default_factory=dict)
    # Top-level ``<dependencies>`` entries, followed by every profile's
    # (``from_profile=True``). Activation conditions are not evaluated.
    dependencies: list[_PomDep] = field(default_factory=list)
    # ``<dependencyManagement><dependencies>`` entries — managed versions
    # plus BOM-import markers (``<scope>import</scope>`` + ``<type>pom</type>``,
    # surfaced with ``is_import=True``). The discovery layer uses non-import
    # entries to resolve versions for ``<dependencies>`` whose own ``<version>``
    # was omitted (the BOM-consumer pattern); the transitive walker uses
    # both shapes when walking the parent chain for managed versions.
    managed_dependencies: list[_PomDep] = field(default_factory=list)
    # ``(name, url)`` pairs from each ``<license>`` block. The URL is
    # almost always populated in real POMs (Maven publishing guidelines
    # require it) and is the most reliable SPDX-identification path
    # when the ``<name>`` is non-canonical ("non-standard", "see
    # LICENSE", legacy publisher prose). URLs like
    # ``http://www.apache.org/licenses/LICENSE-2.0`` are structured
    # references — not prose. ``deps.dev`` only surfaces the name,
    # which is why licenseal's direct Maven Central path can recover
    # licenses ``deps.dev`` cannot.
    licenses: list[tuple[str, str]] = field(default_factory=list)


def _strip_ns(tag: str) -> str:
    """Strip any ``{namespace}`` prefix from an ElementTree tag.

    ElementTree returns tags in ``{namespace}localname`` form when a
    default namespace is declared. POMs declare the Maven namespace —
    most commonly ``http://maven.apache.org/POM/4.0.0``, but Maven 4
    POMs use ``http://maven.apache.org/POM/4.1.0`` and some legacy
    fixtures (or hand-authored test poms) declare other or no
    namespaces. Strip any ``{…}`` prefix uniformly so downstream code
    can compare against ``"dependency"`` rather than the fully-
    qualified form.
    """
    if tag.startswith("{"):
        end = tag.find("}")
        if end >= 0:
            return tag[end + 1 :]
    return tag


def _findtext(element, child_name: str) -> str:
    """Return the text content of ``<element><child_name>...</child_name></element>``, or "".

    Tolerates both namespaced (``{ns}child_name``) and bare-name children.
    Matches the first child found; ignores duplicates.
    """
    for child in element:
        if _strip_ns(child.tag) == child_name:
            return (child.text or "").strip()
    return ""


def _findall(element, child_name: str) -> list:
    """Return all direct children of ``element`` with local name ``child_name``."""
    out: list = []
    for child in element:
        if _strip_ns(child.tag) == child_name:
            out.append(child)
    return out


def _parse_pom(raw: str | bytes) -> _PomData | None:
    """Parse pom.xml content into structured data.

    Accepts raw bytes (preferred — ``fromstring`` then honors the document's
    ``<?xml … encoding="…"?>`` prolog / BOM) or already-decoded text. Uses
    ``defusedxml`` to block XML bombs and external-entity attacks.

    Returns ``None`` when the bytes aren't parseable XML (truncated, non-XML, a
    blocked entity-expansion attack, or a prolog naming an encoding the parser
    can't decode) so the caller can record it as an analysis gap. A *valid*
    document that simply isn't a ``<project>`` returns an empty ``_PomData``
    (no gap — it's well-formed, just not a POM).
    """
    try:
        root = DefusedET.fromstring(raw)
    except DefusedET.ParseError:
        return None
    except DefusedET.EntitiesForbidden:
        # Malicious POM with declared entities — refuse to parse but don't crash.
        return None
    except (ValueError, LookupError):
        # The prolog declares an encoding the parser can't decode: a multi-byte
        # one it doesn't support (``ValueError``) or a name that isn't a text
        # codec (``LookupError``).
        return None

    if _strip_ns(root.tag) != "project":
        return _PomData()

    data = _PomData()
    data.group_id = _findtext(root, "groupId")
    data.artifact_id = _findtext(root, "artifactId")
    data.version = _findtext(root, "version")

    for parent_el in _findall(root, "parent"):
        data.parent_group_id = _findtext(parent_el, "groupId")
        data.parent_artifact_id = _findtext(parent_el, "artifactId")
        data.parent_version = _findtext(parent_el, "version")
        break  # POMs have at most one <parent>

    # Per Maven spec: when a child POM omits <groupId> or <version>, those
    # are inherited from <parent>. Fill the gap so consumers see complete
    # coordinates without doing the inheritance walk themselves.
    if not data.group_id and data.parent_group_id:
        data.group_id = data.parent_group_id
    if not data.version and data.parent_version:
        data.version = data.parent_version

    for props_el in _findall(root, "properties"):
        for prop_el in props_el:
            # Every XML element has a non-empty tag, so ``_strip_ns`` always
            # returns a non-empty property name here.
            data.properties[_strip_ns(prop_el.tag)] = (prop_el.text or "").strip()
        break

    for licenses_el in _findall(root, "licenses"):
        for license_el in _findall(licenses_el, "license"):
            name = _findtext(license_el, "name")
            url = _findtext(license_el, "url")
            if name or url:
                data.licenses.append((name, url))
        break

    _collect_dependencies(root, data, from_profile=False)

    # ``<dependencyManagement><dependencies>`` — managed versions and BOM
    # markers. Same parsing shape as ``<dependencies>``; the discovery
    # layer uses this block to fill in versions for ``<dependencies>``
    # entries whose own ``<version>`` was omitted (a child POM with both
    # blocks declares the dep twice — once with version in DM, once
    # without in ``<dependencies>``). We collect from BOTH the top-level
    # ``<dependencyManagement>`` and from every ``<profiles><profile>``
    # — for license-scanning the profile-activation conditions
    # (JDK version, OS, system property) are irrelevant; any managed
    # version we can find resolves a coord that would otherwise UNKNOWN.
    _collect_managed_dependencies(root, data, from_profile=False)

    # Profiles are unioned the same way for ordinary ``<dependencies>``: a
    # dependency declared in any profile is a dependency of the project,
    # whatever activates the profile. They are appended after the top-level
    # entries, so the always-active declaration of a coordinate comes first.
    for profiles_el in _findall(root, "profiles"):
        for profile_el in _findall(profiles_el, "profile"):
            _collect_managed_dependencies(profile_el, data, from_profile=True)
            _collect_dependencies(profile_el, data, from_profile=True)
            for props_el in _findall(profile_el, "properties"):
                for prop_el in props_el:
                    data.profile_properties.setdefault(
                        _strip_ns(prop_el.tag), (prop_el.text or "").strip()
                    )
                break
        break

    return data


def _collect_dependencies(parent_el, data: _PomData, *, from_profile: bool) -> None:
    """Append every ``<dependencies><dependency>`` entry directly under
    ``parent_el`` to ``data.dependencies``.

    ``parent_el`` is either the ``<project>`` root or a ``<profile>``
    element; ``from_profile`` records which, so discovery knows which
    entries may fall back to profile ``<properties>``.
    """
    for deps_el in _findall(parent_el, "dependencies"):
        data.dependencies += _read_dependencies(deps_el, from_profile=from_profile)
        break


def _read_dependencies(deps_el, *, from_profile: bool) -> Iterator[_PomDep]:
    """The entries of a ``<dependencies>`` element."""
    for dep_el in _findall(deps_el, "dependency"):
        scope = _findtext(dep_el, "scope")
        dep_type = _findtext(dep_el, "type")
        yield _PomDep(
            group_id=_findtext(dep_el, "groupId"),
            artifact_id=_findtext(dep_el, "artifactId"),
            version=_findtext(dep_el, "version"),
            scope=scope,
            is_import=scope == "import" and dep_type == "pom",
            from_profile=from_profile,
            file=(dep_type or "jar", _findtext(dep_el, "classifier")),
            system_path=_findtext(dep_el, "systemPath"),
        )


def _collect_managed_dependencies(parent_el, data: _PomData, *, from_profile: bool) -> None:
    """Append every ``<dependencyManagement><dependencies><dependency>``
    entry under ``parent_el`` to ``data.managed_dependencies``.

    ``parent_el`` is either the ``<project>`` root (top-level DM) or a
    ``<profile>`` element (profile-conditional DM). Same parsing shape
    in both contexts; we coalesce the lot so the resolver's DM lookup
    has one flat list to search.
    """
    for dm_el in _findall(parent_el, "dependencyManagement"):
        for deps_el in _findall(dm_el, "dependencies"):
            data.managed_dependencies += _read_dependencies(deps_el, from_profile=from_profile)
            break
        break


def _project_properties(
    pom: _PomData,
    inherited_props: dict[str, str] | None = None,
) -> dict[str, str]:
    """What each ``${…}`` of ``pom`` stands for.

    The coordinates of the project and of its parent, which Maven exposes as
    ``project.version``, ``pom.version``, and ``version`` alike
    (``project.parent.groupId``, …), and the ``<properties>`` of the POM,
    with those of ``inherited_props`` that it does not define itself.
    A property has no say in what a name with a prefix stands for, and comes
    before a coordinate named without one, as in Maven's interpolation.

    A version of the project can hold a property itself (the CI-friendly
    ``${revision}``), often one that a parent defines, so it is expanded
    first: an entry for ``${project.version}`` has no value otherwise.
    """
    named = {**(inherited_props or {}), **pom.properties}
    coordinates = {
        "groupId": pom.group_id,
        "artifactId": pom.artifact_id,
        "version": _expand_properties(pom.version, named),
        "parent.groupId": pom.parent_group_id,
        "parent.artifactId": pom.parent_artifact_id,
        "parent.version": _expand_properties(pom.parent_version, named),
    }
    # A POM without a parent has no such property.
    stated = {name: value for name, value in coordinates.items() if value}
    prefixed = {
        f"{prefix}.{name}": value for prefix in ("project", "pom") for name, value in stated.items()
    }
    return {**stated, **named, **prefixed}


def _expand_properties(value: str, props: dict[str, str]) -> str:
    """``value`` with its ``${name}`` tokens expanded, or as it is when that is too long."""
    expanded = _expand(value, props)
    return value if expanded is None else expanded


def _expand(value: str, props: dict[str, str]) -> str | None:
    """Expand ``${name}`` tokens against ``props``, recursively up to
    :data:`_MAX_PROPERTY_EXPANSION_PASSES` passes.

    Multi-pass handles nested references — a property whose value is
    itself another ``${…}`` reference (e.g., a BOM's DM entry version
    ``${jackson.version.dataformat}`` whose property body is
    ``${jackson.version}`` whose body is the literal ``"2.20.2"``).
    Single-pass would leave the intermediate literal in place and the
    version-extractor would route the dep to UNKNOWN.

    Unresolved tokens (referencing a property not in ``props`` —
    typically one defined in an external parent POM) are left literal.
    The downstream version-extractor rejects literal ``${…}`` tokens and
    emits UNKNOWN, which is the correct posture: licenseal can't know
    which version the full Maven resolver would pick without the parent
    chain.

    Termination: stops early when a pass produces no change (fixed point)
    or after the cap (catches circular references like ``foo=${bar};
    bar=${foo}``). A property that refers to itself several times would grow
    with each pass, to more than any memory holds. ``None`` for a value that
    expands past :data:`LONGEST_NAMED_VALUE`: no coordinate is as long.
    """
    expanded = value
    for _ in range(_MAX_PROPERTY_EXPANSION_PASSES):
        # Behind the last ``}`` no token ends, and a search for one there
        # would run to the end of the text from every ``${``.
        end = expanded.rfind("}") + 1
        # The odd ones are the names of the tokens.
        parts = _PROPERTY_RE.split(expanded[:end])
        if len(parts) == 1:
            break
        for at in range(1, len(parts), 2):
            parts[at] = props.get(parts[at], f"${{{parts[at]}}}")
        parts.append(expanded[end:])
        if sum(map(len, parts)) > LONGEST_NAMED_VALUE:
            return None
        previous, expanded = expanded, "".join(parts)
        if expanded == previous:
            break
    return expanded


def _scope_to_group(scope: str) -> DependencyGroup:
    """Map a Maven dependency scope to ``DependencyGroup``.

    Per the Maven Dependency Mechanism docs:

    * ``compile`` (default when ``<scope>`` is omitted) — shipped, transitive: PROD
    * ``runtime`` — shipped at runtime, transitive: PROD
    * ``test`` — test-only, non-transitive: DEV
    * ``provided`` — compile-time only (Servlet API, JDK modules, …), non-
      transitive at runtime: DEV (the consumer ships their own provider)
    * ``system`` — deprecated, local-filesystem JAR: DEV (compile-time only,
      same posture as ``provided``)
    * ``import`` — BOM marker, only valid in ``<dependencyManagement>`` —
      handled separately (skipped from emission entirely)
    """
    if scope in ("test", "provided", "system"):
        return DependencyGroup.DEV
    return DependencyGroup.PROD


def _is_test_fixture_pom(pom_path: Path) -> bool:
    """True if ``pom_path`` lives under a Maven test/IT fixtures directory.

    ``pom_path`` is relative to the scanned directory: where that one lies
    says nothing about its files.

    Maven convention: ``src/test/`` for unit-test fixtures, ``src/it/``
    for integration-test fixtures. POMs under these paths are test data
    — frequently declaring fake or intentionally-colliding coordinates
    (some projects ship fixtures whose ``<artifactId>`` collides with
    the real reactor root). They must be excluded from the workspace-
    local parent-chain index, otherwise the walker can land on a fixture
    instead of the real reactor sibling and the DM search returns empty.
    """
    parts = pom_path.parts
    return any(parts[i] == "src" and parts[i + 1] in ("test", "it") for i in range(len(parts) - 1))


# An artifact and which file of it: a managed entry applies to one of them.
_ManagedKey = tuple[str, str, tuple[str, str]]


class _Managed(NamedTuple):
    """What a ``<dependencyManagement>`` entry gives a dependency that leaves it open."""

    version: str
    scope: str = ""
    system_path: str = ""


@dataclass
class _PomModel:
    """A POM merged with its parents, as Maven builds the model of a project.

    ``levels`` is the POM and its parents, nearest first. Maven inherits
    first and expands afterwards: what a nearer level declares replaces the
    same thing further up, and a ``${…}`` of any level, a parent's
    ``<dependencyManagement>`` included, has the value it has for the POM
    itself. A project that sets a property its parent uses gets its own value.
    """

    levels: list[_PomData]

    @property
    def unread_parent(self) -> str:
        """The coordinate of the parent that the last level names, or ``""`` when it has none."""
        last = self.levels[-1]
        named = (last.parent_group_id, last.parent_artifact_id, last.parent_version)
        return ":".join(filter(None, named))

    def _properties(self, profiles_of: _PomData | None = None) -> dict[str, str]:
        inherited: dict[str, str] = {}
        for level in self.levels:
            inherited = {**level.properties, **inherited}
            if level is profiles_of:
                inherited = {**level.profile_properties, **inherited}
        # Maven 4 lets a POM leave its version to its parent.
        version = next((level.version for level in self.levels if level.version), "")
        return _project_properties(replace(self.levels[0], version=version), inherited)

    @cached_property
    def properties(self) -> dict[str, str]:
        """The value of each property; a profile's own is not among them."""
        return self._properties()

    @property
    def version(self) -> str:
        """The version of the project."""
        return self.properties.get("project.version", "")

    def _managing(self, *, is_import: bool) -> Iterator[tuple[_PomData, _PomDep, _ManagedKey]]:
        for level in self.levels:
            for managed in level.managed_dependencies:
                if managed.is_import is is_import:
                    group_id = _expand_properties(managed.group_id, self.properties)
                    artifact_id = _expand_properties(managed.artifact_id, self.properties)
                    yield level, managed, (group_id, artifact_id, managed.file)

    @cached_property
    def managed(self) -> dict[_ManagedKey, _PomDep]:
        """The ``<dependencyManagement>`` entry that applies to each artifact and file of it.

        An entry of a profile applies in some builds only, so it is left out:
        a scope that it gives must not take a dependency out of production.
        """
        entries: dict[_ManagedKey, _PomDep] = {}
        for _, managed, key in self._managing(is_import=False):
            if not managed.from_profile:
                entries.setdefault(key, managed)
        return entries

    @cached_property
    def managed_versions(self) -> dict[_ManagedKey, str]:
        """The version that each of the model's own entries gives, ``""`` for one it leaves open.

        An entry of a profile counts here, after the others of its POM: it
        can be the only one to name a version.
        """
        versions: dict[_ManagedKey, str] = {}
        for _, managed, key in self._managing(is_import=False):
            version = _expand_properties(managed.version, self.properties)
            if "${" in version:
                version = ""
            if version or not managed.from_profile:
                versions.setdefault(key, version)
        return versions

    def entry(self, key: _ManagedKey) -> _Managed | None:
        """What the model's own entries say of an artifact to a POM that imports it as a BOM."""
        if key not in self.managed_versions:
            return None
        version, managed = self.managed_versions[key], self.managed.get(key)
        if managed is None:
            return _Managed(version)
        scope = _expand_properties(managed.scope, self.properties)
        return _Managed(version, scope, managed.system_path)

    @cached_property
    def imports(self) -> list[tuple[_PomData, tuple[str, str, str], bool]]:
        """Each imported BOM in the order Maven takes them.

        With it the level that imports it, and whether a profile does.
        """
        return [
            (
                level,
                (key[0], key[1], _expand_properties(managed.version, self.properties)),
                managed.from_profile,
            )
            for level, managed, key in self._managing(is_import=True)
        ]

    def dependencies(
        self,
        level: _PomData,
        source: str,
        record_unread: Callable[[str], None],
        imported: Callable[[_ManagedKey, bool], _Managed | None] = lambda key, needs_version: None,
    ) -> Iterator[tuple[_PomDep, Dependency]]:
        """Each dependency that ``level`` declares, as the project at ``source`` has it.

        One whose coordinate is not known is passed to ``record_unread``. A
        version that nothing defines stays as written. What neither the
        declaration nor an entry of the model gives is asked of ``imported``,
        the BOMs, with whether that is the version. A BOM import is no
        dependency.
        """
        profile_properties = self._properties(level)
        for declared in level.dependencies:
            if declared.is_import:
                continue
            props = profile_properties if declared.from_profile else self.properties
            group_id = _expand_properties(declared.group_id, props)
            artifact_id = _expand_properties(declared.artifact_id, props)
            if not _is_expanded(group_id, artifact_id):
                record_unread(_UNREAD)
                continue
            key = (group_id, artifact_id, declared.file)
            managed = self.managed.get(key)
            scope, system_path = declared.scope, declared.system_path
            if managed:
                scope, system_path = scope or managed.scope, system_path or managed.system_path
            scope = _expand_properties(scope, props)
            origin = version = ""
            if key in self.managed_versions:
                version = self.managed_versions[key]
            else:
                needs_version = not declared.version and scope != "system"
                entry = imported(key, needs_version) if needs_version or not scope else None
                if entry:
                    version, scope = entry.version, scope or entry.scope
                    system_path = system_path or entry.system_path
            if scope == "system":
                # A JAR on the local filesystem, never a repository artifact,
                # and not something the scan reads wherever it lies.
                origin, version = strip_url_credentials(system_path) or UNRECORDED, ""
            elif declared.version:
                expanded = _expand(declared.version, props)
                if expanded is None:
                    record_unread(_UNREAD)
                version = expanded or declared.version
            yield (
                declared,
                Dependency(
                    name=f"{group_id}:{artifact_id}",
                    version_constraint=version,
                    ecosystem=Ecosystem.JAVA,
                    group=_scope_to_group(scope),
                    source=source,
                    origin=origin,
                ),
            )


def _at_version(found: dict[str, Path], version: str) -> Path | None:
    """The POM among ``found``, which is by version, that a reference to ``version`` is for.

    As in Maven that is the one at the version, or one whose version is in the
    range. A reference that names no version is for whichever there is.
    """
    exact = concrete_maven_version(version)
    if exact is not None or version in found:
        return found.get(exact or version)
    in_range = (own for own in reversed(found) if satisfies(Ecosystem.JAVA, own, version))
    return next((found[own] for own in in_range), None)


@dataclass
class _Reactor:
    """The POMs of the scanned tree, and the artifacts they define.

    ``paths`` holds the POM of each artifact at each of its versions, the
    expanded ones and those as written: a parent is named by the property that
    it defines itself. ``versions`` is the version of each POM, also of one
    that is a test fixture and defines no artifact.
    """

    poms: dict[Path, _PomData] = field(default_factory=dict)
    fixtures: set[Path] = field(default_factory=set)
    paths: dict[str, dict[str, Path]] = field(default_factory=dict)
    versions: dict[Path, str] = field(default_factory=dict)

    def find(self, name: str, version: str) -> _PomData | None:
        """The POM in the tree of an artifact at a version, None for one that is published."""
        path = _at_version(self.paths.get(name, {}), version)
        return None if path is None else self.poms[path]

    def parent(self, model: _PomModel) -> _PomData | None:
        """The parent in the scanned tree of the last level of ``model``.

        The POM one directory up comes first, as in Maven: a copy of a
        project has the same coordinates, and a test fixture is not in
        ``paths``.
        """
        child = model.levels[-1]
        if not (child.parent_group_id and child.parent_artifact_id):
            return None
        name = f"{child.parent_group_id}:{child.parent_artifact_id}"
        named = (child.parent_version, _expand_properties(child.parent_version, model.properties))
        if child.path is not None:
            path = child.path.parent.parent / "pom.xml"
            above = self.poms.get(path)
            if above is not None and f"{above.group_id}:{above.artifact_id}" == name:
                at = {above.version: path, self.versions.get(path, ""): path}
                if any(_at_version(at, version) for version in named):
                    return above
        return self.find(name, named[0]) or self.find(name, named[1])

    def model(self, pom: _PomData) -> _PomModel:
        """``pom`` merged with its parents in the scanned tree."""
        model = _PomModel([pom])
        while len(model.levels) <= _MAX_PARENT_DEPTH and (parent := self.parent(model)):
            model = _PomModel([*model.levels, parent])
        return model

    def index(self, model_of: Callable[[_PomData], _PomModel]) -> bool:
        """Name each POM as its model does, and tell whether that changes a name."""
        paths: dict[str, dict[str, Path]] = {}
        versions: dict[Path, str] = {}
        for path, pom in self.poms.items():
            model = model_of(pom)
            group_id = _expand_properties(pom.group_id, model.properties)
            artifact_id = _expand_properties(pom.artifact_id, model.properties)
            versions[path] = model.version
            if path not in self.fixtures and _is_expanded(group_id, artifact_id):
                found = paths.setdefault(f"{group_id}:{artifact_id}", {})
                found[pom.version] = found[model.version] = path
        changed = (paths, versions) != (self.paths, self.versions)
        self.paths, self.versions = paths, versions
        return changed


def _read_reactor(project_path: Path, exclude_paths: frozenset[Path]) -> _Reactor:
    """Read every ``pom.xml`` in the tree.

    A module's coordinate can hold a property that its parent defines, and a
    parent is found by its coordinate, which can hold one as well. So the
    coordinates are read with the POM's own properties first, and again with
    those of the parents found so, until that finds no more.
    """
    reactor = _Reactor()
    for pom_path in walk_project_files(project_path, "pom.xml", exclude_paths=exclude_paths):
        data = read_xml_bytes(pom_path)
        if data is None:
            continue
        pom = _parse_pom(data)
        if pom is None:
            record_parse_failure(pom_path, "XML")
            continue
        pom.path = pom_path
        reactor.poms[pom_path] = pom
        if _is_test_fixture_pom(pom_path.relative_to(project_path)):
            reactor.fixtures.add(pom_path)
    for _ in range(_MAX_PARENT_DEPTH):
        if not reactor.index(reactor.model):
            break
    return reactor


def _is_expanded(group_id: str, artifact_id: str) -> bool:
    """Whether the two name an artifact."""
    return bool(group_id and artifact_id) and "${" not in group_id + artifact_id


def _leave_unrecorded(what: str) -> None:
    """Take ``what`` without recording it, where another reading of the POM does."""


def discover_pom_xml_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover direct Maven dependencies from every ``pom.xml`` in the tree.

    Returns ``(deps, filtered_count)``. ``deps`` is a flat list with one
    ``Dependency`` per ``<dependency>`` that a POM writes itself — top-level
    and inside every ``<profile>``, whatever its activation — with what the
    POM and its parents in the tree say of it (:class:`_PomModel`):

    * ``${…}`` tokens expanded; a profile's dependency also falls back to
      profile ``<properties>``
    * the version and the scope of the ``<dependencyManagement>`` entry for
      it, when it has none itself
    * the scope mapped to a group (``compile``/``runtime`` → PROD; ``test`` /
      ``provided`` / ``system`` → DEV)
    * ``system`` scope: the ``<systemPath>``, as written, as its origin and no
      version

    A sibling module's coordinate, at its version, is dropped and counted in
    ``filtered_count``. What a parent declares is reported under the parent.

    Coordinate format on ``Dependency.name`` is ``"groupId:artifactId"``
    (Maven canonical, colon-joined). Matches the ``api.deps.dev`` ``name``
    field exactly so no translation layer is needed in the resolver.
    """
    reactor = _read_reactor(project_path, exclude_paths)

    out: list[Dependency] = []
    filtered = 0
    for pom_path, pom in reactor.poms.items():
        model = reactor.model(pom)
        source = pom_path.relative_to(project_path).as_posix()
        # A parent outside the tree can define what is not known here. The
        # next stage reads it, and records what is still unknown then.
        record_unread = partial(record_unread_declaration, pom_path)
        if model.unread_parent:
            record_unread = _leave_unrecorded
        for _, dep in model.dependencies(pom, source, record_unread):
            if not dep.origin and reactor.find(dep.name, dep.version_constraint):
                filtered += 1
            else:
                out.append(dep)
    return out, filtered


def detect_project_license_pom_xml(pom_xml: Path) -> str:
    """Return the license one ``pom.xml`` declares for its project, or ``""``.

    Reads ``<licenses><license><name>…</name></license>``. Multi-license
    POMs join names with " AND " (conservative — all licenses apply
    simultaneously, matching the SPDX-expression ``AND`` semantics used
    elsewhere in licenseal). A parent POM's ``<licenses>`` is not followed.
    """
    data = read_xml_bytes(pom_xml)
    if data is None:
        return ""
    pom = _parse_pom(data)
    if pom is None:
        record_parse_failure(pom_xml, "XML")
        return ""
    if not pom.licenses:
        return ""
    # Use the name when populated; fall back to the URL otherwise (some
    # POMs omit the name and rely on the URL alone, esp. for SPDX-style
    # identifiers like ``https://spdx.org/licenses/MIT``), and where the name
    # is that of a license family and the URL states its version.
    names = [
        url if not name or versions_stated_beside(name, [url]) else name
        for name, url in pom.licenses
    ]
    if len(names) == 1:
        return names[0]
    return " AND ".join(names)
