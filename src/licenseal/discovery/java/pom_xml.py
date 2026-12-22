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
that the scan reads: their properties, and the scope that their
``<dependencyManagement>`` gives a dependency declared without one. A
coordinate whose groupId or artifactId still holds a ``${…}`` after that is
recorded as an analysis gap: it names no artifact, so it is neither a row
nor a request.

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
doesn't try to register-resolve.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from defusedxml import ElementTree as DefusedET

from licenseal.discovery._origin import UNRECORDED
from licenseal.discovery._read import (
    read_xml_bytes,
    record_parse_failure,
    record_unread_declaration,
)
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE
from licenseal.discovery._walk import walk_project_files
from licenseal.models import Dependency, DependencyGroup, Ecosystem, strip_url_credentials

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

_UNREAD = "a dependency with a property in its coordinates that cannot be expanded"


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
    """Structured pom.xml content used by the discovery + license paths."""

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
    """The entries of a ``<dependencies>`` element that name a group and an artifact."""
    for dep_el in _findall(deps_el, "dependency"):
        group_id = _findtext(dep_el, "groupId")
        artifact_id = _findtext(dep_el, "artifactId")
        scope = _findtext(dep_el, "scope")
        dep_type = _findtext(dep_el, "type")
        if group_id and artifact_id:
            yield _PomDep(
                group_id=group_id,
                artifact_id=artifact_id,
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
    """Build the set of resolvable ``${…}`` substitution values.

    Resolves the coordinates of the project and of its parent, which Maven
    exposes as ``project.version``, ``pom.version``, and ``version`` alike
    (``project.parent.groupId``, …), plus every entry under ``<properties>``, plus any properties
    inherited from ancestor POMs via the optional ``inherited_props``
    argument.

    Maven's actual semantics: closer-to-the-reference wins on conflicts.
    Implementation: ``inherited_props`` carries properties contributed by
    descendant POMs already processed (when the caller is walking up the
    parent chain), so the merge order is ``pom.properties`` first, then
    ``inherited_props`` overrides. When ``inherited_props`` is ``None``
    only the POM's own properties are used.

    Two-pass expansion: ``pom.version`` itself may use Maven's
    CI-friendly ``${revision}`` pattern (declared in ``<properties>``
    rather than baked into ``<version>``); ``${revision}`` is often
    defined in a parent POM rather than locally. Without two-pass
    expansion against the merged property set, ``project.version`` would
    surface as the literal ``${revision}`` and any DM entry referencing
    ``${project.version}`` (the common BOM-import shape) would fail to
    resolve.
    """
    base_props: dict[str, str] = dict(pom.properties)
    if inherited_props:
        # Local POM properties win on conflict — only fill gaps with
        # inherited values.
        for k, v in inherited_props.items():
            base_props.setdefault(k, v)
    expanded_version = _expand_properties(pom.version, base_props)
    expanded_parent_version = _expand_properties(pom.parent_version, base_props)
    coordinates = {
        "groupId": pom.group_id,
        "artifactId": pom.artifact_id,
        "version": expanded_version,
        "parent.groupId": pom.parent_group_id,
        "parent.artifactId": pom.parent_artifact_id,
        "parent.version": expanded_parent_version,
    }
    props: dict[str, str] = {
        f"{prefix}{name}": value
        for prefix in ("project.", "pom.", "")
        for name, value in coordinates.items()
        # A POM without a parent has no such property.
        if value
    }
    # User-defined properties (local + inherited, local-wins) override
    # project.* defaults if they happen to share a name. Maven itself
    # behaves this way.
    props.update(base_props)
    return props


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


@dataclass
class _Reactor:
    """The POMs of the scanned tree, by path, and the path of each artifact they define."""

    poms: dict[Path, _PomData]
    paths: dict[str, Path] = field(default_factory=dict)

    def ancestors(self, pom: _PomData) -> list[_PomData]:
        """The parents of ``pom`` in the scanned tree, nearest first."""
        out: list[_PomData] = []
        while len(out) < _MAX_PARENT_DEPTH:
            path = self.paths.get(f"{pom.parent_group_id}:{pom.parent_artifact_id}")
            if path is None:
                break
            pom = self.poms[path]
            out.append(pom)
        return out

    def properties(self, pom: _PomData) -> dict[str, str]:
        """The properties of ``pom`` with those it inherits in the scanned tree."""
        inherited: dict[str, str] = {}
        for ancestor in self.ancestors(pom):
            for name, value in ancestor.properties.items():
                inherited.setdefault(name, value)
        return _project_properties(pom, inherited)


def _read_reactor(project_path: Path, exclude_paths: frozenset[Path]) -> _Reactor:
    """Read every ``pom.xml`` in the tree.

    A module's coordinate can hold a property that its parent defines, and a
    parent is found by its coordinate, which can hold one as well. So the
    coordinates are read with the POM's own properties first, and again with
    those of the parents found so, until that finds no more.
    """
    reactor = _Reactor({})
    fixtures: set[Path] = set()
    for pom_path in walk_project_files(project_path, "pom.xml", exclude_paths=exclude_paths):
        data = read_xml_bytes(pom_path)
        if data is None:
            continue
        pom = _parse_pom(data)
        if pom is None:
            record_parse_failure(pom_path, "XML")
            continue
        reactor.poms[pom_path] = pom
        if _is_test_fixture_pom(pom_path.relative_to(project_path)):
            fixtures.add(pom_path)
    for _ in range(_MAX_PARENT_DEPTH):
        paths: dict[str, Path] = {}
        for pom_path, pom in reactor.poms.items():
            props = reactor.properties(pom)
            group_id = _expand_properties(pom.group_id, props)
            artifact_id = _expand_properties(pom.artifact_id, props)
            if pom_path not in fixtures and group_id and _is_expanded(group_id, artifact_id):
                paths[f"{group_id}:{artifact_id}"] = pom_path
        if paths == reactor.paths:
            break
        reactor.paths = paths
    return reactor


def _is_expanded(group_id: str, artifact_id: str) -> bool:
    return "${" not in group_id and "${" not in artifact_id


def _discover_workspace_local_pom_paths(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> dict[str, Path]:
    """Return a ``{groupId:artifactId → pom.xml-path}`` map for in-tree poms.

    Reactor multi-module projects routinely reference *other in-tree
    poms* as ``<parent>`` (submodule's parent = the reactor root, which
    is itself a workspace-local artifact). The parent-chain
    ``<dependencyManagement>`` walk must consult those local poms
    directly rather than try to fetch them from Maven Central, where
    they are not (yet) published — that's the typical reason a real
    multi-module scan generated dozens of UNKNOWNs before this fix.

    Its keys are the workspace-local artifacts: a sibling reference like
    ``com.example:server`` in ``client/pom.xml`` would 404 on Maven Central
    and deps.dev, because it isn't published, so discovery drops it, the
    same posture as the Go workspace-local module-path filter
    (:func:`licenseal.discovery.go.go_mod.read_go_workspace`). POMs under
    ``src/test/`` or ``src/it/`` are filtered out — see
    :func:`_is_test_fixture_pom` for the rationale.
    """
    return _read_reactor(project_path, exclude_paths).paths


def _managed_entries(
    pom: _PomData, ancestors: list[_PomData], props: dict[str, str]
) -> dict[tuple[str, str, tuple[str, str]], _PomDep]:
    """The ``<dependencyManagement>`` entry that applies to each artifact and file of it.

    The nearest POM's entry replaces those of its parents. An entry of a
    profile applies in some builds only, so it is left out: a scope that it
    gives must not take a dependency out of production.
    """
    entries: dict[tuple[str, str, tuple[str, str]], _PomDep] = {}
    for level in (pom, *ancestors):
        for managed in level.managed_dependencies:
            if not (managed.is_import or managed.from_profile):
                group_id = _expand_properties(managed.group_id, props)
                artifact_id = _expand_properties(managed.artifact_id, props)
                entries.setdefault((group_id, artifact_id, managed.file), managed)
    return entries


def discover_pom_xml_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
) -> tuple[list[Dependency], int]:
    """Discover direct Maven dependencies from every ``pom.xml`` in the tree.

    Returns ``(deps, filtered_count)``. ``deps`` is a flat list with one
    ``Dependency`` per ``<dependency>`` — top-level and inside every
    ``<profile>``, whatever its activation — after applying:

    * Property expansion (``${…}`` tokens that this POM or a parent in the
      tree defines — see :func:`_expand_properties`; a profile's dependency
      also falls back to profile ``<properties>``)
    * Scope-to-group mapping (``compile``/``runtime`` → PROD; ``test`` / ``provided``
      / ``system`` → DEV). A dependency without a scope has that of the
      ``<dependencyManagement>`` entry for it, here or in a parent in the tree
    * BOM-import filter (``<scope>import</scope>`` + ``<type>pom</type>`` skipped)
    * Workspace-local filter (sibling-artifact coordinates dropped, count
      surfaced in ``filtered_count``)
    * ``system`` scope: emitted with the ``<systemPath>``, as written, as its
      origin and no version

    Coordinate format on ``Dependency.name`` is ``"groupId:artifactId"``
    (Maven canonical, colon-joined). Matches the ``api.deps.dev`` ``name``
    field exactly so no translation layer is needed in the resolver.
    """
    reactor = _read_reactor(project_path, exclude_paths)

    out: list[Dependency] = []
    filtered = 0
    for pom_path, pom in reactor.poms.items():
        props = reactor.properties(pom)
        # Profile ``<properties>`` only fill names the POM itself does not
        # define, and only for dependencies a profile declares.
        profile_props = {**props, **pom.profile_properties, **pom.properties}
        managed_entries = _managed_entries(pom, reactor.ancestors(pom), props)
        source = pom_path.relative_to(project_path).as_posix()

        # Local <dependencyManagement> index, keyed by group:artifact.
        # When a <dependencies> entry omits <version>, Maven looks here
        # first (then walks the parent chain — the network walk is in the
        # transitive walker, this is the local cheap lookup). Cached per
        # POM since walking the managed list per dep would be O(n²).
        # ``setdefault``: first hit wins so the top-level DM block
        # (always active in Maven) takes precedence over profile-DM
        # entries for the same coord (which may or may not be active
        # depending on build-time conditions). Profile DM only fills
        # coords the top-level DM doesn't mention.
        local_dm: dict[str, str] = {}
        for managed in pom.managed_dependencies:
            if managed.is_import:
                continue
            mg = _expand_properties(managed.group_id, props)
            ma = _expand_properties(managed.artifact_id, props)
            mv = _expand_properties(managed.version, props)
            if mg and ma and mv and "${" not in mv:
                local_dm.setdefault(f"{mg}:{ma}", mv)

        for dep in pom.dependencies:
            if dep.is_import:
                # BOM marker — let the transitive walker handle the BOM's
                # managed versions; nothing to emit here.
                continue
            dep_props = profile_props if dep.from_profile else props
            group_id = _expand_properties(dep.group_id, dep_props)
            artifact_id = _expand_properties(dep.artifact_id, dep_props)
            version = _expand(dep.version, dep_props)
            if version is None or not _is_expanded(group_id, artifact_id):
                record_unread_declaration(pom_path, _UNREAD)
            if not _is_expanded(group_id, artifact_id):
                continue
            if version is None:
                version = dep.version
            coord = f"{group_id}:{artifact_id}"
            # Local <dependencyManagement> fill-in: if the <dependency>
            # omitted <version>, look up the managed version in this
            # POM's own DM block. This is the in-file BOM-consumer
            # pattern (a reactor module that declares both <dependencies>
            # and <dependencyManagement>). Parent-POM DM resolution
            # happens at the transitive-walker layer.
            if not version and coord in local_dm:
                version = local_dm[coord]
            if coord in reactor.paths:
                filtered += 1
                continue
            managed = managed_entries.get((group_id, artifact_id, dep.file))
            scope, system_path = dep.scope, dep.system_path
            if managed:
                scope, system_path = scope or managed.scope, system_path or managed.system_path
            scope = _expand_properties(scope, dep_props)
            origin = ""
            if scope == "system":
                # A JAR on the local filesystem, never a repository artifact,
                # and not something the scan reads wherever it lies.
                origin, version = strip_url_credentials(system_path) or UNRECORDED, ""
            out.append(
                Dependency(
                    name=coord,
                    version_constraint=version,
                    ecosystem=Ecosystem.JAVA,
                    group=_scope_to_group(scope),
                    source=source,
                    origin=origin,
                )
            )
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
    # identifiers like ``https://spdx.org/licenses/MIT``).
    names = [name or url for name, url in pom.licenses]
    if len(names) == 1:
        return names[0]
    return " AND ".join(names)
