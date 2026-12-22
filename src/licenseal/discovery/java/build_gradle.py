"""Parse Gradle ``build.gradle`` / ``build.gradle.kts`` files for direct deps.

Gradle's manifest is *code* (Groovy or Kotlin), not data. Evaluating it is
the arbitrary-code-execution surface licenseal refuses to incur, so we read
its tokens (``_code.py``): the declarations whose coordinates are written out.

Recognized declaration forms, in Groovy and in Kotlin alike:

.. code-block:: gradle

    implementation 'com.example:some-lib:1.2.3', 'com.example:other-lib:1.0'
    implementation("com.example:some-lib:1.2.3")
    "implementation"("com.example:some-lib:1.2.3")
    add("implementation", "com.example:some-lib:1.2.3")
    implementation group: 'com.example', name: 'some-lib', version: '1.2.3'
    implementation([group: 'com.example', name: 'some-lib'], [group: …])
    implementation("com.example", "some-lib", "1.2.3")
    implementation(kotlin("stdlib"))
    implementation 'com.example:managed-lib'          // version-less — emitted, empty version
    implementation 'com.example:some-lib:1.2.3@aar'   // artifact type — not part of the version

A version-less coordinate is emitted with an empty version: the version comes
from a BOM or a dependency-management plugin, so the dependency is reported
at an estimated version unless a lockfile pins it. An ``@type`` that ends a
string coordinate (``@aar``, ``@jar``), and the ``ext`` key of the map form,
name the artifact type: which file of the module the build uses. It is not
part of the version, so a coordinate is the same dependency with and without
it. A name in a coordinate (``$libVersion``) is read when the same file gives
it one string and no other, and no parameter has the name
(:func:`~._code.static_values`).

What only the running build knows is recorded as an analysis gap, with
whatever part is written out: a coordinate with an unknown version is emitted
with the version as written, which names none, and a version catalog accessor
(``libs.someLib``) or another expression gives no dependency. A
``gradle.lockfile`` of the same project lists what such a declaration resolved
to, so there is no gap with one.

Not dependencies, and skipped: ``project(…)``, the files of ``files(…)`` and
``fileTree(…)``, and the constraints of a ``platform(…)``.

Configuration → ``DependencyGroup`` mapping (mirrors Maven scopes):

* ``implementation`` / ``api`` / ``compileOnly`` / ``compileOnlyApi`` /
  ``runtimeOnly`` / ``annotationProcessor`` / ``kapt`` / ``ksp`` /
  ``release*`` variants / ``shadow`` → PROD
* ``testImplementation`` / ``testRuntimeOnly`` / ``testCompileOnly`` /
  ``testFixtures*`` / ``androidTestImplementation`` / ``debug*`` variants
  / ``developmentOnly`` / ``checkstyle`` / ``spotbugs`` / ``pmd`` /
  ``detekt`` → DEV

Any other configuration name is skipped.

Multi-project Gradle builds use ``settings.gradle[.kts]`` ``include
'submodule'`` directives. Submodule artifact coordinates would normally
be filtered, but determining those coordinates without evaluating each
submodule's ``build.gradle`` is unreliable; the filter applies only to
artifact coordinates discoverable from in-tree pom.xml files (i.e.
mixed Maven+Gradle monorepos). For pure-Gradle monorepos, false-positive
cross-references are accepted — they'll surface as UNKNOWNs in the
report, which is the right signal for a heuristic discovery path.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterator
from pathlib import Path

from licenseal.discovery._read import decode_text, record_unread_declaration
from licenseal.discovery._tokens import LONGEST_NAMED_VALUE, UNENDED, UNPAIRED, Kind, Range
from licenseal.discovery._walk import walk_project_files_matching
from licenseal.discovery.java._code import read_gradle, static_values
from licenseal.discovery.java.gradle_lockfile import find_gradle_lockfiles, locked_groups
from licenseal.models import Dependency, DependencyGroup, Ecosystem
from licenseal.resolvers.version_selection import concrete_maven_version

# Gradle build files come in two DSLs; both share the dependency-declaration
# syntax we care about.
_BUILD_GRADLE_NAMES: frozenset[str] = frozenset({"build.gradle", "build.gradle.kts"})

_DEV_CONFIGURATIONS = frozenset(
    {
        "testImplementation",
        "testApi",
        "testCompileOnly",
        "testRuntimeOnly",
        "testCompileClasspath",
        "testRuntimeClasspath",
        "androidTestImplementation",
        "androidTestApi",
        "androidTestCompileOnly",
        "androidTestRuntimeOnly",
        "testFixturesApi",
        "testFixturesImplementation",
        # Debug build variant and development-only classpath: never part of
        # the released artifact.
        "debugImplementation",
        "debugApi",
        "debugRuntimeOnly",
        "developmentOnly",
        "checkstyle",
        "spotbugs",
        "pmd",
        "detekt",
        "jacocoAgent",
        "jacocoAnt",
    }
)

_PROD_CONFIGURATIONS = frozenset(
    {
        "implementation",
        "api",
        "compile",  # deprecated but still seen
        "runtime",  # deprecated but still seen
        "compileOnly",
        "compileOnlyApi",
        "runtimeOnly",
        # Release build variant.
        "releaseImplementation",
        "releaseApi",
        "releaseRuntimeOnly",
        "shadow",  # dependencies a shaded jar leaves on its runtime classpath
        "compileClasspath",
        "runtimeClasspath",
        "annotationProcessor",
        "kapt",
        "ksp",
        "kaptTest",  # debatable; treated PROD because Kotlin annotation processors
        "providedCompile",
        "providedRuntime",
    }
)

_KNOWN_CONFIGURATIONS = _DEV_CONFIGURATIONS | _PROD_CONFIGURATIONS


def _config_to_group(config: str) -> DependencyGroup | None:
    """Map a Gradle configuration name to a DependencyGroup, or None if unknown.

    Unknown configurations (custom user-defined ones, plugin-defined ones
    outside the tables above) return None and the line is skipped — we
    don't want to misclassify deps from configurations we don't recognize.
    """
    if config in _DEV_CONFIGURATIONS:
        return DependencyGroup.DEV
    if config in _PROD_CONFIGURATIONS:
        return DependencyGroup.PROD
    return None


# What a group and an artifact name are made of. Text that holds a ``$``, a
# colon, or a space is neither.
_COORDINATE_NAME_RE = re.compile(r"[A-Za-z0-9_.\-]+")
# One of them with a part that only the build knows.
_UNKNOWN_NAME_RE = re.compile(r"(?:[A-Za-z0-9_.\-]|\$\{[^{}]*+\})++")
# ``$name`` and ``${name}`` in a string.
_INTERPOLATION_RE = re.compile(r"\$(?:\{([^{}]*+)\}|([^\W\d]\w*+))")

# The keys of a module, in the order of Kotlin's positional arguments.
_MODULE_KEYS = ("group", "name", "version")
# What a configuration can be given that is no published module: the files and
# the projects of the build itself, the parts of Gradle, and a platform, whose
# constraints are not evaluated.
_NOT_MODULES = frozenset(
    {
        *("files", "fileTree", "zipTree", "project", "projects", "rootProject", "sourceSets"),
        *("gradleApi", "localGroovy", "gradleTestKit", "gradleKotlinDsl"),
        *("platform", "enforcedPlatform"),
    }
)
# The objects of a build script whose methods are called by name alone as well.
_RECEIVERS = frozenset({"project", "rootProject", "parent", "layout", "dependencies"})
# The configurations whose name has no other use in a build file, as ``api``
# and ``shadow`` have.
_PLAIN_CONFIGURATION_RE = re.compile(r"\w*[iI]mplementation|\w+Only")
# The names that can stand before a declaration in the same statement.
_BEFORE_STATEMENT = frozenset({"else", "return", "do"})
# Where a ``version { … }`` block states the version.
_RICH_VERSION_KEYS = ("strictly", "require", "prefer")

_UNREAD = "a dependency whose coordinate or version is known only when the build runs"


class _BuildFileReader:
    """One pass over the tokens of a build file."""

    def __init__(self, text: str, *, kotlin: bool) -> None:
        self.code = read_gradle(text, kotlin=kotlin)
        self.values = static_values(self.code)
        # Group, artifact, version, and dependency group of each declaration.
        self.declared: list[tuple[str, str, str, DependencyGroup]] = []
        # The dependency groups of the declarations not read in full, each
        # with whether it is made for the subprojects of the build.
        self.unread: set[tuple[DependencyGroup, bool]] = set()

    def read(self) -> None:
        """Read every declaration of the file."""
        code = self.code
        # Where the last block of each kind so far ends.
        ends = dict.fromkeys(("dependencies", "constraints", "subprojects", "allprojects"), -1)
        at = 0
        while at < len(code.tokens):
            if code.text(at) == "{" and code.text(at - 1) in ends:
                block = code.text(at - 1)
                ends[block] = max(ends[block], code.closes[at])
            declaration = self._declaration(at)
            if declaration is None:
                at += 1
                continue
            configuration, group, arguments, end = declaration
            complete, has_coordinate = self._read_arguments(arguments, group)
            # Outside a ``dependencies`` block, in a function that the block
            # calls, a configuration's name can mean something else. A
            # constraint adds no dependency.
            declares = (
                at < ends["dependencies"]
                or has_coordinate
                or _PLAIN_CONFIGURATION_RE.fullmatch(configuration) is not None
            )
            if not complete and declares and at > ends["constraints"]:
                self.unread.add((group, at < max(ends["subprojects"], ends["allprojects"])))
            at = end

    def _declaration(self, at: int) -> tuple[str, DependencyGroup, list[Range], int] | None:
        """The call of a configuration at ``at``.

        Its name, its group, its arguments, and the position after it.
        """
        code = self.code
        before = code.text(at - 1)
        if before in (".", "?."):
            if code.text(at - 2) != "dependencies":
                return None
        elif code.kind(at - 1) is Kind.NAME and before not in _BEFORE_STATEMENT:
            return None
        token = code.tokens[at]
        in_parentheses = code.text(at + 1) == "("
        if token.kind is Kind.NAME:
            is_call = (
                in_parentheses
                or code.text(at + 1) == "["
                or code.kind(at + 1) in (Kind.STRING, Kind.LABEL, Kind.NAME)
            )
        else:
            is_call = token.kind is Kind.STRING and in_parentheses
        if is_call and token.text == "add":
            # ``add("implementation", …)``, in Groovy without parentheses too.
            arguments, end = self._arguments(at + 1)
            token = code.tokens[arguments[0][0]] if arguments else token
            arguments = arguments[1:]
        elif is_call and _config_to_group(token.text):
            arguments, end = self._arguments(at + 1)
        else:
            return None
        group = _config_to_group(token.text)
        return (token.text, group, arguments, end) if group and arguments else None

    def _arguments(self, start: int) -> tuple[list[Range], int]:
        """The arguments of a call, which start at ``start``, and the position after them."""
        code = self.code
        if code.text(start) == "(":
            close = code.closes[start]
            arguments, end = code.split(start + 1, close), close + 1
            if code.text(end) == "{":
                arguments.append((end, code.closes[end] + 1))
                end = code.closes[end] + 1
            return arguments, end
        at = start
        while at < len(code.tokens) and code.tokens[at].kind not in (Kind.BREAK, Kind.CLOSE):
            at = code.closes[at] + 1
        return code.split(start, at), at

    def _read_arguments(self, arguments: list[Range], group: DependencyGroup) -> tuple[bool, bool]:
        """Read the modules a configuration is given.

        Returns whether all of them are known, and whether one that is not has
        the form of a coordinate.
        """
        code = self.code
        closures = [part for part in arguments if code.text(part[0]) == "{"]
        required, preferred = self._rich_version(*closures[-1]) if closures else ("", "")
        complete, has_coordinate = True, False
        for module in self._modules([part for part in arguments if code.text(part[0]) != "{"]):
            group_id, name, version = module or ("", "", "")
            if _COORDINATE_NAME_RE.fullmatch(group_id) and _COORDINATE_NAME_RE.fullmatch(name):
                version = required or version or preferred
                self.declared.append((group_id, name, version, group))
                complete = complete and "$" not in version and "\\" not in version
            else:
                complete = False
                has_coordinate |= all(map(_UNKNOWN_NAME_RE.fullmatch, (group_id, name)))
        return complete, has_coordinate

    def _modules(self, arguments: list[Range]) -> Iterator[tuple[str, str, str] | None]:
        """Group, name, and version of each module in ``arguments``, ``None`` for one not read."""
        code = self.code
        # The arguments of the configuration, and of the lists and the calls
        # in them, each with whether it is those of a call.
        pending = deque([(arguments, False)])
        while pending:
            arguments, of_call = pending.popleft()
            parts, positional = self._named_parts(arguments, of_call=of_call)
            if "name" in parts:
                # Without a group it names a file of a local directory.
                if "group" in parts or of_call:
                    group_id, name, version = (
                        self._text(*parts[key]) if key in parts else "" for key in _MODULE_KEYS
                    )
                    yield group_id, name, version
                continue
            if not positional:
                yield None
            for start, end in positional:
                if code.enclosed(start, end, "["):
                    pending.append((code.split(start + 1, end - 1), of_call))
                elif self._is_own(start):
                    continue
                elif call := self._call(start, end):
                    function, inner = call
                    if function == "kotlin" and inner:
                        version = self._text(*inner[1]) if len(inner) > 1 else ""
                        yield "org.jetbrains.kotlin", f"kotlin-{self._text(*inner[0])}", version
                    else:
                        pending.append((inner, True))
                else:
                    coordinate = self._text(start, end)
                    if of_call or not coordinate.startswith(":"):
                        yield _split_coordinate(coordinate)

    def _named_parts(
        self, arguments: list[Range], *, of_call: bool
    ) -> tuple[dict[str, Range], list[Range]]:
        """The parts of a module given one by one, and the arguments that are not such parts.

        ``group: 'g', name: 'a'``, ``group = "g", name = "a"``, and Kotlin's
        ``"g", "a", "1.0"``, where the first string holds no colon.
        """
        code = self.code
        named: dict[str, Range] = {}
        positional: list[Range] = []
        for start, end in arguments:
            token = code.tokens[start]
            if token.kind is Kind.LABEL:
                named[token.text] = (start + 1, end)
            elif token.kind is Kind.NAME and code.text(start + 1) == "=":
                named[token.text] = (start + 2, end)
            else:
                positional.append((start, end))
        if (
            len(positional) > 1
            and not of_call
            and code.kind(positional[0][0]) is Kind.STRING
            and ":" not in self._text(*positional[0])
        ):
            return dict(zip(_MODULE_KEYS, positional, strict=False)) | named, []
        return named, positional

    def _is_own(self, at: int) -> bool:
        """Whether an expression that starts at ``at`` gives the build's own files or projects."""
        while self.code.text(at) in _RECEIVERS and self.code.text(at + 1) == ".":
            at += 2
        return self.code.text(at) in _NOT_MODULES

    def _call(self, start: int, end: int) -> tuple[str, list[Range]] | None:
        """The name and the arguments of the call that ``tokens[start:end]`` is.

        Most functions that a declaration wraps a coordinate in return the
        same module: ``testFixtures("g:a:1.0")``, ``dependencies.create(…)``.
        """
        code = self.code
        while code.kind(start) is Kind.NAME and code.text(start + 1) == ".":
            start += 2
        if code.kind(start) is not Kind.NAME or code.text(start + 1) != "(":
            return None
        close = code.closes[start + 1]
        if close + 1 < end and not code.enclosed(close + 1, end, "{"):
            return None
        return code.text(start), code.split(start + 2, close)

    def _rich_version(self, start: int, end: int) -> tuple[str, str]:
        """The version that the closure of a declaration requires, and the one it prefers.

        ``version { strictly '1.0' }`` requires that version alone, which a
        coordinate says with ``1.0!!``. A required version takes the place of
        the coordinate's, and a preferred one does not.
        """
        stated = dict.fromkeys(_RICH_VERSION_KEYS, "")
        at = start
        while at < end:
            name = self.code.text(at)
            at += 1
            if name in stated:
                arguments, at = self._arguments(at)
                if arguments:
                    stated[name] = self._text(*arguments[0])
        strict = stated["strictly"]
        if strict and strict == concrete_maven_version(strict):
            strict += "!!"
        return strict or stated["require"], stated["prefer"]

    def _text(self, start: int, end: int) -> str:
        """The string an expression gives, with a ``$`` for what only the build knows."""
        text = ""
        for piece in self._pieces(start, end):
            text += piece
            if len(text) > LONGEST_NAMED_VALUE:
                return _UNKNOWN
        return text

    def _pieces(self, start: int, end: int) -> Iterator[str]:
        code = self.code
        for first, last in code.split(start, end, "+"):
            token = code.tokens[first]
            if last - first > 1:
                yield _unknown("".join(token.text for token in code.tokens[first:last]))
            elif token.kind is Kind.NAME:
                yield self.values.get(token.text) or _unknown(token.text)
            elif token.kind is Kind.STRING and not token.readable:
                at = 0
                for found in _INTERPOLATION_RE.finditer(token.text):
                    name = (found[1] or found[2] or "").strip()
                    yield token.text[at : found.start()]
                    yield self.values.get(name) or _unknown(name)
                    at = found.end()
                yield token.text[at:]
            else:
                yield token.text


# Text that names no version, and no module.
_UNKNOWN = "${...}"


def _unknown(expression: str) -> str:
    """An expression as it stands in a version. One with a colon would read as two parts."""
    return _UNKNOWN if ":" in expression else f"${{{expression}}}"


def _split_coordinate(text: str) -> tuple[str, str, str] | None:
    """Group, artifact, and version of ``group:artifact[:version[:classifier]][@type]``."""
    # What follows the last ``@`` is the artifact type when it holds no colon.
    without_type, separator, artifact_type = text.rpartition("@")
    if separator and artifact_type and ":" not in artifact_type:
        text = without_type
    fields = text.split(":")
    if len(fields) == 2:
        return fields[0], fields[1], ""
    return (fields[0], fields[1], fields[2]) if len(fields) > 2 and fields[2] else None


def _parse_build_gradle(text: str, *, kotlin: bool = False) -> _BuildFileReader:
    """Read the dependency declarations of a build file's text."""
    reader = _BuildFileReader(text, kotlin=kotlin)
    reader.read()
    return reader


def discover_build_gradle_dependencies(
    project_path: Path,
    *,
    exclude_paths: frozenset[Path] = frozenset(),
    lockfiles_read: bool = True,
) -> tuple[list[Dependency], int]:
    """Discover direct Gradle dependencies from every ``build.gradle[.kts]`` in the tree.

    Returns ``(deps, filtered_count)`` for parity with the other discovery
    functions. The filtered count is always 0 for Gradle (we don't apply a
    workspace-local filter on Gradle's side — see module docstring for why);
    the field stays in the signature for consistency.

    Dedup rule: if the same ``(groupId:artifactId, version)`` appears via
    multiple configurations (e.g. once as ``api`` and once as
    ``testImplementation``), the PROD attribution wins. Same posture as the
    Gradle lockfile parser's multi-classpath dedup.

    ``lockfiles_read`` says whether the scan reads gradle.lockfile files. A
    direct-only scan does not, and a declaration that is not read is then a
    gap whatever lockfile there is.
    """
    locked = {
        lockfile.parent: locked_groups(lockfile)
        for lockfile in find_gradle_lockfiles(project_path, exclude_paths=exclude_paths)
        if lockfiles_read
    }
    seen: dict[tuple[str, str], tuple[DependencyGroup, str]] = {}
    for build_path in walk_project_files_matching(
        project_path, _BUILD_GRADLE_NAMES.__contains__, exclude_paths=exclude_paths
    ):
        text = decode_text(build_path)
        if text is None:
            continue
        source = build_path.relative_to(project_path).as_posix()
        build_file = _parse_build_gradle(text, kotlin=build_path.suffix == ".kts")
        if not build_file.code.ended:
            record_unread_declaration(build_path, UNENDED)
        if not build_file.code.paired:
            record_unread_declaration(build_path, UNPAIRED)
        if not all(
            _is_locked(group, build_path.parent, locked, for_subprojects=for_subprojects)
            for group, for_subprojects in build_file.unread
        ):
            record_unread_declaration(build_path, _UNREAD)
        for group_id, artifact_id, version, group_enum in build_file.declared:
            name = f"{group_id}:{artifact_id}"
            key = (name, version)
            existing = seen.get(key)
            if existing is None or (
                existing[0] == DependencyGroup.DEV and group_enum == DependencyGroup.PROD
            ):
                seen[key] = (group_enum, source)

    out: list[Dependency] = []
    for (name, version), (group_enum, source) in seen.items():
        out.append(
            Dependency(
                name=name,
                version_constraint=version,
                ecosystem=Ecosystem.JAVA,
                group=group_enum,
                source=source,
            )
        )
    return out, 0


def _is_locked(
    group: DependencyGroup,
    directory: Path,
    locked: dict[Path, set[DependencyGroup]],
    *,
    for_subprojects: bool,
) -> bool:
    """Whether a lockfile lists what the project in ``directory`` uses in ``group``.

    ``locked`` holds the groups of each lockfile, by its directory. What a
    build file declares for its subprojects is in their lockfiles.
    """
    return group in locked.get(directory, ()) or (
        for_subprojects
        and any(group in groups for below, groups in locked.items() if directory in below.parents)
    )
