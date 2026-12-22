"""Version-selection helpers for range-aware registry resolution.

Two layers. The first reads constraints: :func:`satisfies` tells whether a
version meets a constraint the way the constraint's own ecosystem reads both,
for all ten ecosystems. The second picks versions: :func:`select_version`
returns the published version a constraint resolves to, and the per-registry
helpers above it (PyPI, npm) do the same against the response shapes those
registries serve.
"""

from __future__ import annotations

import functools
import itertools
import operator
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, NamedTuple

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion
from packaging.version import Version as PackagingVersion
from semantic_version import Version as SemVer

from licenseal.models import Ecosystem

_UNSUPPORTED_NPM_PREFIXES = (
    "workspace:",
    "file:",
    "link:",
    "npm:",
    "git+",
    "git://",
    "http://",
    "https://",
)
_UNSUPPORTED_PYTHON_MARKERS = (" @ ", "://", "git+")

# Real npm semver accepts whitespace between comparison operators and version
# numbers (`">= 1.0.0 < 2.0.0"`), and multiple spaces between AND-combined
# range terms. Tighten operators against their version and collapse runs of
# whitespace to a single space, so that a space separates comparators only.
_NPM_OPERATOR_SPACE_RE = re.compile(r"(<=|>=|<|>|=|~|\^)\s+(?=[\dvxX*])")
_NPM_RUN_OF_WHITESPACE_RE = re.compile(r"\s+")

# What npm lets stand before the version of a comparator: an operator, with
# ``~>`` another spelling of ``~``, then ``v`` and ``=`` that say nothing.
_NPM_COMPARATOR_RE = re.compile(r"(?:(<=?|>=?|\^)|(~)>?)?[v=]*([\dxX*].*)")
_NPM_ANY_VERSION_RE = re.compile(r"[xX*](?:\.[xX*]){0,2}")

# One comparator: an operator and a version that may stop early (``1.2``) or
# at a wildcard (``1.x``, ``*``). Build metadata is read and dropped.
_SEMVER_PART = r"(x|X|\*|0|[1-9]\d*)"
_SEMVER_COMPARATOR_RE = re.compile(
    rf"(<=|>=|<|>|=|\^|~)?{_SEMVER_PART}(?:\.{_SEMVER_PART}(?:\.{_SEMVER_PART})?)?"
    r"(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
)

# What a manifest can write beside a range without naming a version: a tag, a
# URL, a workspace reference. npm passes over it and reads the range alone.
_NPM_NO_VERSION_RE = re.compile(r"(?!v\d)[A-Za-z]\S*")

# A comparison operator and the version it compares with.
_SemverBound = tuple[str, SemVer]

# A run of digits longer than any version has, a commit hash or a timestamp in
# one included. Python itself refuses to convert a number past a length that
# cannot be set as low as this one.
_OVERSIZED_NUMBER_RE = re.compile(r"\d{101}")


def _has_oversized_number(text: str) -> bool:
    """Whether ``text`` holds a number that is not part of a version.

    Each grammar asks before it splits a version into numbers, and reads the
    text as no version when it does.
    """
    return _OVERSIZED_NUMBER_RE.search(text) is not None


# To pick a version, each comparator of a constraint is held against each
# published version. A constraint of more words than this is not read: a
# package writes a few dozen at most, and both lists are as long as whoever
# published them likes.
_MOST_WORDS = 200
_WORD_RE = re.compile(r"[^\s,|]+")


def _has_too_many_words(constraint: str) -> bool:
    """Whether a constraint is too long to pick a version by."""
    beyond = itertools.islice(_WORD_RE.finditer(constraint), _MOST_WORDS, None)
    return next(beyond, None) is not None


def select_python_version(version_constraint: str, published_versions: list[str]) -> str | None:
    """Select the highest published Python version that matches the constraint."""
    alternatives = _python_alternatives(version_constraint)
    specifiers = [specifier for specifier in alternatives if specifier is not None]
    if len(specifiers) < len(alternatives) or _has_too_many_words(version_constraint):
        return None
    candidates: dict[PackagingVersion, str] = {}
    for raw_version in published_versions:
        parsed = _python_version(raw_version)
        if parsed is not None:
            candidates[parsed] = raw_version

    # Each set answers with prereleases only when it names one or holds no
    # release. Of several sets, one that holds a release comes first.
    allowed = {
        version
        for specifier in specifiers
        for version in specifier.filter(candidates, prereleases=None)
    }
    if not allowed:
        return None
    named = any(specifier.prereleases for specifier in specifiers)
    return candidates[max(allowed, key=lambda v: (named or not v.is_prerelease, v))]


def _semver_floor(major: int, minor: int, patch: int) -> SemVer:
    """The lowest version a release has: no prerelease of it sorts below this one."""
    return SemVer(major=major, minor=minor, patch=patch, prerelease=("0",))


def _semver_bounds(comparator: str, *, from_prerelease: bool = False) -> list[_SemverBound] | None:
    """Read one npm or Cargo comparator as the plain comparisons it stands for.

    ``^``, ``~``, and a version that stops early each stand for a lower bound
    and for the release that ends them, whose prereleases are outside too:
    ``^1.2.3`` is ``>=1.2.3 <2.0.0-0``, ``1.2`` is ``>=1.2.0 <1.3.0-0``,
    ``>1.2`` is ``>=1.3.0``. None when the text is not a comparator.

    With ``from_prerelease`` a version that stops early covers the
    prereleases of the first release it prefixes as well: ``1.2`` is
    ``>=1.2.0-0 <1.3.0-0``.
    """
    match = _SEMVER_COMPARATOR_RE.fullmatch(comparator)
    if match is None or _has_oversized_number(comparator):
        return None
    op = match.group(1) or "="
    numbers: list[int] = []
    for part in match.group(2, 3, 4):
        if part is None or not part.isdigit():
            break
        numbers.append(int(part))
    stated = len(numbers)
    major, minor, patch = (*numbers, 0, 0, 0)[:3]
    prerelease = match.group(5) or ""
    if stated < 3 and prerelease:
        return None
    try:
        low = SemVer(f"{major}.{minor}.{patch}{prerelease}")
    except ValueError:
        # A prerelease identifier that is empty or a number with a leading zero.
        return None
    if from_prerelease and stated < 3:
        low = _semver_floor(major, minor, patch)
    if not stated:
        # ``*`` is every release; no other operator takes it.
        return [(">=", low)] if op in ("=", ">=") else None
    # The release that follows every version sharing the first one, two, or
    # three segments.
    bumps = ((major + 1, 0, 0), (major, minor + 1, 0), (major, minor, patch + 1))
    if op == "^":
        # The first non-zero segment may not change.
        fixed = next((index for index, number in enumerate(numbers) if number), stated - 1)
        return [(">=", low), ("<", _semver_floor(*bumps[fixed]))]
    if op == "~":
        # The minor may not change, or the major when no minor is stated.
        return [(">=", low), ("<", _semver_floor(*bumps[min(stated, 2) - 1]))]
    if op == ">=":
        return [(op, low)]
    if stated == 3:
        return [("==" if op == "=" else op, low)]
    # A version that stops early covers everything it prefixes.
    if op == "<":
        return [(op, _semver_floor(major, minor, patch))]
    bump = bumps[stated - 1]
    if op == ">":
        first = SemVer(major=bump[0], minor=bump[1], patch=bump[2])
        return [(">=", _semver_floor(*bump) if from_prerelease else first)]
    upper = ("<", _semver_floor(*bump))
    return [(">=", low), upper] if op == "=" else [upper]


def _in_semver_set(version: SemVer, bounds: list[_SemverBound], *, prereleases: bool) -> bool:
    """Whether a version is in a comparator set, as node-semver and Cargo read one.

    Every comparator holds by precedence. Unless ``prereleases`` are admitted,
    a prerelease is in the set only when a comparator on its own
    ``major.minor.patch`` names a prerelease.
    """
    if not all(_COMPARISONS[op](version, bound) for op, bound in bounds):
        return False
    return (
        prereleases
        or not version.prerelease
        or any(bound.prerelease and bound.truncate() == version.truncate() for _, bound in bounds)
    )


def _npm_set(text: str, *, prereleases: bool) -> list[_SemverBound] | None:
    """Read an npm comparator set, or None when it is not one.

    Its comparators are separated by a space; ``A - B`` is the set ``>=A <=B``.
    """
    low, hyphen, high = text.partition(" - ")
    bounds: list[_SemverBound] = []
    for comparator in [f">={low}", f"<={high}"] if hyphen else low.split(" "):
        match = _NPM_COMPARATOR_RE.fullmatch(comparator)
        if match is None:
            return None
        op, tilde, stated = match.groups("")
        if _NPM_ANY_VERSION_RE.fullmatch(stated):
            # ``^*`` and ``<=*`` are ``*``; ``<*`` and ``>*`` hold nothing, as ``<0.0.0-0`` does.
            op, tilde, stated = ("<", "", "0") if op in ("<", ">") else ("", "", "*")
        read = _semver_bounds(f"{op}{tilde}{stated}", from_prerelease=prereleases)
        if read is None:
            return None
        bounds.extend(read)
    return bounds


def _npm_range(spec: str, *, prereleases: bool = False) -> Callable[[SemVer], bool | None]:
    """Parse an npm range, comparator sets joined by ``||``, into a predicate.

    It takes a version without build metadata, and answers None for one that
    only a set which could not be read may hold (:func:`_unless_unread`).
    ``prereleases`` is node-semver's ``includePrerelease``.
    """
    spec = _NPM_OPERATOR_SPACE_RE.sub(r"\1", spec)
    spec = _NPM_RUN_OF_WHITESPACE_RE.sub(" ", spec)
    sets: list[list[_SemverBound]] = []
    unread = False
    for alternative in (part.strip() or "*" for part in spec.split("||")):
        bounds = _npm_set(alternative, prereleases=prereleases)
        if bounds is not None:
            sets.append(bounds)
        elif _NPM_NO_VERSION_RE.fullmatch(alternative) is None:
            unread = True
    # A tag that stands alone names a version, and nothing here says which.
    return _unless_unread(
        lambda version: any(
            _in_semver_set(version, bounds, prereleases=prereleases) for bounds in sets
        ),
        unread or not sets,
    )


def select_npm_version(version_constraint: str, published_versions: list[str]) -> str | None:
    """Select the highest published npm version that matches the constraint."""
    spec = version_constraint.strip()
    if not spec or spec.startswith(_UNSUPPORTED_NPM_PREFIXES):
        return None

    if _has_too_many_words(spec):
        return None

    in_range = _npm_range(spec)
    candidates: list[tuple[SemVer, str]] = []
    for raw_version in published_versions:
        parsed = _npm_version(raw_version)
        admitted = parsed is not None and in_range(parsed)
        if admitted is None:
            return None
        if parsed is not None and admitted:
            candidates.append((parsed, raw_version))

    if not candidates:
        return None
    return max(candidates, key=lambda item: item[0])[1]


def resolve_npm_spec(package_data: dict, version_constraint: str) -> str:
    """Resolve an npm version spec against the registry's ``/{name}`` response.

    Handles npm dist-tags (``"latest"``, ``"next"``, ``"beta"``, or any custom
    tag the publisher set) by consulting the response's ``dist-tags`` field
    first. Falls back to semver-range resolution via :func:`select_npm_version`
    against the ``versions`` map. Returns the resolved version string, or ""
    if no match.
    """
    spec = version_constraint.strip()
    dist_tags = package_data.get("dist-tags", {})
    if isinstance(dist_tags, dict):
        tag_version = dist_tags.get(spec)
        if isinstance(tag_version, str) and tag_version:
            return tag_version
    versions = package_data.get("versions", {})
    version_map = versions if isinstance(versions, dict) else {}
    return select_npm_version(spec, list(version_map)) or ""


# --- Range matching ------------------------------------------------------
#
# Each ecosystem reads version strings and constraint strings its own way. A
# grammar turns a version into a value that orders the way the ecosystem
# orders versions, and a constraint into a predicate over those values.
#
# A prerelease satisfies a constraint only where the ecosystem's resolver
# would consider it: when the constraint itself names a prerelease (PEP 440,
# npm, Cargo, RubyGems, Hex, NuGet), or reaches down to its stability
# (Composer). Maven ranges and Go and R requirements are plain comparisons.
# A matcher built with ``prereleases`` leaves that rule out: a prerelease
# satisfies the constraint when it lies inside its bounds.
#
# A constraint of several alternatives is judged one by one. An alternative
# that names no version (a branch, a tag beside a range) is one that no version
# satisfies. A matcher answers None for a version that only an alternative
# which could not be read may hold.

_Matcher = Callable[[Any], bool | None]

_COMPARISONS: dict[str, Callable[[Any, Any], bool]] = {
    "=": operator.eq,
    "==": operator.eq,
    "!=": operator.ne,
    "<>": operator.ne,
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
}


@dataclass(frozen=True)
class _Grammar:
    """How one ecosystem reads versions and constraints.

    ``version`` parses a version string into an orderable value, or None when
    it is not a version of this ecosystem. ``prerelease`` tells whether such a
    value is a prerelease. ``matcher`` parses a non-empty constraint into a
    predicate over parsed versions, or None when the grammar does not read it.
    Its second argument tells whether every prerelease inside the bounds of
    the constraint is admitted.
    """

    version: Callable[[str], Any | None]
    prerelease: Callable[[Any], bool]
    matcher: Callable[[str, bool], _Matcher | None]


def _plain(matcher: Callable[[str], _Matcher | None]) -> Callable[[str, bool], _Matcher | None]:
    """The matcher of a grammar that compares a prerelease like any other version."""
    return lambda constraint, _prereleases: matcher(constraint)


def _compare(op: str, bound: Any) -> _Matcher:
    """Predicate ``version <op> bound``."""
    compare = _COMPARISONS[op]
    return lambda version: compare(version, bound)


def _any_of(alternatives: list[list[_Matcher]]) -> _Matcher:
    """Predicate true when every test of at least one alternative is."""
    return lambda version: any(all(test(version) for test in tests) for tests in alternatives)


def _unless_unread(matcher: _Matcher, unread: bool) -> _Matcher:
    """``matcher`` for the alternatives that were read; ``unread`` tells whether others were not."""
    return lambda version: matcher(version) or (None if unread else False)


# PEP 440 (Python), and Poetry's operators.

_PYTHON_OPERATOR_SPACE_RE = re.compile(r"(===|==|~=|!=|<=|>=|<|>|=|\^|~)\s+")


def _python_version(text: str) -> PackagingVersion | None:
    if _has_oversized_number(text):
        return None
    try:
        return PackagingVersion(text)
    except InvalidVersion:
        return None


def _python_is_prerelease(version: PackagingVersion) -> bool:
    return version.is_prerelease


def _python_term(term: str) -> str:
    """One requirement as PEP 440 writes it.

    A bare version pins it. ``*``, ``=``, ``^`` and ``~`` are Poetry's: ``=``
    is ``==``, ``^`` keeps the first segment that is not zero, and ``~`` the
    minor, or the major when no minor is stated.
    """
    if term == "*":
        return ""
    if term[0].isdigit():
        return f"=={term}"
    if term[0] == "=" and not term.startswith("=="):
        return f"={term}"
    if term[0] not in "^~" or term.startswith("~="):
        return term
    version = _python_version(term[1:])
    if version is None:
        return term
    release = version.release[:3]
    if term[0] == "^":
        index = next((i for i, number in enumerate(release) if number), len(release) - 1)
    else:
        index = min(len(release), 2) - 1
    upper = ".".join(map(str, (*release[:index], release[index] + 1)))
    return f">={version},<{version.epoch}!{upper}"


def _python_alternatives(constraint: str) -> list[SpecifierSet | None]:
    """Read a constraint as specifier sets, of which a version has to meet one.

    PEP 440, and what Poetry adds to it: its own operators
    (:func:`_python_term`), a space for a comma, and ``|`` or ``||`` between
    alternatives. None stands for an alternative that cannot be read.
    """

    def _read(alternative: str) -> SpecifierSet | None:
        terms = _PYTHON_OPERATOR_SPACE_RE.sub(r"\1", alternative.replace(",", " ")).split()
        if not terms or _has_oversized_number(alternative):
            return None
        try:
            return SpecifierSet(",".join(map(_python_term, terms)))
        except InvalidSpecifier:
            return None

    if any(marker in constraint for marker in _UNSUPPORTED_PYTHON_MARKERS):
        return [None]
    return [_read(alternative) for alternative in re.split(r"\|\|?", constraint)]


def _python_matcher(constraint: str, prereleases: bool) -> _Matcher:
    alternatives = _python_alternatives(constraint)
    specifiers = [specifier for specifier in alternatives if specifier is not None]
    return _unless_unread(
        lambda version: any(
            specifier.contains(version, prereleases=prereleases or bool(specifier.prereleases))
            for specifier in specifiers
        ),
        len(specifiers) < len(alternatives),
    )


# Semantic Versioning: npm, Cargo, Hex, Go.


def _semver(text: str) -> SemVer | None:
    """Parse strict semver, without its build metadata: it never orders versions."""
    if _has_oversized_number(text):
        return None
    try:
        return SemVer(text).truncate("prerelease")
    except ValueError:
        return None


def _semver_is_prerelease(version: SemVer) -> bool:
    return bool(version.prerelease)


def _npm_version(text: str) -> SemVer | None:
    return _semver(text.removeprefix("v"))


def _npm_matcher(constraint: str, prereleases: bool) -> _Matcher | None:
    spec = constraint.strip()
    if spec.startswith(_UNSUPPORTED_NPM_PREFIXES):
        return None
    # ``==1.2.3`` is how a lockfile entry is written here: an exact version.
    return _npm_range(spec.removeprefix("=="), prereleases=prereleases)


_CARGO_BARE_VERSION_RE = re.compile(r"\d+(?:\.\d+){0,2}(?:[-+].*)?")


def _cargo_matcher(constraint: str, prereleases: bool) -> _Matcher | None:
    """Cargo requirements: comma-separated comparators, a bare version is a caret."""
    spec = constraint.strip()
    # ``==1.2.3`` is how a lockfile entry is written here: Cargo's ``=``, where
    # a bare version in a manifest is a caret.
    bare = "=" if spec.startswith("==") else "^"
    bounds: list[_SemverBound] = []
    for raw in spec.removeprefix("==").split(","):
        comparator = _NPM_OPERATOR_SPACE_RE.sub(r"\1", raw.strip())
        # A wildcard (``1.*``, ``1.2.x``) covers what it prefixes; it is no caret.
        if _CARGO_BARE_VERSION_RE.fullmatch(comparator):
            comparator = f"{bare}{comparator}"
        read = _semver_bounds(comparator)
        if read is None:
            return None
        bounds.extend(read)
    return lambda version: _in_semver_set(version, bounds, prereleases=prereleases)


_HEX_COMPARATOR_RE = re.compile(
    r"(==|!=|>=|<=|~>|>|<)?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
)


def _hex_alternative(text: str) -> tuple[list[_Matcher], bool] | None:
    """The tests of comparators joined by ``and``, and whether one names a prerelease."""
    names_prerelease = False
    tests: list[_Matcher] = []
    for comparator in text.split(" and "):
        match = _HEX_COMPARATOR_RE.fullmatch(comparator)
        if match is None:
            return None
        op, major, minor, patch, prerelease = match.groups()
        bound = _semver(f"{major}.{minor or 0}.{patch or 0}{prerelease or ''}")
        # ``~>`` needs a minor to say which segment may grow.
        if bound is None or (op == "~>" and minor is None):
            return None
        names_prerelease = names_prerelease or bool(bound.prerelease)
        if op != "~>":
            tests.append(_compare(op or "==", bound))
        elif patch is None:
            tests.append(lambda v, b=bound: v >= b and v.major == b.major)
        else:
            tests.append(lambda v, b=bound: v >= b and (v.major, v.minor) == (b.major, b.minor))
    return tests, names_prerelease


def _hex_matcher(constraint: str, prereleases: bool) -> _Matcher:
    """Elixir requirements: comparators joined by ``and`` / ``or``; bare means ``==``."""
    parsed = [_hex_alternative(text) for text in " ".join(constraint.split()).split(" or ")]
    read = [alternative for alternative in parsed if alternative is not None]
    admitted = prereleases or any(names_prerelease for _, names_prerelease in read)
    in_range = _any_of([tests for tests, _ in read])
    return _unless_unread(
        lambda version: (admitted or not version.prerelease) and in_range(version),
        len(read) < len(parsed),
    )


def _go_version(text: str) -> SemVer | None:
    text = text.strip()
    return _semver(text[1:].removesuffix("+incompatible")) if text.startswith("v") else None


def _go_matcher(constraint: str) -> _Matcher | None:
    """A ``go.mod`` requirement is a minimum: minimal version selection may raise it."""
    spec = constraint.strip()
    # ``==v1.2.3`` is how a resolved row is written: that version, not a minimum.
    op = "==" if spec.startswith("==") else ">="
    bound = _go_version(spec.removeprefix("=="))
    return None if bound is None else _compare(op, bound)


# RubyGems.

_GEM_VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_GEM_SEGMENT_RE = re.compile(r"[0-9]+|[A-Za-z]+")
_GEM_REQUIREMENT_RE = re.compile(r"(==|=|!=|>=|<=|~>|>|<)?\s*(\S+)")

_GemSegments = tuple["int | str", ...]


def _gem_segments(text: str) -> _GemSegments | None:
    """Split a gem version into its numeric and letter segments."""
    text = text.strip()
    if not _GEM_VERSION_RE.fullmatch(text) or _has_oversized_number(text):
        return None
    # RubyGems reads ``1.0-rc1`` as ``1.0.pre.rc1``.
    found = _GEM_SEGMENT_RE.findall(text.replace("-", ".pre."))
    return tuple(int(part) if part.isdigit() else part for part in found)


def _gem_release_length(segments: _GemSegments) -> int:
    """How many leading segments are numeric: the release part."""
    return next((i for i, s in enumerate(segments) if isinstance(s, str)), len(segments))


def _gem_canonical(segments: _GemSegments) -> _GemSegments:
    """Drop the zeros that end the release part and the prerelease part."""
    split = _gem_release_length(segments)
    release, prerelease = list(segments[:split]), list(segments[split:])
    for part in (release, prerelease):
        while part and part[-1] == 0:
            part.pop()
    return (*release, *prerelease)


def _gem_cmp(left: _GemSegments, right: _GemSegments) -> int:
    """Order two canonical gem versions; a letter segment sorts below a number."""
    for index in range(max(len(left), len(right))):
        a = left[index] if index < len(left) else 0
        b = right[index] if index < len(right) else 0
        if a == b:
            continue
        if isinstance(a, str) != isinstance(b, str):
            return -1 if isinstance(a, str) else 1
        return -1 if a < b else 1  # ty: ignore[unsupported-operator]
    return 0


_gem_key = functools.cmp_to_key(_gem_cmp)


def _gem_version(text: str) -> Any | None:
    segments = _gem_segments(text)
    return None if segments is None else _gem_key(_gem_canonical(segments))


def _gem_is_prerelease(version: Any) -> bool:
    return _gem_release_length(version.obj) < len(version.obj)


def _gem_release(version: Any) -> Any:
    """The version without its prerelease part."""
    segments = version.obj
    return _gem_key(_gem_canonical(segments[: _gem_release_length(segments)]))


def _gem_pessimistic(segments: _GemSegments) -> _Matcher:
    """``~> X``: at least ``X``, below its bump (``5.3.1`` up to ``5.4``, ``5`` up to ``6``)."""
    bound = _gem_key(_gem_canonical(segments))
    release = list(segments[: _gem_release_length(segments)])
    if len(release) > 1:
        release.pop()
    release[-1] += 1  # ty: ignore[unsupported-operator]
    upper = _gem_key(_gem_canonical(tuple(release)))
    # The release of the candidate is compared, so that a prerelease of the
    # bump itself stays out.
    return lambda version: version >= bound and _gem_release(version) < upper


def _gem_matcher(constraint: str, prereleases: bool) -> _Matcher | None:
    """``Gem::Requirement``: comma-separated, a bare version means ``=``."""
    names_prerelease = prereleases
    tests: list[_Matcher] = []
    for raw in constraint.split(","):
        match = _GEM_REQUIREMENT_RE.fullmatch(raw.strip())
        segments = _gem_segments(match.group(2)) if match else None
        if match is None or segments is None:
            return None
        bound = _gem_key(_gem_canonical(segments))
        names_prerelease = names_prerelease or _gem_is_prerelease(bound)
        if match.group(1) == "~>":
            tests.append(_gem_pessimistic(segments))
        else:
            tests.append(_compare(match.group(1) or "=", bound))
    # As in dependency resolution: a prerelease is a candidate only when the
    # requirement names one.
    return lambda version: (
        (names_prerelease or not _gem_is_prerelease(version))
        and all(test(version) for test in tests)
    )


# Composer.

_COMPOSER_STABILITY = {
    "dev": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "rc": 3,
    "stable": 4,
    "patch": 5,
    "pl": 5,
    "p": 5,
}
_COMPOSER_STABLE = _COMPOSER_STABILITY["stable"]
_COMPOSER_STABILITY_FLAGS = ("dev", "alpha", "beta", "rc", "stable")
_COMPOSER_OPERATORS = ("<=", ">=", "<>", "!=", "==", "<", ">", "=", "^", "~")
_COMPOSER_VERSION_RE = re.compile(
    r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p|dev)[._-]?(\d*))?"
    r"(?:\+[0-9A-Za-z.-]+)?",
    re.IGNORECASE,
)
_COMPOSER_WILDCARD_RE = re.compile(r"v?((?:\d+\.){0,3})[*x](?:\.[*x])*", re.IGNORECASE)
_COMPOSER_OPERATOR_SPACE_RE = re.compile(r"(<=|>=|<>|!=|==|<|>|=|\^|~)\s+")
# ``dev-main``, ``feature-dev``, ``1.x-dev``, and the commit it may name.
_COMPOSER_BRANCH_RE = re.compile(
    r"(?:dev-[^\s#]+|[0-9A-Za-z./*-]+-dev|master|trunk|default)(?:#\S+)?", re.IGNORECASE
)

# Four numeric segments, then the stability rank and its number.
_ComposerVersion = tuple[int, int, int, int, int, int]
# What one comparator contributes: its tests, and the least stable version it names.
_ComposerAtom = tuple[list[_Matcher], int]


@dataclass(frozen=True)
class _ComposerBound:
    """A version as a constraint names it.

    ``stated`` is how many numeric segments it states, and ``suffixed`` tells
    whether it states a stability (``2.0-beta2``, ``1.0-stable``).
    """

    version: _ComposerVersion
    stated: int
    suffixed: bool

    @property
    def edge(self) -> _ComposerVersion:
        """The version as the end of a range.

        A version without a stability stands for its lowest build, which is
        how ``>=1.0`` admits and ``<2.0`` excludes the prereleases of each.
        """
        return self.version if self.suffixed else _composer_floor(self.version[:4])


def _composer_bound(text: str) -> _ComposerBound | None:
    match = _COMPOSER_VERSION_RE.fullmatch(text.strip())
    if match is None or _has_oversized_number(text):
        return None
    numbers = [int(part) for part in match.group(1, 2, 3, 4) if part is not None]
    suffix = match.group(5)
    stability = _COMPOSER_STABILITY[(suffix or "stable").lower()]
    version = _composer_build(numbers, stability, int(match.group(6) or 0))
    return _ComposerBound(version, stated=len(numbers), suffixed=suffix is not None)


def _composer_build(numbers: Iterable[int], stability: int, number: int) -> _ComposerVersion:
    major, minor, patch, fourth = (*numbers, 0, 0, 0, 0)[:4]
    return (major, minor, patch, fourth, stability, number)


def composer_version(text: str) -> _ComposerVersion | None:
    """Parse a Composer version (``1.2.3``, ``v2.0.0-beta1``); None for a branch."""
    parsed = _composer_bound(text)
    return None if parsed is None else parsed.version


def _composer_is_prerelease(version: _ComposerVersion) -> bool:
    return version[4] < _COMPOSER_STABLE


def _composer_floor(numbers: Iterable[int]) -> _ComposerVersion:
    """The lowest version with these leading segments: its ``-dev`` build."""
    return _composer_build(numbers, 0, 0)


def _composer_bumped(numbers: list[int], index: int) -> _ComposerVersion:
    """Exclusive upper bound: segment ``index`` raised by one, the rest zeroed."""
    return _composer_floor([*numbers[:index], numbers[index] + 1])


def _composer_atom(atom: str, flag: int) -> _ComposerAtom | None:
    """Read one comparator: a wildcard, ``^`` / ``~``, a comparison, a bare version, or a branch.

    ``flag`` is the stability its ``@flag`` names, stable without one. No
    numbered version satisfies a branch.
    """
    if _has_oversized_number(atom):
        return None
    wildcard = _COMPOSER_WILDCARD_RE.fullmatch(atom)
    if wildcard is not None:
        prefix = [int(part) for part in wildcard.group(1).split(".") if part]
        if not prefix:
            return [], _COMPOSER_STABLE
        upper = _composer_bumped(prefix, len(prefix) - 1)
        return [_compare(">=", _composer_floor(prefix)), _compare("<", upper)], _COMPOSER_STABLE
    op = next((o for o in _COMPOSER_OPERATORS if atom.startswith(o)), "")
    bound = _composer_bound(atom[len(op) :])
    if bound is None:
        if _COMPOSER_BRANCH_RE.fullmatch(atom) is None:
            return None
        return [lambda _version: False], _COMPOSER_STABILITY["dev"]
    numbers = list(bound.version[: bound.stated])
    named = min(bound.version[4], _COMPOSER_STABLE)
    if op == "^":
        # The first non-zero segment may not change.
        index = min(next((i for i, n in enumerate(numbers) if n), bound.stated - 1), 2)
        return [_compare(">=", bound.edge), _compare("<", _composer_bumped(numbers, index))], named
    if op == "~":
        # The last stated segment may grow.
        upper = _composer_bumped(numbers, max(bound.stated - 2, 0))
        return [_compare(">=", bound.edge), _compare("<", upper)], named
    if op in ("", "=", "=="):
        return [_compare("==", bound.version)], named
    if flag < _COMPOSER_STABLE and bound.version[4] == _COMPOSER_STABLE:
        # ``<=2.0@beta`` is ``<=2.0-beta``: 2.0 itself is above it.
        return [_compare(op, _composer_build(bound.version[:4], flag, 0))], named
    return [_compare(op, bound.edge if op in (">=", "<") else bound.version)], named


def _composer_hyphen(low: str, high: str) -> _ComposerAtom | None:
    """``1.0 - 2.0``: inclusive, a partial upper bound covering all it prefixes."""
    lower, upper = _composer_bound(low), _composer_bound(high)
    if lower is None or upper is None:
        return None
    if upper.suffixed or upper.stated > 2:
        ceiling = _compare("<=", upper.version)
    else:
        numbers = list(upper.version[: upper.stated])
        ceiling = _compare("<", _composer_bumped(numbers, upper.stated - 1))
    named = min(lower.version[4], upper.version[4], _COMPOSER_STABLE)
    return [_compare(">=", lower.edge), ceiling], named


def _composer_alternative(text: str) -> _ComposerAtom | None:
    """Read comparators that all have to hold, separated by a space or a comma."""
    words = _COMPOSER_OPERATOR_SPACE_RE.sub(r"\1", text.replace(",", " ")).split()
    if not words:
        return None
    tests: list[_Matcher] = []
    named = _COMPOSER_STABLE
    index = 0
    while index < len(words):
        joint = words[index + 1] if index + 2 < len(words) else ""
        if joint == "-":
            atom = _composer_hyphen(words[index], words[index + 2])
        else:
            version, _, flag = words[index].partition("@")
            if flag and flag.lower() not in _COMPOSER_STABILITY_FLAGS:
                return None
            stability = _COMPOSER_STABILITY[flag.lower() or "stable"]
            named = min(named, stability)
            atom = _composer_atom(version or "*", stability)
        if atom is None:
            return None
        tests.extend(atom[0])
        named = min(named, atom[1])
        # ``dev-main as 1.0`` asks for ``dev-main``; what others see it as is no condition.
        index += 3 if joint in ("-", "as") else 1
    return tests, named


def _composer_matcher(constraint: str, prereleases: bool) -> _Matcher:
    """Composer constraints: space or comma is AND, ``|`` / ``||`` is OR."""
    parsed = [_composer_alternative(text) for text in re.split(r"\|\|?", constraint)]
    read = [alternative for alternative in parsed if alternative is not None]
    # The stability a version must reach: what an ``@flag`` says, else that of
    # the least stable version the constraint names, else stable.
    floor = min((named for _, named in read), default=_COMPOSER_STABLE)
    in_range = _any_of([tests for tests, _ in read])
    return _unless_unread(
        lambda version: (prereleases or version[4] >= floor) and in_range(version),
        len(read) < len(parsed),
    )


# NuGet.

_NUGET_VERSION_RE = re.compile(
    r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?"
)
# Floats its last number, its prerelease label, or both.
_NUGET_FLOATING_RE = re.compile(r"((?:\d+\.){0,3})(\*|\d+)(?:-([0-9A-Za-z.-]*)\*)?")

# Paket's comparisons; ``=`` is read before them, as one version.
_PAKET_OPERATOR_SPACE_RE = re.compile(r"(~>|<=|>=|<|>)\s+")
_PAKET_COMPARISON_RE = re.compile(r"(~>|<=|>=|<|>)(.+)")

# Four numeric segments, then ``(1,)`` for a release or ``(0, identifiers)``
# for a prerelease, so that a release sorts above its own prereleases.
_NugetVersion = tuple[Any, ...]


def _nuget_parse(text: str) -> tuple[_NugetVersion, str] | None:
    """Parse a NuGet version: its sort key, and its normalized spelling.

    NuGet reads ``1.2``, ``1.2.0``, and ``1.2.0.0`` as one version, and
    nuget.org lists and serves it under the normalized spelling alone: three
    numeric segments, a fourth only when it is not zero, no leading zeros,
    no build metadata. A prerelease label is kept as written.
    """
    match = _NUGET_VERSION_RE.fullmatch(text.strip())
    if match is None or _has_oversized_number(text):
        return None
    numbers = tuple(int(part or 0) for part in match.group(1, 2, 3, 4))
    normalized = ".".join(str(number) for number in (numbers if numbers[3] else numbers[:3]))
    label = match.group(5)
    if label is None:
        return (*numbers, (1,)), normalized
    # SemVer 2 precedence: a numeric identifier sorts below a textual one.
    identifiers = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part.lower()) for part in label.split(".")
    )
    return (*numbers, (0, identifiers)), f"{normalized}-{label}"


def _nuget_version(text: str) -> _NugetVersion | None:
    parsed = _nuget_parse(text)
    return None if parsed is None else parsed[0]


def _nuget_is_prerelease(version: _NugetVersion) -> bool:
    return version[4][0] == 0


def _nuget_label(version: _NugetVersion) -> str:
    """The prerelease label of a parsed version in lowercase; empty for a release."""
    if not _nuget_is_prerelease(version):
        return ""
    return ".".join(text or str(number) for _, number, text in version[4][1])


@dataclass(frozen=True)
class NugetRange:
    """A parsed NuGet version range.

    ``minimum`` is an inclusive lower bound that lies inside the range: the
    version NuGet restores when it is published. It is the whole of a bare
    version or of ``[1.2.3]`` and the lower end of ``[1.0,2.0)``, in the
    normalized spelling nuget.org serves it under (``1.0.0`` for ``1.0``),
    and is empty when the range has no such bound (``(1.0,)``, ``(,2.0]``) or
    floats (``1.*``, ``[1.*,3.0)``). ``exact`` tells a range that names one
    version from one that bounds several. A ``floating`` range, and one Paket writes
    (``~> 1.2``), resolves to its highest match; any other one to its lowest.
    """

    matches: _Matcher
    minimum: str = ""
    exact: bool = False
    floating: bool = False


def _nuget_bounded(bounds: list[tuple[str, _NugetVersion]], prereleases: bool) -> _Matcher:
    """Predicate for a set of bounds: a prerelease needs one of them to name one."""
    names_prerelease = prereleases or any(_nuget_is_prerelease(bound) for _, bound in bounds)
    return lambda version: (
        (names_prerelease or not _nuget_is_prerelease(version))
        and all(_COMPARISONS[op](version, bound) for op, bound in bounds)
    )


def _nuget_floating(text: str, prereleases: bool) -> _Matcher | None:
    """Predicate for a floating version (``1.*``, ``1.0.0-beta.*``), None when it is not one."""
    floating = _NUGET_FLOATING_RE.fullmatch(text)
    if floating is None or not text.endswith("*"):
        return None
    leading, last, label = floating.groups()
    prefix = tuple(int(part) for part in leading.split(".") if part)
    if last != "*":
        prefix = (*prefix, int(last), 0, 0, 0)[:4]
    return lambda version: (
        version[: len(prefix)] == prefix
        and (
            not _nuget_is_prerelease(version)
            or (label is None and prereleases)
            or (label is not None and _nuget_label(version).startswith(label.lower()))
        )
    )


def _paket_range(spec: str, prereleases: bool) -> NugetRange | None:
    """Parse a Paket requirement: comparisons that all hold, then the prereleases it takes.

    ``~> 1.2``, ``>= 1.2 < 2``, ``>= 3 beta rc``, ``>= 3 prerelease``. A ``!``
    or ``@`` before it chooses how the package's own dependencies resolve.
    """
    bounds: list[tuple[str, _NugetVersion]] = []
    ceilings: list[tuple[int, ...]] = []
    labels: set[str] = set()
    for word in _PAKET_OPERATOR_SPACE_RE.sub(r"\1", spec.lstrip("!@")).split():
        comparison = _PAKET_COMPARISON_RE.fullmatch(word)
        if comparison is None:
            if not bounds or not word.isalpha():
                return None
            labels.add(word.lower())
            continue
        op, text = comparison.groups()
        parsed = _nuget_parse(text)
        if parsed is None:
            return None
        bound = parsed[0]
        if op == "~>":
            # The last stated segment may grow, and no prerelease of the
            # version that ends the range is inside it.
            stated = len(re.split(r"[-+]", text, maxsplit=1)[0].split("."))
            fixed = max(stated - 2, 0)
            ceilings.append((*bound[:fixed], bound[fixed] + 1))
            op = ">="
        bounds.append((op, bound))
    if not bounds:
        return None
    every = (
        prereleases
        or "prerelease" in labels
        or any(_nuget_is_prerelease(bound) for _, bound in bounds)
    )

    def matches(version: _NugetVersion) -> bool:
        # ``beta`` takes ``beta``, ``beta2`` and ``beta.2``.
        word = re.split(r"[^a-z]", _nuget_label(version), maxsplit=1)[0]
        if _nuget_is_prerelease(version) and not every and word not in labels:
            return False
        return all(_COMPARISONS[op](version, bound) for op, bound in bounds) and all(
            version[:4] < ceiling for ceiling in ceilings
        )

    return NugetRange(matches=matches, floating=True)


def parse_nuget_range(constraint: str, *, prereleases: bool = False) -> NugetRange | None:
    """Parse a NuGet range, or a Paket requirement.

    A NuGet range is a bare minimum, interval notation, or a floating
    version; :func:`_paket_range` reads what Paket writes with an operator.
    With ``prereleases`` the range matches every prerelease inside its bounds.
    """
    spec = constraint.strip()
    if spec.startswith("="):
        # Paket's exact version, and how a lockfile entry is written here:
        # the one-version range.
        spec = f"[{spec.lstrip('=').strip()}]"
    if _has_oversized_number(spec):
        return None
    floating = _nuget_floating(spec, prereleases)
    if floating is not None:
        return NugetRange(matches=floating, floating=True)
    if not (spec.startswith(("[", "(")) and spec.endswith(("]", ")"))):
        # A bare version is an inclusive minimum, and the version restored.
        bare = _nuget_parse(spec)
        if bare is None:
            return _paket_range(spec, prereleases)
        minimum, spelling = bare
        matches = _nuget_bounded([(">=", minimum)], prereleases)
        return NugetRange(matches=matches, minimum=spelling, exact=True)
    opening, closing = spec[0], spec[-1]
    ends = [end.strip() for end in spec[1:-1].split(",")]
    if len(ends) == 1:
        # ``[1.2.3]`` is the one-version range; ``(1.2.3)`` is not a range.
        only = _nuget_parse(ends[0])
        if only is None or (opening, closing) != ("[", "]"):
            return None
        matches = _nuget_bounded([("==", only[0])], prereleases)
        return NugetRange(matches=matches, minimum=only[1], exact=True)
    if len(ends) > 2:
        return None
    low, high = ends
    # The lower end may float, the upper one may not: ``[2.*,3.0)``.
    floating = _nuget_floating(low, prereleases) if opening == "[" else None
    if floating is not None:
        low = ""
    bounds: list[tuple[str, _NugetVersion]] = []
    spellings: dict[str, str] = {}
    for text, op in (
        (low, ">=" if opening == "[" else ">"),
        (high, "<=" if closing == "]" else "<"),
    ):
        if text:
            bound = _nuget_parse(text)
            if bound is None:
                return None
            bounds.append((op, bound[0]))
            spellings[text] = bound[1]
    if floating is not None:
        return NugetRange(
            matches=lambda version: (
                floating(version) and all(_COMPARISONS[op](version, bound) for op, bound in bounds)
            ),
            floating=True,
        )
    if not bounds:
        return None
    # An inclusive lower bound that its own range excludes (``[2.0,1.0]``) is
    # not a version to restore.
    inclusive = (
        bool(low)
        and opening == "["
        and all(_COMPARISONS[op](bounds[0][1], bound) for op, bound in bounds)
    )
    matches = _nuget_bounded(bounds, prereleases)
    return NugetRange(matches=matches, minimum=spellings[low] if inclusive else "")


def _nuget_matcher(constraint: str, prereleases: bool) -> _Matcher | None:
    parsed = parse_nuget_range(constraint, prereleases=prereleases)
    return None if parsed is None else parsed.matches


# Maven and Gradle.

_MAVEN_TOKEN_RE = re.compile(r"[0-9]+|[a-z]+|[-_+]")
_MAVEN_NOT_A_VERSION_RE = re.compile(r"[\s$,()\[\]]")
_MAVEN_RELEASE_RANK = 6
_MAVEN_QUALIFIER_RANKS = {
    "alpha": 1,
    "beta": 2,
    "milestone": 3,
    "rc": 4,
    "cr": 4,
    "snapshot": 5,
    "ga": _MAVEN_RELEASE_RANK,
    "final": _MAVEN_RELEASE_RANK,
    "release": _MAVEN_RELEASE_RANK,
    "sp": 7,
}
_MAVEN_NEUTRAL_ENDS = frozenset({0, "-", "ga", "final", "release"})
_MAVEN_SHORT_QUALIFIERS = {"a": "alpha", "b": "beta", "m": "milestone"}
# Qualifiers Maven orders after a release and publishers use before one.
_MAVEN_PRERELEASE_WORDS = frozenset({"dev", "pre", "preview", "eap", "ea", "nightly", "canary"})
# One interval of a range. What its brackets hold is split afterwards. Gradle
# also writes an exclusive end with the bracket that points away: ``]1.0,2.0[``.
_MAVEN_INTERVAL_RE = re.compile(r"([\[(\]])([^\[\]()]*)([\])\[])")

# Numbers and qualifiers, and ``-`` where a sub-version starts.
_MavenTokens = tuple["int | str", ...]


class _MavenVersion(NamedTuple):
    text: str
    tokens: _MavenTokens


def _maven_tokens(text: str) -> _MavenTokens | None:
    """Split a Maven version into numbers and lowercased qualifiers.

    A hyphen after a number starts a sub-version, and so does a qualifier
    wherever it stands: ``1.0.rc1`` is ``1.0-rc1``. A number that follows a
    qualifier belongs to it, whatever separates the two.
    """
    text = text.strip().lower()
    if _MAVEN_NOT_A_VERSION_RE.search(text) or _has_oversized_number(text):
        return None
    tokens: list[int | str] = []
    for part in _MAVEN_TOKEN_RE.findall(text):
        last = tokens[-1] if tokens else "-"
        if part.isdigit():
            if last in _MAVEN_SHORT_QUALIFIERS:
                # ``a1`` / ``b2`` / ``m3`` abbreviate alpha / beta / milestone.
                tokens[-1] = _MAVEN_SHORT_QUALIFIERS[str(last)]
            tokens.append(int(part))
        elif part.isalpha():
            tokens.extend([part] if last == "-" else ["-", part])
        elif isinstance(last, int):
            tokens.append("-")
    return tuple(tokens) or None


def _maven_canonical(tokens: _MavenTokens) -> _MavenTokens:
    """Drop what ends a version, or a part of it before ``-``, without changing it.

    ``1.0.0`` and ``1.0-ga`` are ``1``, and ``1.0.0-rc1`` is ``1-rc1``.
    """
    kept: list[int | str] = []
    for item in (*tokens, "-"):
        while item == "-" and kept and kept[-1] in _MAVEN_NEUTRAL_ENDS:
            kept.pop()
        kept.append(item)
    return tuple(kept[:-1])


def _maven_item(item: int | str | None, other: int | str | None) -> tuple[int, int, str]:
    """Sort key of one token: a qualifier, then a sub-version, then a number.

    A missing token is what ends a version without changing it: zero beside a
    number, a release beside a qualifier, and an empty sub-version beside one.
    """
    if item is None:
        item = 0 if isinstance(other, int) else "-" if other == "-" else "release"
    if isinstance(item, int):
        return (2, item, "")
    if item == "-":
        return (1, 0, "")
    rank = _MAVEN_QUALIFIER_RANKS.get(item)
    # An unknown qualifier sorts after every known one, alphabetically.
    return (0, 8, item) if rank is None else (0, rank, "")


def _maven_cmp(left: _MavenVersion, right: _MavenVersion) -> int:
    """Order two Maven versions token by token."""
    for a, b in itertools.zip_longest(left.tokens, right.tokens):
        key_a, key_b = _maven_item(a, b), _maven_item(b, a)
        if key_a != key_b:
            return -1 if key_a < key_b else 1
    return 0


_maven_key = functools.cmp_to_key(_maven_cmp)


def _maven_version(text: str) -> Any | None:
    tokens = _maven_tokens(text)
    return (
        None
        if tokens is None
        else _maven_key(_MavenVersion(text.strip(), _maven_canonical(tokens)))
    )


def _maven_is_prerelease(version: Any) -> bool:
    return any(
        isinstance(token, str)
        and (
            _MAVEN_QUALIFIER_RANKS.get(token, _MAVEN_RELEASE_RANK) < _MAVEN_RELEASE_RANK
            or token in _MAVEN_PRERELEASE_WORDS
        )
        for token in version.obj.tokens
    )


def is_gradle_dynamic_version(version: str) -> bool:
    """Whether a Gradle version is a dynamic one rather than a version.

    A prefix version (``1.+``, ``1.2.+``, a bare ``+``) and a ``latest.*``
    selector (``latest.release``, ``latest.integration``) each name a set of
    versions. One is never a version to ask a registry for.
    """
    spec = version.strip()
    return spec.endswith("+") or spec.startswith("latest.")


# The characters of a Maven version: digits, letters, and the separators
# between them. A release-train name (``Aster.SR12``) and a version that
# starts with a letter (``r09``, ``v1.0``) are versions like any other.
_MAVEN_CONCRETE_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]*")
# What Maven replaces with the newest version it finds at build time.
_MAVEN_VERSION_MARKERS = frozenset({"RELEASE", "LATEST"})


def concrete_maven_version(version: str) -> str | None:
    """The version a Maven or Gradle version string names, when it names exactly one.

    A stated version (``1.2.3``, ``33.0.0-jre``, ``Aster.SR12``), a hard
    requirement on one (Maven's ``[1.2.3]``, Gradle's ``1.2.3!!``), and the
    ``==1.2.3`` form licenseal gives a resolved row each name that version,
    and it is returned without its decoration.

    None for a string that names several versions or none: a range
    (``[1.0,2.0)``), a Gradle dynamic version (``1.+``, ``+``,
    ``latest.release``), Maven's ``RELEASE`` and ``LATEST`` markers, an
    unresolved ``${…}`` property, an empty string, and text that is not a
    version. The literal text of one is not a version a registry has, so a
    caller requests nothing for it.
    """
    spec = version.strip().removeprefix("==").strip().removesuffix("!!").strip()
    if spec.startswith("[") and spec.endswith("]"):
        spec = spec[1:-1].strip()
    if not _MAVEN_CONCRETE_VERSION_RE.fullmatch(spec):
        return None
    if spec in _MAVEN_VERSION_MARKERS or is_gradle_dynamic_version(spec):
        return None
    return spec


def _maven_intervals(spec: str) -> list[tuple[str, list[str], str]] | None:
    """Split ``[1.0,2.0),[3.0,)`` into intervals: opening bracket, ends, closing bracket."""
    intervals: list[tuple[str, list[str], str]] = []
    position = 0
    for match in _MAVEN_INTERVAL_RE.finditer(spec):
        if spec[position : match.start()].strip() != ("," if intervals else ""):
            return None
        opening, content, closing = match.groups()
        intervals.append((opening, [end.strip() for end in content.split(",")], closing))
        position = match.end()
    return intervals if position == len(spec) else None


def _maven_matcher(constraint: str) -> _Matcher | None:
    """Maven ranges and Gradle's dynamic forms; a bare version is a minimum."""
    spec = constraint.strip()
    if spec.startswith("latest."):
        return lambda _version: True
    strict, marker, _preferred = spec.partition("!!")
    if spec.startswith("=="):
        spec = f"[{spec[2:].strip()}]"
    elif marker:
        # Gradle's shorthand for a strict version or range. What may follow is
        # the version it prefers there, which does not narrow the range.
        spec = strict if strict.endswith(("]", ")", "[", "+")) else f"[{strict.strip()}]"
    if spec.endswith("+"):
        # Gradle's prefix version, matched as text: ``1.+`` holds 1.10 and
        # ``1.1+`` holds both 1.1 and 1.10.
        prefix = spec[:-1]
        if prefix and _maven_tokens(prefix) is None:
            return None
        return lambda version: version.obj.text.startswith(prefix)
    if spec[0] not in "[(]":
        # Conflict resolution may raise a declared version, never lower it.
        minimum = _maven_version(spec)
        return None if minimum is None else _compare(">=", minimum)
    intervals = _maven_intervals(spec)
    if intervals is None:
        return None
    alternatives: list[list[_Matcher]] = []
    for opening, ends, closing in intervals:
        if len(ends) == 1:
            # ``[1.0]`` is exactly that version; ``(1.0)`` is not a range.
            only = _maven_version(ends[0])
            if only is None or (opening, closing) != ("[", "]"):
                return None
            alternatives.append([_compare("==", only)])
            continue
        if len(ends) > 2:
            return None
        low, high = ends
        tests: list[_Matcher] = []
        for text, op in (
            (low, ">=" if opening == "[" else ">"),
            (high, "<=" if closing == "]" else "<"),
        ):
            if text:
                bound = _maven_version(text)
                if bound is None:
                    return None
                tests.append(_compare(op, bound))
        if not tests:
            return None
        alternatives.append(tests)
    return _any_of(alternatives)


# R.

_R_VERSION_RE = re.compile(r"\d+(?:[.-]\d+)*")
_R_CONSTRAINT_RE = re.compile(r"(>=|<=|==|!=|>|<)\s*(\S+)")


def _r_version(text: str) -> tuple[int, ...] | None:
    text = text.strip()
    if not _R_VERSION_RE.fullmatch(text) or _has_oversized_number(text):
        return None
    return tuple(int(part) for part in re.split(r"[.-]", text))


def _r_matcher(constraint: str) -> _Matcher | None:
    match = _R_CONSTRAINT_RE.fullmatch(constraint.strip())
    bound = _r_version(match.group(2)) if match else None
    if match is None or bound is None:
        return None
    return _compare(match.group(1), bound)


def _never_prerelease(_version: Any) -> bool:
    return False


_GRAMMARS: dict[Ecosystem, _Grammar] = {
    Ecosystem.PYTHON: _Grammar(_python_version, _python_is_prerelease, _python_matcher),
    Ecosystem.NPM: _Grammar(_npm_version, _semver_is_prerelease, _npm_matcher),
    Ecosystem.RUST: _Grammar(_semver, _semver_is_prerelease, _cargo_matcher),
    Ecosystem.GO: _Grammar(_go_version, _semver_is_prerelease, _plain(_go_matcher)),
    Ecosystem.JAVA: _Grammar(_maven_version, _maven_is_prerelease, _plain(_maven_matcher)),
    Ecosystem.DOTNET: _Grammar(_nuget_version, _nuget_is_prerelease, _nuget_matcher),
    Ecosystem.PHP: _Grammar(composer_version, _composer_is_prerelease, _composer_matcher),
    Ecosystem.RUBY: _Grammar(_gem_version, _gem_is_prerelease, _gem_matcher),
    Ecosystem.HEX: _Grammar(_semver, _semver_is_prerelease, _hex_matcher),
    Ecosystem.R: _Grammar(_r_version, _never_prerelease, _plain(_r_matcher)),
}


def satisfies(
    ecosystem: Ecosystem, version: str, constraint: str, *, prereleases: bool = False
) -> bool | None:
    """Whether ``version`` satisfies ``constraint``, as ``ecosystem`` reads both.

    ``constraint`` is written the way the ecosystem's manifests write it
    (``>=2,<3``, ``^1.2``, ``~> 1.0``, ``[1.0,2.0)``); the ``==1.2.3`` form
    licenseal gives a lockfile entry is read as that exact version everywhere.
    An empty constraint is satisfied by anything.

    Returns None when the answer cannot be given: the constraint is not one
    the ecosystem's grammar reads (a URL, a dist-tag, an unresolved
    property), or ``version`` is not a version of that ecosystem. Of a
    constraint with alternatives, one that cannot be read matters only when
    no other one holds ``version``. No version satisfies a Composer branch.

    Prereleases follow each ecosystem's resolver: ``2.0.0-rc.1`` satisfies
    ``^1.0`` nowhere, and satisfies a range that would include it by order
    only when the range itself names a prerelease (in npm and Cargo, one of
    the same ``major.minor.patch``; in Composer, when the constraint's
    stability reaches it). Every bound of a range holds whichever of them
    names a prerelease: ``>=2.0.0-rc.1 <2.0.0`` holds ``2.0.0-rc.2`` and
    never ``2.0.0``. Maven ranges, and Go and R
    requirements, are plain comparisons, so ``[1.0,2.0)`` holds ``2.0-rc1``.
    Build metadata never changes the answer.

    With ``prereleases`` a prerelease satisfies every constraint whose bounds
    it lies in, as it does for a resolver that is told to take them:
    ``2.1.0-rc.1`` satisfies ``^2.0``, and ``1.0.0-rc.1`` does not.

    A bare version means what the ecosystem means by it: exactly that version
    (Python, npm, RubyGems, Hex, Composer), a caret range (Cargo), or a
    minimum (NuGet, Maven and Gradle, Go).
    """
    if not constraint.strip():
        return True
    grammar = _GRAMMARS[ecosystem]
    parsed = grammar.version(version)
    matcher = grammar.matcher(constraint, prereleases)
    if parsed is None or matcher is None:
        return None
    return matcher(parsed)


# A version as a constraint writes it, without operators and wildcards, and how
# many of them are looked at in two constraints.
_NAMED_VERSION_RE = re.compile(r"\d++(?:\.\d++)*+(?:-[0-9A-Za-z.]++)?+")
_MOST_NAMED_VERSIONS = 100


def have_common_version(ecosystem: Ecosystem, one: str, other: str) -> bool:
    """Whether a version that one of two constraints names satisfies both.

    Two ranges that overlap have the higher of their lower bounds in common,
    so that is a question of the versions they are written with. False when
    one of them is not understood, or when no version written in them shows
    that they overlap (``<3`` and ``<4``).
    """
    grammar = _GRAMMARS[ecosystem]
    matchers = [grammar.matcher(text, False) for text in (one, other) if text.strip()]
    named = itertools.islice(_NAMED_VERSION_RE.finditer(f"{one} {other}"), _MOST_NAMED_VERSIONS)
    versions = [grammar.version(match.group()) for match in named] or [grammar.version("1.0")]
    return any(
        version is not None
        and all(matcher is not None and matcher(version) for matcher in matchers)
        for version in versions
    )


def select_version(
    ecosystem: Ecosystem,
    constraint: str,
    published: Iterable[str],
    *,
    lowest: bool = False,
    release_first: bool = True,
) -> str | None:
    """Pick the published version that ``constraint`` resolves to.

    The highest version in ``published`` that satisfies ``constraint`` (the
    lowest with ``lowest=True``, for registries that resolve a range to its
    minimum), a release before any prerelease: a prerelease is picked only
    when no release satisfies the constraint and the constraint admits it.
    With ``release_first=False``, for a tool that takes a prerelease the
    constraint admits like any other version, their order alone decides.
    An empty constraint picks the latest release.

    Returns None when the constraint is not understood or is too long to be
    held against every version, or when nothing published satisfies it. So it
    does when an alternative that cannot be read may hold one of them. It
    never falls back to another version. Entries of ``published`` that are
    not versions are passed over.
    """
    grammar = _GRAMMARS[ecosystem]
    matcher = grammar.matcher(constraint, False) if constraint.strip() else (lambda _version: True)
    if matcher is None or _has_too_many_words(constraint):
        return None
    candidates: list[tuple[bool, Any, str]] = []
    for raw in published:
        parsed = grammar.version(raw)
        admitted = parsed is not None and matcher(parsed)
        if admitted is None:
            return None
        if admitted:
            candidates.append((not grammar.prerelease(parsed), parsed, raw))
    if release_first:
        candidates = [candidate for candidate in candidates if candidate[0]] or candidates
    if not candidates:
        return None
    pick = min if lowest else max
    return pick(candidates, key=lambda candidate: candidate[1])[2]
