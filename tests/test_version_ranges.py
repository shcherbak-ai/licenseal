"""``satisfies`` and ``select_version``: one table of cases per ecosystem.

Each row is ``(version, constraint, expected)``. ``None`` means the question
has no answer: the constraint is not one the ecosystem's grammar reads, or
the version is not a version of that ecosystem.
"""

from __future__ import annotations

import pytest

from licenseal.models import Ecosystem
from licenseal.resolvers.version_selection import (
    composer_version,
    have_common_version,
    is_gradle_dynamic_version,
    parse_nuget_range,
    satisfies,
    select_npm_version,
    select_python_version,
    select_version,
)

_PYTHON = [
    ("2.28.1", ">=2.0,<3", True),
    ("3.0.0", ">=2.0,<3", False),
    ("1.4.2", "~=1.4", True),
    ("2.0", "~=1.4", False),
    ("1.5", "!=1.5", False),
    ("1.0", "==1.*", True),
    # A bare version, and a lockfile entry, pin it.
    ("1.0", "1.0", True),
    ("1.1", "1.0", False),
    ("1.0.0", "==1.0", True),
    # A prerelease needs a specifier that names one.
    ("2.0rc1", ">=1.0", False),
    ("2.0rc2", ">=2.0rc1", True),
    ("2.0.dev1", ">=1.0", False),
    # A local version label is ignored unless the specifier has one.
    ("1.0+local", "==1.0", True),
    ("1.0+local", "==1.0+other", False),
    # Poetry's ``^`` keeps the first segment that is not zero.
    ("1.9.3", "^1.5", True),
    ("1.4", "^1.5", False),
    ("2.0", "^1.5", False),
    ("2.0rc1", "^1.5", False),
    ("1.6rc1", "^1.5", False),
    ("1.9", "^ 1.5", True),
    ("0.3.9", "^0.3.2", True),
    ("0.4", "^0.3.2", False),
    ("0.0.3", "^0.0.3", True),
    ("0.0.4", "^0.0.3", False),
    ("0.0.9", "^0.0", True),
    ("0.1", "^0.0", False),
    ("0.9", "^0", True),
    ("1.0", "^0", False),
    ("0.0.1", "^0.0.0.5", False),
    ("1.0b2", "^1.0b1", True),
    ("2.0b1", "^1.0b1", False),
    ("1!1.6", "^1!1.5", True),
    ("1!2.0", "^1!1.5", False),
    # Its ``~`` keeps the minor, or the major when no minor is stated.
    ("1.2.9", "~1.2.3", True),
    ("1.3", "~1.2.3", False),
    ("1.2.9", "~1.2", True),
    ("1.3", "~1.2", False),
    ("1.9", "~1", True),
    ("2.0", "~1", False),
    # A wildcard, a space for a comma, and alternatives.
    ("9.9", "*", True),
    ("9.9rc1", "*", False),
    ("1.2.9", "1.2.*", True),
    ("1.3", "1.2.*", False),
    ("1.5", ">=1.0 <2.0", True),
    ("2.0", ">= 1.0 < 2.0", False),
    ("1.5", "^1.0,!=1.5", False),
    ("2.9", "~2.7 || ^3.6", False),
    ("2.7.1", "~2.7 || ^3.6", True),
    ("3.9", "~2.7|^3.6", True),
    ("3.0b2", "^1.0 || ^3.0b1", True),
    ("2.0b2", "^2.0b1,<2.0b2 || ^1.0", False),
    # Its ``=`` is ``==``.
    ("2.0", "=2.0", True),
    ("1.0", "=2.0", False),
    ("1.0", "^2.0 || = 1.0", True),
    ("1.0", "^", None),
    ("1.0", "~x", None),
    # An alternative that cannot be read matters when no other one holds.
    ("1.0", "^1.0 ||", True),
    ("2.0", "^1.0 ||", None),
    ("1.5", "~x | ^1.0", True),
    ("2.0", "~x | ^1.0", None),
    ("1.0", "^1.0 and more", None),
    ("1.0", "^1.*", None),
    ("1.0", ",", None),
    ("1.0", "pkg @ https://example.invalid/pkg.whl", None),
    ("1.0", "git+https://example.invalid/pkg", None),
    ("not-a-version", ">=1", None),
]

_NPM = [
    ("1.5.0", "^1.0.0", True),
    ("2.0.0", "^1.0.0", False),
    ("1.2.9", "~1.2.3", True),
    ("1.3.0", "~1.2.3", False),
    ("1.2.7", "1.2.x", True),
    ("2.5.0", "^1.0 || ^2.0", True),
    ("3.0.0", "^1.0 || ^2.0", False),
    ("1.5.0", "1.0.0 - 2.0.0", True),
    ("1.5.0", ">= 1.0.0   < 2.0.0", True),
    ("1.2.3", "1.2.3", True),
    ("1.2.4", "1.2.3", False),
    ("1.2.3", "==1.2.3", True),
    ("9.9.9", "*", True),
    # A leading ``v`` on a published version is decoration.
    ("v1.2.3", "^1.2.0", True),
    # A prerelease matches only a comparator on the same release that names one.
    ("1.5.0-rc.1", "^1.0.0", False),
    ("1.0.0-rc.2", "^1.0.0-rc.1", True),
    ("1.1.0-rc.2", "^1.0.0-rc.1", False),
    ("1.0.0-rc.1", "*", False),
    # Every comparator of a set holds, whichever of them names a prerelease:
    # the release a prerelease lower bound leads to is not below itself.
    ("2.0.0", ">=2.0.0-rc.1 <2.0.0", False),
    ("2.0.0-rc.2", ">=2.0.0-rc.1 <2.0.0", True),
    ("2.0.0-rc.1", ">2.0.0-rc.1 <2.0.0", False),
    ("2.0.0", ">=2.0.0-rc.1 <=2.0.0", True),
    ("2.0.0", "^2.0.0-rc.1 <2.0.0", False),
    ("2.0.0", ">=2.0.0-rc.1 <2.0.0 || 3.x", False),
    ("3.1.0", ">=2.0.0-rc.1 <2.0.0 || 3.x", True),
    ("2.0.0-rc.2", ">=2.0.0-rc.1 <2.0.0-rc.5", True),
    ("2.0.0-rc.5", ">=2.0.0-rc.1 <2.0.0-rc.5", False),
    ("2.0.0", "<=2.0.0-rc.5", False),
    ("2.0.0-rc.5", "<=2.0.0-rc.5", True),
    ("2.0.0-rc.6", "<2.0.0-rc.5", False),
    ("2.0.0-rc.4", "<2.0.0-rc.5", True),
    ("1.9.0", "<2.0.0-rc.5", True),
    ("2.0.0", "1.2.3 - 2.0.0-rc.3", False),
    ("2.0.0-rc.2", "1.2.3 - 2.0.0-rc.3", True),
    ("1.2.3", "1.2.3-rc.1", False),
    ("1.2.3-rc.1", "1.2.3-rc.1", True),
    ("1.2.3-rc.1", "=1.2.3-rc.1", True),
    # A bound on a release names none of its prereleases, and the release
    # that ends ``^``, ``~``, or a version that stops early shuts its own out.
    ("2.0.0-rc.1", "<2.0.0", False),
    ("2.0.0-rc.1", "<=2.0.0", False),
    ("2.0.0-rc.1", ">=2.0.0-rc.1 <2", False),
    ("2.0.0-rc.1", ">=2.0.0-rc.1 <=1.x", False),
    ("2.0.0-rc.1", "^1.2.3-rc.1 <2.0.0-rc.5", False),
    ("1.2.0", "~1.2.0-beta", True),
    ("1.2.5", "~1.2.0-beta", True),
    ("1.3.0", "~1.2.0-beta", False),
    # A version that stops early covers what it prefixes.
    ("1.2.9", "=1.2", True),
    ("1.3.0", "=1.2", False),
    ("1.3.0", ">1.2", True),
    ("1.2.9", ">1.2", False),
    ("2.0.0", ">1", True),
    ("1.2.0", ">=1.2", True),
    ("1.1.9", ">=1.2", False),
    ("1.1.9", "<1.2", True),
    ("1.2.0", "<1.2", False),
    ("1.2.9", "<=1.2", True),
    ("1.3.0", "<=1.2", False),
    ("1.9.0", "~1", True),
    ("2.0.0", "~1", False),
    ("1.2.9", "~1.2", True),
    ("2.9.9", "1.2.3 - 2", True),
    ("3.0.0", "1.2.3 - 2", False),
    ("1.2.0", "1.2 - 2.0.0", True),
    # ``^`` fixes the first segment that is not zero.
    ("0.2.9", "^0.2.3", True),
    ("0.3.0", "^0.2.3", False),
    ("0.0.3", "^0.0.3", True),
    ("0.0.4", "^0.0.3", False),
    ("0.0.9", "^0.0", True),
    ("0.1.0", "^0.0", False),
    ("0.9.0", "^0", True),
    ("1.0.0", "^0", False),
    ("0.0.0", "^0.0.0", True),
    ("0.0.1", "^0.0.0", False),
    ("9.9.9", ">=*", True),
    ("9.9.9", "1.2.3 ||", True),
    ("1.2.3+build.5", "1.2.3", True),
    ("1.2.3+build.5", "<=1.2.3", True),
    ("1.2.3", "1.2.3+build.5", True),
    ("1.2.3+other", "=1.2.3+build.5", True),
    # ``v`` and ``=`` may stand between an operator and its version, and
    # ``~>`` is another spelling of ``~``. No operator follows a ``v``.
    ("1.2.5", "^v1.2.3", True),
    ("2.0.0", "^v1.2.3", False),
    ("1.2.5", ">=v1.2.3", True),
    ("1.2.2", ">=v1.2.3", False),
    ("1.2.5", ">= v1.2.3 < v2", True),
    ("2.0.0", ">= v1.2.3 < v2", False),
    ("1.2.5", "v1.2.3 - v1.9.0", True),
    ("1.9.1", "v1.2.3 - v1.9.0", False),
    ("1.2.3", "v1.2.3", True),
    ("1.2.4", "v1.2.3", False),
    ("1.2.3", "=v1.2.3", True),
    ("1.2.4", "=v1.2.3", False),
    ("1.9.0", "v1.x", True),
    ("1.2.5", "~v1.2.3", True),
    ("1.2.5", "~>1.2.3", True),
    ("1.3.0", "~>1.2.3", False),
    ("1.2.5", "~> 1.2.3", True),
    ("1.9.0", "~>1", True),
    ("1.2.3", "^=1.2.3", True),
    ("1.2.5", "v^1.2.3", None),
    ("1.2.5", "v>=1.2.3", None),
    ("1.2.5", "^>1.2.3", None),
    ("1.2.5", "^~1.2.3", None),
    ("1.2.3", "latest", None),
    ("1.2.3", "workspace:*", None),
    ("1.2.3", "npm:other@^1", None),
    ("1.2.3", "https://example.invalid/pkg.tgz", None),
    ("1.2", "^1.0", None),
    # An operator on ``*``: only ``<`` and ``>`` change what it holds.
    ("1.2.3", "^x", True),
    ("1.2.3", "~*", True),
    ("1.2.3", "~> X", True),
    ("1.2.3", "^x.x", True),
    ("1.2.3", ">=1.0.0 >*.x.x", False),
    ("1.2.3", "<=*", True),
    ("1.2.3-rc.1", "^*", False),
    ("1.2.3", "<*", False),
    ("0.0.0", ">*", False),
    ("1.2.3", ">=1.0.0 <x", False),
    ("1.2.3", ">* || ^1.0.0", True),
    # Not comparators: a prerelease on a version that stops early, a malformed
    # prerelease, a hyphen range without two versions.
    ("1.2.3", "1.2-rc.1", None),
    ("1.2.3", "1.2.3-01", None),
    ("1.2.3", "1.2.3-", None),
    ("1.2.3", "01.2.3", None),
    ("1.2.3", "one - two", None),
    ("1.2.3", ">=1.0.0 - 2.0.0", None),
    ("1.2.3", "1.0.0 - 2.0.0 - 3.0.0", None),
    # npm passes over what names no version beside a range.
    ("1.2.3", "^1.0.0 || latest", True),
    ("2.0.0", "^1.0.0 || latest", False),
    ("2.0.0", "next || ^1.0.0", False),
    ("2.0.0", "^1.0.0 || https://example.invalid/pkg.tgz", False),
    ("1.2.3", "next || latest", None),
    # An alternative that cannot be read matters when no other one holds.
    ("1.2.3", "^1.0.0 || 1.2.3.4", True),
    ("2.0.0", "^1.0.0 || 1.2.3.4", None),
    ("2.0.0", "^1.0.0 || v1.2.3.4 || latest", None),
]

_RUST = [
    # A bare version is a caret requirement.
    ("1.4.0", "1.0", True),
    ("2.0.0", "1.0", False),
    ("1.9.9", "1", True),
    ("0.2.9", "0.2", True),
    ("0.3.0", "0.2", False),
    ("0.0.3", "0.0.3", True),
    ("0.0.4", "0.0.3", False),
    ("1.4.0", "^1.0", True),
    ("1.4.9", "~1.4", True),
    ("1.5.0", "~1.4", False),
    ("5.0.0", "*", True),
    ("1.9.0", "1.*", True),
    ("2.0.0", "1.*", False),
    ("1.9.0", ">=1, <2", True),
    ("2.0.0", ">=1, <2", False),
    ("1.9.0", ">= 1.0.0", True),
    ("1.2.3", "=1.2.3", True),
    ("1.2.4", "=1.2.3", False),
    ("1.2.3", "==1.2.3", True),
    ("1.2.4", "==1.2.3", False),
    # ``=`` before a version that stops early covers what it prefixes.
    ("1.2.0", "=1.2", True),
    ("1.2.9", "=1.2", True),
    ("1.3.0", "=1.2", False),
    ("1.1.9", "=1.2", False),
    ("1.9.9", "=1", True),
    ("2.0.0", "=1", False),
    ("1.2.9", "= 1.2", True),
    ("1.2.9-rc.1", "=1.2", False),
    ("1.0.0-beta.1", "1.0", False),
    ("1.0.0-beta.2", "1.0.0-beta.1", True),
    ("1.0.0", "1.0.0-beta.1", True),
    # Every comparator holds, whichever of them names a prerelease.
    ("2.0.0", ">=2.0.0-rc.1, <2.0.0", False),
    ("2.0.0-rc.2", ">=2.0.0-rc.1, <2.0.0", True),
    ("2.0.0", ">=2.0.0-rc.1, <=2.0.0", True),
    ("2.0.0-rc.2", ">=2.0.0-rc.1, <2.0.0-rc.5", True),
    ("2.0.0-rc.5", ">=2.0.0-rc.1, <2.0.0-rc.5", False),
    ("2.0.0", "<=2.0.0-rc.5", False),
    ("1.0.0", "=1.0.0-beta.1", False),
    ("1.0.0-beta.1", "=1.0.0-beta.1", True),
    # A bound on a release names none of its prereleases.
    ("2.0.0-rc.1", "<2.0.0", False),
    ("2.0.0-rc.1", ">=2.0.0-rc.1, <2", False),
    ("2.0.0-rc.1", "1.2.3-rc.1, <2.0.0-rc.5", False),
    ("1.2.5", "~1.2.0-beta", True),
    # A wildcard covers what it prefixes, whichever character writes it.
    ("1.2.9", "1.2.x", True),
    ("1.3.0", "1.2.x", False),
    ("1.9.0", "1.X", True),
    ("2.0.0", "1.X", False),
    ("1.2.3+meta", "^1.2", True),
    # Cargo has no OR, no hyphen range, and no empty comparator.
    ("1.0.0", "^1 || ^2", None),
    ("1.0.0", "1.0 - 2.0", None),
    ("1.0.0", ">=1,", None),
    ("1.0.0", "garbage", None),
    ("1.0", "^1.0", None),
    # Nor the ``v`` and the ``~>`` that npm reads.
    ("1.0.0", "v1.0", None),
    ("1.0.0", "^v1.0", None),
    ("1.0.0", "~>1.0", None),
]

_RUBY = [
    ("1.9.3", "~> 1.0", True),
    ("2.0.0", "~> 1.0", False),
    ("1.2.9", "~> 1.2.3", True),
    ("1.3.0", "~> 1.2.3", False),
    ("5.9", "~> 5", True),
    ("6.0", "~> 5", False),
    ("1.9", "< 2", True),
    ("2.0", "< 2", False),
    ("2.0", "<= 2", True),
    ("2.1", "> 2", True),
    ("1.5", ">= 1.0, < 2", True),
    ("2.5", ">= 1.0, < 2", False),
    ("1.5", "!= 1.5", False),
    ("1.6", "!= 1.5", True),
    # A bare version, ``=``, and a lockfile entry all name one version.
    ("1.0", "= 1.0.0", True),
    ("1.0", "1.0", True),
    ("1.0.1", "1.0", False),
    ("1.0", "==1.0", True),
    # A prerelease is a candidate only when the requirement names one, and
    # ``~>`` stops at the release it leads to.
    ("2.0.0.rc1", ">= 1.0", False),
    ("2.0.0.rc2", ">= 2.0.0.rc1", True),
    ("1.0.0", ">= 1.0.0.rc1", True),
    ("2.0.0.rc1", "~> 1.0", False),
    ("2.0.0.rc1", "~> 1.9.rc1", False),
    ("1.9.5.rc1", "~> 1.9.rc1", True),
    # ``1.0-rc1`` is ``1.0.pre.rc1``, and trailing zeros do not order.
    ("1.0-rc1", ">= 1.0.0.a", True),
    ("1.0.b1", ">= 1.b1", True),
    ("1.0.b1", "<= 1.b1", True),
    ("1.0.a", "< 1.0.b", True),
    ("1.0", "~> x", None),
    ("1.0", ">= 1.0 < 2", None),
    ("1.0", ">=", None),
    ("one", ">= 1.0", None),
]

_HEX = [
    ("1.9.0", "~> 1.0", True),
    ("2.0.0", "~> 1.0", False),
    ("1.2.9", "~> 1.2.3", True),
    ("1.3.0", "~> 1.2.3", False),
    ("1.2.2", "~> 1.2.3", False),
    ("1.5.0", ">= 1.0.0 and < 2.0.0", True),
    ("2.5.0", ">= 1.0.0 and < 2.0.0", False),
    ("2.5.0", "~> 1.0 or ~> 2.0", True),
    ("3.0.0", "~> 1.0 or ~> 2.0", False),
    ("1.0.0", "> 0.9.0 and <= 1.0.0 or == 3.0.0", True),
    ("3.0.0", "> 0.9.0 and <= 1.0.0 or == 3.0.0", True),
    ("2.0.0", "> 0.9.0 and <= 1.0.0 or == 3.0.0", False),
    # A bare version means exactly that version.
    ("1.0.0", "1.0.0", True),
    ("1.0.1", "1.0.0", False),
    ("1.0.1", "== 1.0.0", False),
    ("1.0.1", "!= 1.0.0", True),
    ("1.0.0", "==1.0.0", True),
    ("2.0.0-rc.1", "~> 1.0", False),
    ("1.5.0-rc.1", "~> 1.0", False),
    ("1.5.0-rc.1", "~> 1.5.0-rc.0", True),
    ("1.5.0", "~> 1.5.0-rc.0", True),
    ("1.0.0+build", "== 1.0.0", True),
    # An alternative that cannot be read matters when no other one holds.
    ("1.0.0", "~> 1.0 or ~> 2", True),
    ("2.0.0", "~> 1.0 or ~> 2", None),
    ("1.5.0-rc.1", "~> 1.0 or ~> 2", None),
    ("1.0.0", "~> 1", None),
    ("1.0.0", ">= 1.0.0 && < 2", None),
    ("1.0.0", "~> 01.0", None),
    ("1.0", "~> 1.0", None),
]

_PHP = [
    ("1.9.0", "^1.0", True),
    ("2.0.0", "^1.0", False),
    ("0.3.9", "^0.3", True),
    ("0.4.0", "^0.3", False),
    ("0.0.3", "^0.0.3", True),
    ("0.0.4", "^0.0.3", False),
    ("0.0.9", "^0.0", True),
    ("0.1.0", "^0.0", False),
    ("0.9.0", "^0", True),
    ("1.9.0", "~1.2", True),
    ("2.0.0", "~1.2", False),
    ("1.2.9", "~1.2.3", True),
    ("1.3.0", "~1.2.3", False),
    ("1.9.0", "~1", True),
    ("1.2.3.4", "~1.2.3.0", True),
    ("1.2.4.0", "~1.2.3.0", False),
    ("1.2.9", "1.2.*", True),
    ("1.3.0", "1.2.*", False),
    ("1.9.0", "1.x", True),
    ("1.9.0", "1.*.*", True),
    ("2.0.0", "1.*.*", False),
    ("1.2.9", "v1.2.x.x", True),
    ("9.9.9", "*.*", True),
    ("9.9.9", "*", True),
    # Space and comma are AND; one or two bars are OR.
    ("1.5.0", ">=1.0,<2.0", True),
    ("2.0.0", ">=1.0,<2.0", False),
    ("1.5.0", ">=1.0 <2.0", True),
    ("1.5.0", ">= 1.0, < 2.0", True),
    ("2.5.0", "^1.0|^2.0", True),
    ("2.5.0", "^1.0 || ^2.0", True),
    ("3.0.0", "^1.0 || ^2.0", False),
    ("1.0.0", ">1.0", False),
    ("1.0.1", ">1.0", True),
    ("2.0.0", "<=2.0", True),
    # Hyphen ranges: a partial upper bound covers everything it prefixes.
    ("1.5.0", "1.0 - 2.0", True),
    ("2.0.9", "1.0 - 2.0", True),
    ("2.1.0", "1.0 - 2.0", False),
    ("2.1.0", "1.0.0 - 2.1.0", True),
    ("2.1.1", "1.0.0 - 2.1.0", False),
    ("1.5.0", "1.0 - 2.0 !=1.5.0", False),
    # An end that states a stability is that version. One that states none is
    # its lowest build, below and above.
    ("2.0.5", "1.0 - 2.0-beta2", False),
    ("2.0.0", "1.0 - 2.0-beta2", False),
    ("2.0.0-beta2", "1.0 - 2.0-beta2", True),
    ("2.0.0-beta1", "1.0 - 2.0-beta2", True),
    ("2.0.0-beta3", "1.0 - 2.0-beta2", False),
    ("2.0.0", "1 - 2-stable", True),
    ("2.0.1", "1 - 2-stable", False),
    ("2.0.0-RC1", "1.0-RC1 - 2-stable", True),
    ("1.0.0-beta3", "1.0.0-beta5 - 2.0", False),
    ("1.0.0-beta5", "1.0.0-beta5 - 2.0", True),
    ("1.0.0", "1.0.0-beta5 - 2.0", True),
    ("2.0.9", "1.0.0-beta5 - 2.0", True),
    ("1.0.0-beta1", "1.0 - 2.0-beta2", True),
    # A bare version is exact; a ``v`` prefix is decoration on either side.
    ("1.2.3", "1.2.3", True),
    ("1.2.4", "1.2.3", False),
    ("1.2.0", "1.2", True),
    ("v1.9.0", "^v1.0", True),
    ("1.2.3", "==1.2.3", True),
    ("1.2.3", "=1.2.3", True),
    ("1.2.3", "!=1.2.3", False),
    ("1.2.3", "<>1.2.4", True),
    # Stability: a prerelease needs an ``@flag`` or a named prerelease that
    # reaches it, and never crosses the upper bound.
    ("1.5.0", "^1.0@stable", True),
    ("1.5.0-beta1", "^1.0", False),
    ("1.5.0-beta1", "^1.0@beta", True),
    ("1.5.0-alpha1", "^1.0@beta", False),
    ("1.5.0-RC1", "^1.0@dev", True),
    ("1.5.0-RC1", "^1.0@RC", True),
    ("2.0.0-beta1", "^1.0@beta", False),
    ("1.0.0-beta2", ">=1.0.0-beta1", True),
    ("1.0.0-beta2", "^1.0.0-beta1", True),
    ("1.0.0-alpha1", "^1.0.0-beta1", False),
    ("1.0.0-beta1", "<1.0.0-beta2 >=0.9", True),
    ("1.0.0-beta1", ">=1.0@beta", True),
    ("1.0.0-alpha1", ">=1.0@beta", False),
    ("1.0.0-RC1", ">=1.0-stable <2.0-RC1", False),
    ("1.0.0", ">=1.0-stable", True),
    ("1.0.0-RC1", "^1.0-stable <1.9-RC1", False),
    ("1.0.0-RC1", "~1.0-stable <1.9-RC1", False),
    ("2.0.0-RC1", "<2.0-stable >1.0-RC1", True),
    # An ``@flag`` is the stability of the version a comparison names.
    ("2.0.0", "<=2.0@beta", False),
    ("1.9.9", "<=2.0@beta", True),
    ("2.0.0", "<=2.0@stable", True),
    ("1.0.0", ">1.0@beta", True),
    ("1.0.0", ">1.0", False),
    ("1.0.0", "!=1.0@beta", True),
    ("2.0.0-beta2", "<2.0-beta1@dev", False),
    ("1.0.0", "1.0@beta", True),
    ("1.5.0-beta1", "1.0 - 2.0-beta", True),
    ("1.0.0", "@dev", True),
    ("1.0.0-p1", ">=1.0", True),
    ("1.0.0+build", "1.0.0", True),
    # No numbered version satisfies a branch, whatever it is to be seen as.
    ("1.0.0", "dev-main", False),
    ("1.0.0", "1.x-dev", False),
    ("1.0.0", "1.0.*-dev", False),
    ("1.0.0", "feature-dev", False),
    ("1.0.0", "master", False),
    ("1.0.0", "dev-main#0a1b2c", False),
    ("1.0.0", "dev-main as 1.0.0", False),
    ("1.0.0", "1.0.0 as 2.0.0", True),
    ("2.0.0", "1.0.0 as 2.0.0", False),
    ("1.0.0", "^1.0 dev-main", False),
    ("1.0.0", "^1.0 || dev-main", True),
    ("2.0.0", "^1.0 || dev-main", False),
    ("1.0.0", "dev-feature as 2.0.x-dev | ^1.0", True),
    ("2.0.0", "dev-feature as 2.0.x-dev | ^1.0", False),
    # It names the stability ``dev``, as Composer has it.
    ("1.1.0-beta1", "^1.0 || dev-main", True),
    # An alternative that cannot be read matters when no other one holds.
    ("1.0.0", "^1.0 |", True),
    ("2.0.0", "^1.0 |", None),
    ("1.0.0", "^1.0 || ^2.0@nightly", True),
    ("2.0.0", "^1.0 || ^2.0@nightly || dev-main", None),
    ("1.1.0-beta1", "^1.0 || 2.0.0.0.0-beta1", None),
    ("1.0.0", "^1.0@nightly", None),
    ("1.0.0", "self.version", None),
    ("1.0.0", ">=dev-main", None),
    ("1.0.0", "1.0 - dev-main", None),
    ("1.0.0", "1.0 - 2.0 - 3.0", None),
    ("1.0.0", "1.0 -", None),
    # Composer refuses the operator RubyGems has.
    ("1.0.0", "~>1.0", None),
    ("dev-main", "^1.0", None),
]

_DOTNET = [
    # A bare version is an inclusive minimum.
    ("1.5.0", "1.0.0", True),
    ("1.0.0", "1.0.0", True),
    ("0.9.0", "1.0.0", False),
    ("1.0.0", "[1.0.0]", True),
    ("1.0.1", "[1.0.0]", False),
    ("1.0.0", "==1.0.0", True),
    ("1.0.0", "(1.0.0,2.0.0]", False),
    ("1.0.1", "(1.0.0,2.0.0]", True),
    ("2.0.0", "(1.0.0,2.0.0]", True),
    ("2.0.0", "[1.0.0,2.0.0)", False),
    ("1.0", "[1.0.0, 2.0.0)", True),
    ("5.0.0", "(1.0.0,)", True),
    ("1.0.0", "(1.0.0,)", False),
    ("5.0.0", "[1.0.0,)", True),
    ("1.0.0", "(,1.0.0]", True),
    ("1.0.1", "(,1.0.0]", False),
    ("1.0.0", "(,1.0.0)", False),
    # Floating versions.
    ("1.9.0", "1.*", True),
    ("2.0.0", "1.*", False),
    ("1.2.9", "1.2.*", True),
    ("1.3.0", "1.2.*", False),
    ("9.0.0", "*", True),
    ("9.0.0-beta", "*", False),
    ("9.0.0-beta", "*-*", True),
    ("1.5.0-beta", "1.*-*", True),
    # A prerelease needs a bound that names one; labels compare without case,
    # numeric identifiers as numbers.
    ("1.5.0-beta.1", "1.0.0", False),
    ("1.5.0-beta.2", "1.5.0-beta.1", True),
    ("1.5.0-BETA.2", "[1.5.0-beta.10,2.0.0)", False),
    ("1.5.0-beta.10", "[1.5.0-BETA.2,2.0.0)", True),
    ("1.5.0-beta", "[1.5.0-1,2.0.0)", True),
    ("1.5.0", "[1.5.0-beta,2.0.0)", True),
    ("1.0.0+meta", "[1.0.0]", True),
    ("1.0.0.0", "[1.0]", True),
    ("1.0.0.1", "[1.0]", False),
    ("1.0.0", "(1.0.0)", None),
    ("1.0.0", "(,)", None),
    ("1.0.0", "$(Version)", None),
    ("1.0.0", "[1.0,x)", None),
    ("1.0.0", "[x,2.0)", None),
    ("1.0.0", "[x]", None),
    # A floating label takes the prereleases it prefixes, and the release.
    ("1.0.0-beta.2", "1.0.0-beta.*", True),
    ("1.0.0-BETA.2", "1.0.0-Beta.*", True),
    ("1.0.0-rc.1", "1.0.0-beta.*", False),
    ("1.0.0", "1.0.0-beta.*", True),
    ("1.0.1-beta.2", "1.0.0-beta.*", False),
    ("1.0.0-rc.1", "1.0.0-*", True),
    ("1.0-rc.1", "1.0-*", True),
    ("1.0.1", "1.0.0-*", False),
    ("1.5.0-rc.2", "1.*-rc.*", True),
    ("1.5.0-beta.2", "1.*-rc.*", False),
    ("1.5.0", "1.*-rc.*", True),
    # The lower end of an interval may float, and no other.
    ("2.5.0", "[2.*,3.0)", True),
    ("1.0.0", "[2.*,3.0)", False),
    ("3.0.0", "[2.*,3.0)", False),
    ("2.5.0", "[2.*, 2.4]", False),
    ("2.5.0-beta", "[2.*,3.0)", False),
    ("2.5.0-beta", "[2.*-*,3.0)", True),
    ("9.0.0", "[*,)", True),
    ("2.5.0", "[2.*]", None),
    ("2.5.0", "(2.*,3.0)", None),
    ("2.5.0", "[2.0,3.*)", None),
    ("2.5.0", "[2.*,3.*)", None),
    ("one", "1.0.0", None),
    # Paket: ``~>`` lets the last stated segment grow.
    ("1.9.0", "~> 1.2", True),
    ("1.1.0", "~> 1.2", False),
    ("2.0.0", "~> 1.2", False),
    ("1.2.9", "~> 1.2.3", True),
    ("1.3.0", "~> 1.2.3", False),
    ("1.9.0", "~> 1", True),
    ("2.0.0", "~> 1", False),
    ("1.2.3.9", "~> 1.2.3.4", True),
    ("1.2.4", "~> 1.2.3.4", False),
    ("1.9.0", "~>1.2", True),
    # Comparisons, each of which has to hold.
    ("1.0.0", ">= 1.0", True),
    ("0.9.0", ">= 1.0", False),
    ("1.0.0", "> 1.0", False),
    ("1.0.0", "<= 1.0", True),
    ("1.0.0", "< 1.0", False),
    ("1.5.0", ">= 1.2 < 2", True),
    ("2.0.0", ">= 1.2 < 2", False),
    ("1.2.1", "~> 1.2 >= 1.2.3", False),
    ("1.9.0", "~> 1.2 >= 1.2.3", True),
    ("1.0.0", "= 1.0", True),
    ("1.0.1", "= 1.0", False),
    # How the package's own dependencies resolve does not change the range.
    ("1.9.0", "!~> 1.2", True),
    ("2.0.0", "@~> 1.2", False),
    ("1.9.0", "@ >= 1.2", True),
    # The prereleases it takes: the ones a bound names, or a word after it.
    ("1.5.0-beta", ">= 1.0", False),
    ("1.5.0-beta", ">= 1.0 prerelease", True),
    ("1.5.0-beta.2", ">= 1.0 beta rc", True),
    ("1.5.0-RC2", ">= 1.0 beta rc", True),
    ("1.5.0-alpha", ">= 1.0 beta rc", False),
    ("1.5.0-0.1", ">= 1.0 beta rc", False),
    ("1.5.0", ">= 1.0 beta rc", True),
    ("1.2.3-beta2", "~> 1.2.3-beta1", True),
    ("1.3.0-beta2", "~> 1.2.3-beta1", False),
    ("2.0.0-alpha", "~> 1.2 prerelease", False),
    ("1.0.0", "!= 1.0", None),
    ("1.0.0", "~> x", None),
    ("1.0.0", "~>", None),
    ("1.0.0", ">= 1.0 1.2", None),
    ("1.0.0", "prerelease", None),
    ("1.0.0", "latest", None),
    ("1.0.0", "= 1.0 beta", None),
]

_JAVA = [
    # A bare version is a minimum: conflict resolution may raise it.
    ("1.2", "1.0", True),
    ("1.0", "1.0", True),
    ("0.9", "1.0", False),
    ("1.0", "[1.0]", True),
    ("1.0.0", "[1.0]", True),
    ("1.1", "[1.0]", False),
    ("1.0", "==1.0", True),
    ("1.5", "[1.0,2.0)", True),
    ("2.0", "[1.0,2.0)", False),
    ("1.0", "(1.0,2.0]", False),
    ("2.0", "(1.0,2.0]", True),
    ("9.0", "[1.5,)", True),
    ("0.5", "(,1.0],[1.2,)", True),
    ("1.1", "(,1.0],[1.2,)", False),
    ("1.5", "(,1.0], [1.2,)", True),
    ("1.1", "[1.0],[1.1]", True),
    # A range is a plain comparison: it holds the prereleases of its bound.
    ("2.0-rc1", "[1.0,2.0)", True),
    # Qualifier order: alpha < beta < milestone < rc < snapshot < release < sp.
    ("1.0-alpha1", "1.0-a2", False),
    ("1.0-a2", "1.0-alpha1", True),
    ("1.0-beta1", "1.0-alpha9", True),
    ("1.0-m1", "1.0-b9", True),
    ("1.0-rc1", "1.0-milestone9", True),
    ("1.0-cr1", "[1.0-rc1]", True),
    ("1.0-SNAPSHOT", "1.0-rc9", True),
    ("1.0", "1.0-SNAPSHOT", True),
    ("1.0-SNAPSHOT", "1.0", False),
    ("1.0-sp1", "1.0", True),
    ("1.0.Final", "[1.0]", True),
    ("1.0-ga", "[1.0.0]", True),
    # An unknown qualifier sorts after a release; a number after any qualifier.
    ("33.0.0-jre", "33.0.0", True),
    ("33.0.0-android", "33.0.0-jre", False),
    ("1.0.1", "1.0-sp1", True),
    ("1.0.1", "1.0-jre", True),
    ("1.0-b", "1.0-a", True),
    # A qualifier belongs to the release before it, however many zeros that
    # release is written with, and a ``.`` before it is a hyphen.
    ("2.0.0-beta1", "[2.0-rc1,)", False),
    ("2.0-rc1", "[2.0.0-beta1,2.0]", True),
    ("2-rc1", "[2.0.0-beta1,2.0.0]", True),
    ("2.0.0.rc1", "[2-rc1]", True),
    ("2.0.0", "[2-rc1]", False),
    ("1.0.0.Final-b2", "[1.0-b2]", True),
    ("0.0.0-rc1", "[0-rc1]", True),
    # A number after a hyphen is above the release and below its next segment.
    ("1.0-1", "[1.0.1]", False),
    ("1.0-1", "(1.0,1.0.1)", True),
    ("1.0-1", "[1.0.0-1]", True),
    ("2.1-9", "[2.1.3,)", False),
    ("1.0_1", "(1.0,1.0.1)", True),
    ("1.0-2", "[1.0-10,)", False),
    ("1.0-1", "[1.0-sp1,)", True),
    # A number after a qualifier counts within it, whatever separates them.
    ("1.0-rc-2", "[1.0-rc2]", True),
    ("1.0-rc.10", "[1.0-rc.2,)", True),
    ("1.0-b-2", "[1.0-beta2]", True),
    # Gradle's dynamic forms. A prefix is matched as text.
    ("1.5.3", "1.+", True),
    ("2.0", "1.+", False),
    ("1.2.9", "1.2.+", True),
    ("1.0", "1.0.+", False),
    ("1.0.5", "1.0.+", True),
    ("1.1", "1.0.+", False),
    ("1.9", "1+", True),
    ("10.0", "1+", True),
    ("2.0", "1+", False),
    ("1.2", "1.2+", True),
    ("1.2.9", "1.2+", True),
    ("1.20.1", "1.2+", True),
    ("1.3", "1.2+", False),
    ("2.0", "1.2+", False),
    ("1.0-rc2", "1.0-rc+", True),
    ("1.0", "1.0-rc+", False),
    ("9.9", "latest.milestone", True),
    # Gradle writes an exclusive end with the bracket turned away, too.
    ("1.5", "]1.0,2.0[", True),
    ("1.0", "]1.0,2.0[", False),
    ("2.0", "]1.0,2.0[", False),
    ("1.0", "[1.0,2.0[", True),
    ("2.0", "]1.0,2.0]", True),
    ("9.0", "]1.0,)", True),
    ("3.5", "[1.0,2.0[,]3.0,4.0]", True),
    ("3.0", "[1.0,2.0[,]3.0,4.0]", False),
    ("0", "[0,1)", True),
    ("9.9", "+", True),
    ("9.9", "latest.release", True),
    ("9.9", "latest.integration", True),
    ("1.0", "1.0!!", True),
    ("1.1", "1.0!!", False),
    ("1.7", "[1.0,2.0[!!1.5", True),
    ("2.0", "[1.0,2.0[!!1.5", False),
    ("1.7", "1.+!!1.5", True),
    ("2.0", "1.+!!1.5", False),
    ("1.0", "${revision}", None),
    ("1.0", "[1.0,2.0", None),
    ("1.0", "(1.0)", None),
    ("1.0", "(,)", None),
    ("1.0", "]1.0[", None),
    ("1.0", "[1.0,2.0,3.0]", None),
    ("1.0", "[1.0][1.1]", None),
    ("1.0", "[1.0],", None),
    ("1.0", "!!", None),
    ("1.0", "${line}.+", None),
    ("1.0", "[$x,2.0)", None),
    ("1.0", "[---]", None),
    ("1.0", ".+", None),
    ("", "1.0", None),
    ("1.0 beta", "1.0", None),
]

_GO = [
    # A requirement is a minimum: minimal version selection may raise it.
    ("v1.2.3", "v1.2.3", True),
    ("v1.3.0", "v1.2.3", True),
    ("v1.2.2", "v1.2.3", False),
    ("v1.2.3", "==v1.2.3", True),
    ("v1.3.0", "==v1.2.3", False),
    ("v2.0.0+incompatible", "v1.9.0", True),
    ("v1.9.0", "v2.0.0+incompatible", False),
    ("v1.2.3-rc.1", "v1.2.3", False),
    ("v0.0.0-20240101000000-abcdef123456", "v0.0.0-20230101000000-abcdef123456", True),
    ("v0.0.0-20220101000000-abcdef123456", "v0.0.0-20230101000000-abcdef123456", False),
    ("1.2.3", "v1.2.3", None),
    ("v1.2.3", ">=v1.2.3", None),
    ("v1.2", "v1.2.3", None),
]

_R = [
    ("1.6-1", ">= 1.6", True),
    ("1.5.9", ">= 1.6", False),
    ("1.6", "> 1.6", False),
    ("1.6.0", "> 1.6", True),
    ("2.0", "< 2.0", False),
    ("2.0", "<= 2.0", True),
    ("1.6-1", "==1.6-1", True),
    ("1.6-2", "== 1.6-1", False),
    ("1.6", "!= 1.6", False),
    ("1.6", "*", None),
    ("1.6", ">= 1.x", None),
    ("1.6", "1.6", None),
    ("1.6a", ">= 1.0", None),
]

_TABLES = {
    Ecosystem.PYTHON: _PYTHON,
    Ecosystem.NPM: _NPM,
    Ecosystem.RUST: _RUST,
    Ecosystem.GO: _GO,
    Ecosystem.JAVA: _JAVA,
    Ecosystem.DOTNET: _DOTNET,
    Ecosystem.PHP: _PHP,
    Ecosystem.RUBY: _RUBY,
    Ecosystem.HEX: _HEX,
    Ecosystem.R: _R,
}


def _cases():
    for ecosystem, table in _TABLES.items():
        for version, constraint, expected in table:
            yield pytest.param(
                ecosystem,
                version,
                constraint,
                expected,
                id=f"{ecosystem.value}:{version}:{constraint}",
            )


class TestSatisfies:
    @pytest.mark.parametrize(("ecosystem", "version", "constraint", "expected"), list(_cases()))
    def test_table(self, ecosystem, version, constraint, expected):
        assert satisfies(ecosystem, version, constraint) is expected

    def test_every_ecosystem_has_a_table(self):
        assert set(_TABLES) == set(Ecosystem)

    @pytest.mark.parametrize("ecosystem", list(Ecosystem))
    @pytest.mark.parametrize("constraint", ["", "   "])
    def test_no_constraint_is_satisfied_by_anything(self, ecosystem, constraint):
        assert satisfies(ecosystem, "1.0.0", constraint) is True
        assert satisfies(ecosystem, "not a version", constraint) is True

    @pytest.mark.parametrize(
        ("ecosystem", "version", "later"),
        [
            (Ecosystem.PYTHON, "2.31.0", "2.31.1"),
            (Ecosystem.NPM, "18.2.0", "18.2.1"),
            (Ecosystem.RUST, "1.0.193", "1.0.194"),
            (Ecosystem.GO, "v1.2.3", "v1.2.4"),
            (Ecosystem.JAVA, "33.0.0-jre", "33.0.1-jre"),
            (Ecosystem.DOTNET, "13.0.1", "13.0.2"),
            (Ecosystem.PHP, "3.5.0", "3.5.1"),
            (Ecosystem.RUBY, "7.1.3", "7.1.4"),
            (Ecosystem.HEX, "1.7.10", "1.7.11"),
            (Ecosystem.R, "1.6-1", "1.6-2"),
        ],
    )
    def test_lockfile_entry_form_is_that_exact_version(self, ecosystem, version, later):
        # ``==X`` is how every lockfile parser writes a pinned version. It is
        # exact where a bare version is a caret (Cargo) or a minimum (NuGet,
        # Maven, Go): the next patch release does not satisfy it.
        assert satisfies(ecosystem, version, f"=={version}") is True
        assert satisfies(ecosystem, later, f"=={version}") is False


# What a resolver told to take prereleases finds inside the bounds of a
# constraint that names none, or another one: the constraint, the prereleases
# in its bounds, and those outside.
_PRERELEASES_ADMITTED = [
    (Ecosystem.PYTHON, ">=1.0,<2", ["1.5rc1", "1.9.dev1"], ["1.0rc1", "2.0rc1"]),
    (Ecosystem.PYTHON, "^1.5 || ^3.0", ["1.6rc1", "3.1a1"], ["1.5rc1", "2.0rc1"]),
    # A version that stops early has every version it prefixes, as in npm.
    (Ecosystem.NPM, "^1.2", ["1.2.0-rc.1", "1.9.0-rc.1"], ["1.1.0-rc.1", "2.0.0-rc.1"]),
    (Ecosystem.NPM, "1.x", ["1.0.0-rc.1"], ["0.9.0-rc.1", "2.0.0-rc.1"]),
    (Ecosystem.NPM, ">1", ["2.0.0-rc.1"], ["1.9.0-rc.1"]),
    (Ecosystem.NPM, "<=1.2", ["1.2.9-rc.1"], ["1.3.0-rc.1"]),
    (Ecosystem.NPM, "*", ["0.0.0-rc.1", "9.0.0-rc.1"], []),
    (Ecosystem.NPM, "^1.2.3", ["1.2.4-rc.1"], ["1.2.3-rc.1", "2.0.0-rc.1"]),
    (Ecosystem.NPM, "<2.0.0", ["2.0.0-rc.1"], ["2.0.1-rc.1"]),
    (Ecosystem.NPM, ">=1.2.3-rc.5", ["1.2.4-rc.1"], ["1.2.3-rc.1"]),
    (Ecosystem.RUST, "1.2", ["1.2.1-rc.1"], ["1.2.0-rc.1", "2.0.0-rc.1"]),
    (Ecosystem.RUBY, "~> 1.2", ["1.3.rc1"], ["1.2.rc1", "2.0.rc1"]),
    (Ecosystem.HEX, "~> 1.2 or == 3.0.0", ["1.3.0-rc.1"], ["2.0.0-rc.1", "3.0.0-rc.1"]),
    (Ecosystem.DOTNET, "[1.0,2.0)", ["1.5.0-a", "2.0.0-a"], ["1.0.0-a", "2.0.1-a"]),
    (Ecosystem.DOTNET, "[1.5]", [], ["1.5.0-a"]),
    (Ecosystem.DOTNET, "1.*", ["1.0.0-a", "1.5.0-a"], ["2.0.0-a"]),
    (Ecosystem.DOTNET, "1.0.0-beta.*", ["1.0.0-beta.2"], ["1.0.0-rc.1", "1.0.1-beta.2"]),
    (Ecosystem.DOTNET, "~> 1.2", ["1.3.0-a"], ["1.2.0-a", "2.0.0-a"]),
    # Composer's ranges start at the lowest build of the version they name.
    (Ecosystem.PHP, "^1.2", ["1.2.0-beta1", "1.9.0-dev"], ["1.1.0-RC1", "2.0.0-RC1"]),
    (Ecosystem.PHP, "^1.2@beta", ["1.5.0-alpha1"], ["2.0.0-beta1"]),
    (Ecosystem.PHP, "1.5.0", [], ["1.5.0-RC1"]),
    (Ecosystem.JAVA, "[1.0,2.0)", ["1.5-rc1", "2.0-rc1"], ["1.0-rc1"]),
    (Ecosystem.GO, "v1.2.0", ["v1.2.1-rc.1"], ["v1.2.0-rc.1"]),
]


class TestPrereleasesAdmitted:
    @pytest.mark.parametrize(
        ("ecosystem", "constraint", "inside", "outside"),
        _PRERELEASES_ADMITTED,
        ids=[f"{case[0].value}:{case[1]}" for case in _PRERELEASES_ADMITTED],
    )
    def test_bounds_alone_decide(self, ecosystem, constraint, inside, outside):
        for version in inside:
            assert satisfies(ecosystem, version, constraint, prereleases=True) is True, version
        for version in outside:
            assert satisfies(ecosystem, version, constraint, prereleases=True) is False, version

    @pytest.mark.parametrize(("ecosystem", "version", "constraint", "expected"), list(_cases()))
    def test_nothing_admitted_without_it_is_lost(self, ecosystem, version, constraint, expected):
        admitted = satisfies(ecosystem, version, constraint, prereleases=True)
        assert admitted is expected or (expected is not True and admitted is True)


_SEMVER_PUBLISHED = ["1.9.0", "2.0.0-rc.1", "2.0.0-rc.2", "2.0.0", "2.1.0"]
_DOTTED_PUBLISHED = ["1.9.0", "2.0.0.rc1", "2.0.0.rc2", "2.0.0", "2.1.0"]
_MAVEN_PUBLISHED = ["1.9.0", "2.0.0-rc1", "2.0.0-rc2", "2.0.0", "2.1.0"]
_COMPOSER_PUBLISHED = ["1.9.0", "2.0.0-RC1", "2.0.0-RC2", "2.0.0", "2.1.0"]
_PYTHON_PUBLISHED = ["1.9", "2.0rc1", "2.0rc2", "2.0", "2.1"]

# A range from a release candidate of 2.0.0 up to 2.0.0, in every grammar
# that joins bounds: the constraint, what is published, the versions in
# range, and the one the constraint resolves to.
_PRERELEASE_LOWER_BOUND = [
    # npm and Cargo: every comparator holds by precedence, and the candidates
    # of 2.0.0 are in range because a comparator on 2.0.0 names one.
    (Ecosystem.NPM, ">=2.0.0-rc.1 <2.0.0", _SEMVER_PUBLISHED, ["2.0.0-rc.1", "2.0.0-rc.2"]),
    (Ecosystem.NPM, ">2.0.0-rc.1 <2.0.0", _SEMVER_PUBLISHED, ["2.0.0-rc.2"]),
    (Ecosystem.NPM, "2.0.0-rc.1 - 2.0.0-rc.2", _SEMVER_PUBLISHED, ["2.0.0-rc.1", "2.0.0-rc.2"]),
    (Ecosystem.RUST, ">=2.0.0-rc.1, <2.0.0", _SEMVER_PUBLISHED, ["2.0.0-rc.1", "2.0.0-rc.2"]),
    (Ecosystem.RUST, ">2.0.0-rc.1, <2.0.0", _SEMVER_PUBLISHED, ["2.0.0-rc.2"]),
    # Elixir, RubyGems, NuGet, Maven, and Gradle compare a prerelease as
    # below its release, and take one because the range names one.
    (
        Ecosystem.HEX,
        ">= 2.0.0-rc.1 and < 2.0.0",
        _SEMVER_PUBLISHED,
        ["2.0.0-rc.1", "2.0.0-rc.2"],
    ),
    (Ecosystem.RUBY, ">= 2.0.0.rc1, < 2.0.0", _DOTTED_PUBLISHED, ["2.0.0.rc1", "2.0.0.rc2"]),
    (Ecosystem.DOTNET, "[2.0.0-rc.1,2.0.0)", _SEMVER_PUBLISHED, ["2.0.0-rc.1", "2.0.0-rc.2"]),
    (Ecosystem.DOTNET, "(2.0.0-rc.1,2.0.0)", _SEMVER_PUBLISHED, ["2.0.0-rc.2"]),
    (Ecosystem.JAVA, "[2.0.0-rc1,2.0.0)", _MAVEN_PUBLISHED, ["2.0.0-rc1", "2.0.0-rc2"]),
    (Ecosystem.JAVA, "(,1.0],[2.0.0-rc1,2.0.0)", _MAVEN_PUBLISHED, ["2.0.0-rc1", "2.0.0-rc2"]),
    # Composer reads ``<2.0.0`` as below ``2.0.0-dev``, and PEP 440 keeps the
    # prereleases of an exclusive bound out: the range holds nothing.
    (Ecosystem.PHP, ">=2.0.0-RC1 <2.0.0", _COMPOSER_PUBLISHED, []),
    (Ecosystem.PHP, ">=2.0.0-RC1,<2.0.0", _COMPOSER_PUBLISHED, []),
    (Ecosystem.PYTHON, ">=2.0rc1,<2.0", _PYTHON_PUBLISHED, []),
    # An upper bound that is a prerelease itself keeps the ones below it.
    (Ecosystem.PHP, ">=2.0.0-RC1 <2.0.0-RC2", _COMPOSER_PUBLISHED, ["2.0.0-RC1"]),
    (Ecosystem.PYTHON, ">=2.0rc1,<2.0rc2", _PYTHON_PUBLISHED, ["2.0rc1"]),
]

# The same lower bound with 2.0.0 inside the range: the release is in range
# beside its candidates, and is the version picked.
_PRERELEASE_LOWER_BOUND_THROUGH_THE_RELEASE = [
    (Ecosystem.NPM, ">=2.0.0-rc.1 <=2.0.0", _SEMVER_PUBLISHED),
    (Ecosystem.NPM, ">=2.0.0-rc.1 <2.0.1", _SEMVER_PUBLISHED),
    (Ecosystem.RUST, ">=2.0.0-rc.1, <=2.0.0", _SEMVER_PUBLISHED),
    (Ecosystem.HEX, ">= 2.0.0-rc.1 and <= 2.0.0", _SEMVER_PUBLISHED),
    (Ecosystem.RUBY, ">= 2.0.0.rc1, <= 2.0.0", _DOTTED_PUBLISHED),
    (Ecosystem.DOTNET, "[2.0.0-rc.1,2.0.0]", _SEMVER_PUBLISHED),
    (Ecosystem.JAVA, "[2.0.0-rc1,2.0.0]", _MAVEN_PUBLISHED),
    (Ecosystem.PHP, ">=2.0.0-RC1 <=2.0.0", _COMPOSER_PUBLISHED),
    (Ecosystem.PYTHON, ">=2.0rc1,<=2.0", _PYTHON_PUBLISHED),
]


def _range_id(case: tuple) -> str:
    return f"{case[0].value}:{case[1]}"


class TestPrereleaseLowerBound:
    @pytest.mark.parametrize("case", _PRERELEASE_LOWER_BOUND, ids=_range_id)
    def test_upper_bound_holds(self, case):
        ecosystem, constraint, published, in_range = case
        verdicts = {version: satisfies(ecosystem, version, constraint) for version in published}
        assert [version for version in published if verdicts[version]] == in_range
        assert None not in verdicts.values()
        assert select_version(ecosystem, constraint, published) == (in_range or [None])[-1]

    @pytest.mark.parametrize("case", _PRERELEASE_LOWER_BOUND_THROUGH_THE_RELEASE, ids=_range_id)
    def test_release_is_picked_before_its_candidates(self, case):
        ecosystem, constraint, published = case
        assert [v for v in published if satisfies(ecosystem, v, constraint)] == published[1:4]
        assert select_version(ecosystem, constraint, published) == published[3]

    def test_lowest_match_is_the_bound_itself(self):
        # NuGet restores the lowest version in range.
        picked = select_version(
            Ecosystem.DOTNET, "[2.0.0-rc.1,2.0.0)", _SEMVER_PUBLISHED, lowest=True
        )
        assert picked == "2.0.0-rc.1"


class TestSelectVersion:
    @pytest.mark.parametrize(
        ("ecosystem", "constraint", "published", "expected"),
        [
            # The highest version in range, not the latest one published.
            (Ecosystem.RUST, "^1.0", ["2.0.0", "1.4.0", "1.2.0"], "1.4.0"),
            (Ecosystem.RUBY, "~> 1.0", ["2.0.0", "1.9", "1.10", "1.2"], "1.10"),
            (Ecosystem.HEX, "~> 1.0", ["2.0.0", "1.9.0", "1.10.0"], "1.10.0"),
            (Ecosystem.PHP, "^1.0", ["2.0.0", "v1.9.0", "1.2.0"], "v1.9.0"),
            (Ecosystem.DOTNET, "(1.0.0,2.0.0]", ["1.0.0", "1.5.0", "2.0.0", "2.1.0"], "2.0.0"),
            (Ecosystem.JAVA, "[1.0,2.0)", ["2.0.1", "1.7.36", "1.7.4"], "1.7.36"),
            # A release before any prerelease the constraint admits.
            (Ecosystem.RUST, "^2.0.0-rc.1", ["2.0.0-rc.1", "2.0.0-rc.2", "2.1.0"], "2.1.0"),
            (Ecosystem.PHP, "^1.0@beta", ["v1.9.0", "1.10.0-beta1"], "v1.9.0"),
            # A prerelease when that is all the constraint leaves.
            (Ecosystem.RUST, "^2.0.0-rc.1", ["2.0.0-rc.1", "2.0.0-rc.2"], "2.0.0-rc.2"),
            (Ecosystem.PHP, "^1.10@beta", ["v1.9.0", "1.10.0-beta1"], "1.10.0-beta1"),
            (Ecosystem.RUBY, ">= 2.0.0.rc1", ["1.9", "2.0.0.rc1", "2.0.0.rc2"], "2.0.0.rc2"),
            # No constraint: the latest release, else the latest prerelease.
            (Ecosystem.RUST, "", ["2.0.0-rc.1", "1.4.0", "1.2.0"], "1.4.0"),
            (Ecosystem.RUST, "", ["2.0.0-rc.1", "2.0.0-rc.2"], "2.0.0-rc.2"),
            (Ecosystem.JAVA, "", ["2.1.0-alpha1", "2.0.9", "2.0.10", "1.7.36"], "2.0.10"),
            (Ecosystem.JAVA, "", ["2.0.0-preview1", "1.9.0"], "1.9.0"),
            (Ecosystem.JAVA, "", ["2.1-9", "2.1.3"], "2.1.3"),
            (Ecosystem.JAVA, "", ["2.0.0-beta1", "2.0-rc1"], "2.0-rc1"),
            (Ecosystem.DOTNET, "*", ["13.0.1", "14.0.1-beta2", "9.0.1"], "13.0.1"),
            (Ecosystem.DOTNET, "1.0.0-*", ["1.0.0-a", "1.0.0-b", "1.0.1"], "1.0.0-b"),
            (Ecosystem.DOTNET, "~> 1.2", ["1.2.0", "1.10.0", "2.0.0"], "1.10.0"),
            # The same rule in the ecosystems that also have a selector of their own.
            (Ecosystem.PYTHON, ">=1.0", ["2.0rc1", "1.5", "1.2"], "1.5"),
            (Ecosystem.PYTHON, "^1.2", ["2.0", "1.5", "1.6rc1", "1.2"], "1.5"),
            (Ecosystem.NPM, "^1.0.0", ["v1.4.0", "2.0.0", "1.2.0"], "v1.4.0"),
            (Ecosystem.GO, "v1.2.0", ["v1.2.0", "v1.3.0-rc.1", "v1.2.5"], "v1.2.5"),
            (Ecosystem.R, ">= 1.0", ["1.6-1", "1.5", "0.9"], "1.6-1"),
            # Entries that are not versions are passed over.
            (Ecosystem.RUST, "^1.0", ["junk", "1.4.0", "1"], "1.4.0"),
            # Nothing in range, or a constraint that is not read: no version,
            # never the latest.
            (Ecosystem.RUST, "^3", ["2.0.0", "1.4.0"], None),
            (Ecosystem.RUBY, "~> 3.0", ["2.0.0"], None),
            (Ecosystem.HEX, "~> 3.0", ["2.0.0"], None),
            (Ecosystem.PHP, "^3.0", ["2.0.0"], None),
            (Ecosystem.PHP, "dev-main", ["2.0.0"], None),
            # A branch or a tag beside a range: the range alone decides.
            (Ecosystem.PHP, "^1.0 || dev-main", ["2.0.0", "1.9.0", "1.2.0"], "1.9.0"),
            (Ecosystem.NPM, "^1.0.0 || next", ["2.0.0", "1.9.0", "1.2.0"], "1.9.0"),
            # What cannot be read may hold any version that the rest does not.
            (Ecosystem.PHP, "^1.0 || ^2.0@nightly", ["2.0.0", "1.9.0"], None),
            (Ecosystem.NPM, "^1.0.0 || 1.2.3.4", ["2.0.0", "1.9.0"], None),
            (Ecosystem.HEX, "~> 1.0 or ~> 2", ["2.0.0", "1.9.0"], None),
            (Ecosystem.PYTHON, "^1.0 || ~x", ["2.0", "1.9"], None),
            (Ecosystem.PYTHON, "=1.9", ["2.0", "1.9"], "1.9"),
            (Ecosystem.DOTNET, "[1.*,3.0)", ["1.2.0", "1.9.0", "2.0.0"], "1.9.0"),
            (Ecosystem.DOTNET, "[3.0.0,)", ["2.0.0"], None),
            (Ecosystem.RUST, "nonsense", ["2.0.0"], None),
            (Ecosystem.RUST, "^1.0", [], None),
            (Ecosystem.RUST, "", [], None),
        ],
    )
    def test_highest_match(self, ecosystem, constraint, published, expected):
        assert select_version(ecosystem, constraint, published) == expected
        # The two selectors of a registry of their own agree.
        if constraint and ecosystem == Ecosystem.PYTHON:
            assert select_python_version(constraint, published) == expected
        if constraint and ecosystem == Ecosystem.NPM:
            assert select_npm_version(constraint, published) == expected

    def test_lowest_match_for_a_registry_that_resolves_to_the_minimum(self):
        published = ["1.0.0", "1.0.1-beta", "1.0.1", "1.5.0", "2.0.0"]
        assert select_version(Ecosystem.DOTNET, "(1.0.0,2.0.0]", published, lowest=True) == "1.0.1"
        assert select_version(Ecosystem.DOTNET, "(,2.0.0)", published, lowest=True) == "1.0.0"
        assert select_version(Ecosystem.DOTNET, "(2.0.0,)", published, lowest=True) is None

    @pytest.mark.parametrize(
        ("constraint", "lowest", "expected"),
        [
            ("1.*", False, "1.0.0"),
            ("1.*-*", False, "1.1.0-rc.1"),
            ("(1.0.0-alpha,2.0.0]", True, "1.0.0-beta"),
            ("(,2.0.0]", True, "1.0.0"),
        ],
    )
    def test_order_alone_decides_among_the_versions_admitted(self, constraint, lowest, expected):
        published = ["1.0.0-beta", "1.0.0", "1.1.0-rc.1"]
        picked = select_version(
            Ecosystem.DOTNET, constraint, published, lowest=lowest, release_first=False
        )
        assert picked == expected


_OVERSIZED_NUMBER = "9" * 5000

# Every way a grammar splits a number out of a version or a constraint; ``N``
# stands for the number. The first column holds versions, the second
# constraints. A version of a registry, a lockfile, or a manifest reaches both.
_NUMBERS_IN_TEXT = {
    Ecosystem.PYTHON: (
        ["N", "1.N", "N!1.0", "1.0rcN", "1.0.postN", "1.0.devN", "1.0+N"],
        ["N", "==N", ">=1.N,<2", "~=1.N", "==1.N.*", ">=1.0rcN"],
    ),
    Ecosystem.NPM: (
        ["N.0.0", "1.0.N", "1.0.0-N", "1.0.0-rc.N", "v1.N.0"],
        ["N", "^1.N", "~N", ">=1.0.0-rc.N", "1.0.0 - N", "^9 || N.x", "==1.0.N"],
    ),
    Ecosystem.RUST: (
        ["N.0.0", "1.0.N", "1.0.0-N"],
        ["N", "^1.N", "=1.0.N", ">=1, <N", "1.N.*", "1.0.0-N"],
    ),
    Ecosystem.GO: (
        ["vN.0.0", "v1.0.N", "v0.0.0-N-abcdef123456"],
        ["v1.N.0", "==v1.N.0", "v1.0.0-N"],
    ),
    Ecosystem.JAVA: (
        ["N", "1.N", "1.0-rcN", "1.0-N"],
        ["N", "[1.N]", "[1.0,N)", "(,1.0],[N,)", "1.N.+", "N!!", "==N"],
    ),
    Ecosystem.DOTNET: (
        ["N", "1.0.0.N", "1.0.0-N", "1.0.0-beta.N"],
        ["N", "[1.N]", "(1.0,N]", "N.*", "1.N.*-*", "==1.0.0-beta.N"],
    ),
    Ecosystem.PHP: (
        ["N", "v1.N", "1.0.0-betaN", "1.0.0.N"],
        ["N", "^1.N", "N.*", "1.N.x", "1.0 - N", ">=1.0-RCN", "^9 || ~N"],
    ),
    Ecosystem.RUBY: (
        ["N", "1.N", "1.0.rcN", "1.0-N"],
        ["N", "~> 1.N", ">= 1.0, < N", "= 1.0.rcN"],
    ),
    Ecosystem.HEX: (
        ["N.0.0", "1.0.N", "1.0.0-N"],
        ["N", "~> 1.N", ">= 1.0.0 and < N.0.0", "== 1.0.0-rc.N"],
    ),
    Ecosystem.R: (["N", "1.N", "1.0-N"], [">= N", ">= 1.N", "==1.0-N"]),
}


def _number_cases(column: int):
    for ecosystem, texts in _NUMBERS_IN_TEXT.items():
        for text in texts[column]:
            yield pytest.param(
                ecosystem, text.replace("N", _OVERSIZED_NUMBER), id=f"{ecosystem.value}:{text}"
            )


class TestOversizedNumber:
    """A number no version has makes the text no version, and never an exception."""

    def test_every_ecosystem_has_cases(self):
        assert set(_NUMBERS_IN_TEXT) == set(Ecosystem)

    @pytest.mark.parametrize(("ecosystem", "version"), list(_number_cases(0)))
    def test_version(self, ecosystem, version):
        _, constraint, _ = next(case for case in _TABLES[ecosystem] if case[2])
        published = next(case[0] for case in _TABLES[ecosystem] if case[2])
        assert satisfies(ecosystem, version, constraint) is None
        # The selection passes over it, wherever it stands.
        assert select_version(ecosystem, constraint, [version, published, version]) == published
        assert select_version(ecosystem, "", [version]) is None

    @pytest.mark.parametrize(("ecosystem", "constraint"), list(_number_cases(1)))
    def test_constraint(self, ecosystem, constraint):
        published = next(case[0] for case in _TABLES[ecosystem] if case[2])
        assert satisfies(ecosystem, published, constraint) is None
        assert select_version(ecosystem, constraint, [published]) is None

    @pytest.mark.parametrize(
        "text", [text.replace("N", _OVERSIZED_NUMBER) for text in ["N", "[1.0,N)", "1.N.*", "==N"]]
    )
    def test_readers_of_one_registry(self, text):
        assert parse_nuget_range(text) is None
        assert composer_version(text) is None
        assert select_python_version(text, ["1.0"]) is None
        assert select_npm_version(text, ["1.0.0"]) is None

    def test_longest_numbers_versions_have_are_read(self):
        # A timestamp, and a commit hash whose digits are all decimal.
        for number in ("20240102030405", "1" * 64):
            assert satisfies(Ecosystem.NPM, f"0.0.0-{number}", f"0.0.0-{number}") is True
            assert satisfies(Ecosystem.JAVA, f"1.0-{number}", f"[1.0-{number}]") is True


# Text a backtracking pattern reads over and over: long runs of what may be
# skipped, repeated, or split, with something at the end that does not fit.
_LONG = 200_000
_PATHOLOGICAL = {
    "spaces inside an interval": "[" + " " * _LONG + "x y",
    "spaces after the comma": "[1.0," + " " * _LONG + "x y",
    "spaces before the bracket": "[1.0" + " " * _LONG + "!",
    "intervals without an end": "[1.0,2.0)," * (_LONG // 10) + "[",
    "opening brackets": "[" * _LONG,
    "spaces around a bar": "1.0" + " " * _LONG + "!",
    "spaces after a bar": "1.0 |" + " " * _LONG + "!",
    "bars": "|" * _LONG,
    "one long word": "a" * _LONG,
    "words": "a " * (_LONG // 2),
    "hyphens between words": "1.0 - " * (_LONG // 6),
    "spaces before a word": ">= 1.0" + " " * _LONG + "o",
    "spaces after an operator": ">=" + " " * _LONG + "!",
    "operators": "<" * _LONG,
    "commas": "," * _LONG,
    "segments": "1." * (_LONG // 2) + "!",
    "short numbers": "1-" * (_LONG // 2) + "!",
    "separators": "1" + "-" * _LONG + "!",
    "wildcards": "1" + ".*" * (_LONG // 2) + "!",
}


class TestTimeGrowsWithTheLength:
    """No text holds a scan: a constraint can come from a published package.

    A pattern that is tried again from every position does not return from
    these sizes within the time a test run has.
    """

    @pytest.mark.parametrize("ecosystem", list(Ecosystem))
    @pytest.mark.parametrize("text", list(_PATHOLOGICAL.values()), ids=list(_PATHOLOGICAL))
    def test_every_grammar_returns(self, ecosystem, text):
        published = next(case[0] for case in _TABLES[ecosystem] if case[2])
        # Some grammars read some of these texts; what is asserted is that both
        # readers return, with one answer.
        picked = published if satisfies(ecosystem, published, text) else None
        assert select_version(ecosystem, text, [published]) == picked


class TestConstraintOfManyWords:
    """Whoever publishes a package writes its constraints, and another its version
    list: to hold every comparator against every version is the product of both."""

    _FORMS = [
        (Ecosystem.PYTHON, ">0.{}", ","),
        (Ecosystem.NPM, "^{}.0", "||"),
        (Ecosystem.RUST, ">0.{}", ","),
        (Ecosystem.RUBY, ">0.{}", ", "),
        (Ecosystem.HEX, "~>{}.0", " or "),
        (Ecosystem.PHP, "^{}.0", "|"),
    ]

    @staticmethod
    def _select(ecosystem: Ecosystem, constraint: str, published: list[str]) -> str | None:
        """Through the reader the registry's resolver uses, which the general one agrees with."""
        picked = select_version(ecosystem, constraint, published)
        if ecosystem == Ecosystem.PYTHON:
            assert select_python_version(constraint, published) == picked
        if ecosystem == Ecosystem.NPM:
            assert select_npm_version(constraint, published) == picked
        return picked

    @pytest.mark.parametrize(("ecosystem", "one", "separator"), _FORMS)
    def test_constraint_too_long_to_select_by_selects_nothing(self, ecosystem, one, separator):
        # Read in full, each of these takes minutes.
        constraint = separator.join(one.format(number) for number in range(20_000))
        published = [f"1.{number}.0" for number in range(20_000)]
        assert self._select(ecosystem, constraint, published) is None
        # Held against one version it is read, however long it is.
        assert satisfies(ecosystem, "20000.0.0", constraint) is not None

    @pytest.mark.parametrize(("ecosystem", "one", "separator"), _FORMS)
    def test_longer_than_packages_write_is_still_read(self, ecosystem, one, separator):
        constraint = separator.join(one.format(number) for number in range(90))
        assert self._select(ecosystem, constraint, ["0.1.0", "89.7.0"]) == "89.7.0"


class TestHaveCommonVersion:
    @pytest.mark.parametrize(
        ("one", "other", "expected"),
        [
            ("1.2.3", "^1.0", True),
            ("1.2.3", "^1.3", False),
            ("^1.0", ">=1.4 <3", True),
            ("^1.0", "^2.0", False),
            ("~2.1 || ^3.0", "3.*", True),
            ("1.0|2.0", "2.0", True),
            ("*", "^7.4", True),
            ("", "*", True),
            ("2.0.0-beta1", "^2.0@beta", True),
            ("2.0.0-beta1", "^2.0", False),
            # Neither names a version that the other one shows to be shared.
            ("<3", "<4", False),
            # Not a range.
            ("dev-main", "^1.0", False),
            ("dev-main", "dev-main", False),
        ],
    )
    def test_composer(self, one, other, expected):
        assert have_common_version(Ecosystem.PHP, one, other) is expected
        assert have_common_version(Ecosystem.PHP, other, one) is expected

    def test_long_constraints(self):
        many = "|".join(f"^{number}.0" for number in range(1, 20_000))
        assert have_common_version(Ecosystem.PHP, many, "^7.0") is True
        assert have_common_version(Ecosystem.PHP, many, "<1") is False
        assert have_common_version(Ecosystem.PHP, "1" * 300_000, "1." * 100_000) is False


class TestNugetRange:
    @pytest.mark.parametrize(
        ("constraint", "minimum", "exact", "floating"),
        [
            ("1.2.3", "1.2.3", True, False),
            (" 1.2.3 ", "1.2.3", True, False),
            ("[1.2.3]", "1.2.3", True, False),
            ("==1.2.3", "1.2.3", True, False),
            # The lower bound in the spelling nuget.org serves it under.
            ("[1.0,2.0)", "1.0.0", False, False),
            ("[ 1.0 , 2.0 ]", "1.0.0", False, False),
            ("[1.0,)", "1.0.0", False, False),
            ("1.2", "1.2.0", True, False),
            ("[1.2.0.0]", "1.2.0", True, False),
            ("1.2.3.4", "1.2.3.4", True, False),
            ("1.2.3-Beta+build.5", "1.2.3-Beta", True, False),
            # No inclusive lower bound to restore.
            ("(1.0,2.0]", "", False, False),
            ("(1.0,)", "", False, False),
            ("(,2.0]", "", False, False),
            # A lower bound its own range excludes.
            ("[2.0,1.0]", "", False, False),
            ("[1.0,1.0)", "", False, False),
            ("1.*", "", False, True),
            ("*", "", False, True),
            ("*-*", "", False, True),
            ("1.0.0-beta.*", "", False, True),
            ("[1.*,3.0)", "", False, True),
            # Paket's exact version, and its ranges, which take the highest match.
            ("= 1.2", "1.2.0", True, False),
            ("~> 1.2", "", False, True),
            (">= 1.2 < 2", "", False, True),
        ],
    )
    def test_what_the_range_names(self, constraint, minimum, exact, floating):
        parsed = parse_nuget_range(constraint)
        assert parsed is not None
        assert (parsed.minimum, parsed.exact, parsed.floating) == (minimum, exact, floating)

    @pytest.mark.parametrize(
        "constraint",
        ["", "(1.0)", "(,)", "[x]", "[1.0,x]", "[1.0,1.5,2.0]", "$(Version)", "1.0.0*", "^1.0"]
        + ["[1.*]", "[1.*,2.*)"],
    )
    def test_not_a_range(self, constraint):
        assert parse_nuget_range(constraint) is None


class TestGradleDynamicVersion:
    @pytest.mark.parametrize(
        "text", ["1.+", "1.2.+", " 1.+ ", "1+", "+", "latest.release", "latest.integration"]
    )
    def test_dynamic(self, text):
        assert is_gradle_dynamic_version(text)

    @pytest.mark.parametrize(
        "text", ["1.2.3", "1.0.0+build.7", "1.0-SNAPSHOT", "[1.0,2.0)", "", "RELEASE", "latest"]
    )
    def test_not_dynamic(self, text):
        assert not is_gradle_dynamic_version(text)


class TestComposerVersion:
    @pytest.mark.parametrize(
        "text", ["1.2.3", "v1.2.3", "1.2", "1", "1.2.3.4", "1.0.0-beta1", "1.0.0RC2", "2.0.0-p1"]
    )
    def test_version(self, text):
        assert composer_version(text) is not None

    @pytest.mark.parametrize("text", ["dev-main", "1.x-dev", "^1.0", "1.0.*", "", "1.2.3.4.5"])
    def test_not_a_version(self, text):
        assert composer_version(text) is None

    def test_order(self):
        ordered = ["1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta1", "1.0.0-beta2", "1.0.0-RC1", "1.0.0"]
        ordered += ["1.0.0-p1", "1.0.1", "1.1", "2"]
        keys = [composer_version(text) for text in ordered]
        assert keys == sorted(keys)
        assert composer_version("v1.0") == composer_version("1.0.0.0")
