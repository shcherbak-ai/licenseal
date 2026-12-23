"""SPDX license ID normalization."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from operator import eq, ge, gt, le, lt, ne
from string import ascii_lowercase, ascii_uppercase
from urllib.parse import urlsplit

from licenseal.analysis.risk import (
    DEPRECATED_SPDX_IDS,
    KNOWN_SPDX_IDS,
    canonical_exception,
    classify_risk,
    nests_too_deep,
    split_exception,
)
from licenseal.models import RiskLevel

# Longest license string that is normalized; a longer one is UNKNOWN and
# goes to manual review. A registry field is bounded only by the
# response-size cap, and peeling deeply nested redundant parens takes
# quadratic time on a hostile string. Identifiers, aliases, classifiers and
# SPDX expressions are far shorter than this.
_MAX_LICENSE_LENGTH = 1000

# Longest string read as an SPDX expression. Real expressions are far shorter;
# anything longer is prose.
_MAX_EXPRESSION_LENGTH = 200

# Longest conjunction composed from the entries of a license list. It leaves
# room for every license of a repository that bundles many projects.
_MAX_CONJUNCTION_LENGTH = 10_000

# Most distinct entries of a license array that is read. A package lists a few
# dozen at most, and an array is as long as whoever published it likes.
_MAX_ARRAY_ENTRIES = 200

_EXPRESSION_OPERATORS = frozenset({"OR", "AND", "WITH"})

_ASCII_LOWERCASE = str.maketrans(ascii_uppercase, ascii_lowercase)

# Whitespace directly inside a paren. It is not part of an expression:
# ``( MIT OR ISC )`` is ``(MIT OR ISC)``.
_INNER_PAREN_SPACE_RE = re.compile(r"(?<=\()\s+|\s+(?=\))")

# One operand of an expression that is being salvaged from a malformed
# string: the SPDX ID character set, with the optional ``+`` suffix.
_OPERAND_TOKEN_RE = re.compile(r"^[A-Za-z0-9.-]+\+?$")

# The comma between a license name and its version: ``GPL, version 2``,
# ``GNU General Public License, v2``, ``LGPL, 2.1``. It is part of the name and
# separates no license. A bare number counts only when nothing follows it, and
# after a version the comma does separate (``GPL 2, 3``).
_VERSION_COMMA_RE = re.compile(
    r"(?<!\d),\s*(?=(?:version|ver|v)\.?\s*\d|\d+(?:\.\d+)*\+?\s*(?:[,/)]|$))",
    re.IGNORECASE,
)

# A later-version clause: ``GPLv3 or later``, ``GPL 2 or any later version``,
# ``LGPL (>= 2.1)``. Its ``or`` joins no licenses.
_LATER_VERSION_RE = re.compile(
    r"(?<=\d),?\s+(?:or|and)\s+(?:\(?at\s+your\s+option\)?,?\s+)?(?:any\s+)?"
    r"(?:later|newer|above|higher|greater|up)(?:\s+versions?)?\b",
    re.IGNORECASE,
)
_MINIMUM_VERSION_RE = re.compile(
    r"(?<!\s)\s*(?P<paren>\()?>=\s*v?(?P<version>\d+(?:\.\d+)*)(?(paren)\))", re.IGNORECASE
)

# Publisher conventions that point at a bundled license file rather than
# declaring a license identifier:
#   - npm `"SEE LICENSE IN <filename>"`
#   - shorter `"See COPYING"` / `"See LICENSE"` (single-token file reference)
#   - bare `"LICENSE.txt"` / `"LICENSE.md"` (publisher mistake — they meant
#     to point at the file but stored its name)
# All are opaque to a metadata-only scanner → Proprietary → manual review.
# `_SEE_FILE_RE` is deliberately split into two alternatives so it doesn't
# match free-form prose like ``"see LICENSE for details"`` — the conservative
# comma-split path treats such strings as unparseable and leaves them UNKNOWN.
_SEE_FILE_RE = re.compile(
    r"^see\s+\S+$"
    r"|^see\s+licen[cs]e\s+in\s+\S+",
    re.IGNORECASE,
)
# Match a publisher who put the literal license-file name in the `license`
# field instead of an SPDX identifier — both with extension (``LICENSE.txt``,
# ``LICENCE.md``) and bare (``LICENSE``, ``COPYING``). The bare form trips up
# a regex anchored to ``\.\w+$`` so we list both shapes explicitly.
_LICENSE_FILENAME_RE = re.compile(
    r"^(?:licen[cs]e|copying)(?:\.\w+)?$",
    re.IGNORECASE,
)
# A string that is a pointer to one file and nothing else. Its slashes are
# those of a path.
_FILE_PATH_POINTER_RE = re.compile(r"^see\s+(?:licen[cs]e\s+in\s+)?\S+$", re.IGNORECASE)

# SPDX `LicenseRef-*` is the namespace for project-defined custom license
# references — by definition opaque to a generic classifier, so route to
# Proprietary. `LicenseRef-Public-Domain` is our internal permissive sentinel
# (see `risk.py`) so it's excluded from this rule. Matched against one parsed
# expression leaf at a time (`_canonical_leaf`), never against a whole
# expression: a prefix match there would swallow every operand after a
# leading reference.
_LICENSE_REF_RE = re.compile(r"^LicenseRef-(?!Public-Domain$)", re.IGNORECASE)

# Free-form "this is a commercial / proprietary license" signals. The alias
# map catches well-known FOSS license names by their many variants; anything
# that misses both that and the SPDX shape check but mentions one of these
# markers is almost certainly a vendor commercial license and should route
# to Proprietary instead of generic UNKNOWN. Applied with `search`, so it
# would also match inside compound expressions — `normalize_license` gates
# this check on the absence of SPDX compound operators.
_PROPRIETARY_SIGNAL_RE = re.compile(
    r"\bproprietary\b"
    r"|\beula\b"
    r"|\blicen[cs]e\s+agreement\b"
    r"|\bsoftware\s+license\b"
    r"|\bterms\s+of\s+service\b",
    re.IGNORECASE,
)

# Wordings that say outright that a package is proprietary: ``Commercial
# License``, ``Closed source``, ``Internal use only``. Unlike the signals
# above, a license text uses these words in passing ("for any purpose,
# commercial or non-commercial"), so they count only in a declared value: one
# line, no longer than ``_MAX_DECLARATION_LENGTH`` (`declares_proprietary`).
# ``non-commercial`` is a restriction on use, not this declaration.
_PROPRIETARY_DECLARATION_RE = re.compile(
    r"\bproprietary\b"
    r"|(?<!non[\s-])\bcommercial\b"
    r"|\bclosed[\s-]?source\b"
    r"|\binternal[\s-]+use[\s-]+only\b",
    re.IGNORECASE,
)
_MAX_DECLARATION_LENGTH = 100

# Non-license descriptor phrases some publishers append to a comma list of
# real SPDX IDs — e.g. ``"BSD-3-Clause, Apache-2.0, dependency licenses"``,
# where the trailing phrase points at bundled third-party dependency licenses,
# not a license of the package itself. Recognized noise is dropped from the
# comma-OR decomposition so the real IDs aren't lost to the all-or-nothing
# guard. Only *recognized* noise is dropped: an unrecognized token might be a
# real license, so it still blocks the compound and routes to manual review
# (dropping it could silently relax the verdict — the no-prose-extraction rule).
_LICENSE_NOISE_RE = re.compile(
    r"^(?:and\s+|plus\s+|incl(?:\.|uding)?\s+|see\s+)?"
    r"(?:the\s+)?"
    r"(?:bundled\s+|vendored\s+|third[\s-]?party\s+|other\s+|its\s+|various\s+)?"
    r"dependenc(?:y|ies)"
    r"(?:[\s'’-]*licen[cs]es?)?$",
    re.IGNORECASE,
)

# Map common license strings/classifiers to SPDX identifiers.
# This covers the vast majority of packages on PyPI and npm.
_NORMALIZATION_MAP: dict[str, str] = {
    # MIT variants
    "mit": "MIT",
    "mit license": "MIT",
    "the mit license": "MIT",
    "the mit license (mit)": "MIT",
    "mit license (mit)": "MIT",
    "mit licence": "MIT",
    "expat": "MIT",
    "expat license": "MIT",
    "the expat license": "MIT",
    "mit-cmu": "MIT-CMU",
    "mit-0": "MIT-0",
    "mit no attribution": "MIT-0",
    # BSD variants
    "bsd": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 2 clause": "BSD-2-Clause",
    "bsd-2-clause license": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "bsd (2-clause)": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "simplified bsd license": "BSD-2-Clause",
    "the 2-clause bsd license": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3 clause": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "bsd licence 3": "BSD-3-Clause",  # British spelling, no hyphen
    "bsd license 3": "BSD-3-Clause",
    "bsd licence 2": "BSD-2-Clause",
    "bsd license 2": "BSD-2-Clause",
    "bsd license 2.0": "BSD-3-Clause",
    "bsd licence": "BSD-3-Clause",  # British spelling, no version (defaults to most-common 3-clause)
    "the bsd licence": "BSD-3-Clause",
    # ``GNU General Public License, version 2, with the Classpath Exception`` —
    # the publisher's literal expanded form (with the extra comma before
    # "with"). Without this entry the comma-decompose path splits into
    # ``GNU General Public License`` + ``version 2`` + ``with the Classpath
    # Exception`` (the last hits a proprietary-signal-style fallback).
    "gnu general public license, version 2, with the classpath exception": "GPL-2.0-with-classpath-exception",
    "gnu general public license version 2 with the classpath exception": "GPL-2.0-with-classpath-exception",
    "gnu general public license, version 2 with the classpath exception": "GPL-2.0-with-classpath-exception",
    # Same compound with the parenthesized ``(GPL)`` infix — common in
    # publisher POMs that name-drop the abbreviation in the long form.
    "gnu general public license (gpl), version 2, with the classpath exception": "GPL-2.0-with-classpath-exception",
    "gnu general public license (gpl), version 2, with the classpath exception)": "GPL-2.0-with-classpath-exception",  # trailing paren left by a compound-license parser
    # ``with the GNU Classpath Exception`` (extra "GNU" word before "Classpath")
    # — used by Eclipse-foundation EPL+GPL API artifacts.
    "gnu general public license, version 2 with the gnu classpath exception": "GPL-2.0-with-classpath-exception",
    "gnu general public license, version 2, with the gnu classpath exception": "GPL-2.0-with-classpath-exception",
    # Short publisher phrasings ("GPLv2 with classpath exception" without
    # the GNU prefix or "version 2" expansion). Used by Sun-licensed
    # libraries and OpenJDK-derived projects. Without
    # these, the bare phrase trips ``Proprietary`` via the comma-decompose
    # path that doesn't recognize the abbreviation.
    "gplv2 with classpath exception": "GPL-2.0-with-classpath-exception",
    "gpl v2 with classpath exception": "GPL-2.0-with-classpath-exception",
    "gpl v2 with the classpath exception": "GPL-2.0-with-classpath-exception",
    # Same dual license as the longer "Dual license consisting of..."
    # entries below, in the short publisher phrasing seen in Sun/Oracle
    # artifacts and other JVM artifacts. The name states the choice.
    "cddl or gpl 2 with classpath exception": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl v1.1 / gpl v2 dual license": "CDDL-1.1 AND GPL-2.0-only",
    # Eclipse-foundation prose variant with ``v.`` (period after ``v``).
    "eclipse public license v. 1.0": "EPL-1.0",
    "eclipse public license v. 2.0": "EPL-2.0",
    # ``Dual license consisting of the CDDL v1.1 and GPL v2`` — the Sun /
    # OpenJDK pattern (different phrasing than ``CDDL +
    # GPLv2 with classpath exception``); used across the JSR-spec API
    # family. Has the same legal substance as the CDDL+GPL+CPE compound:
    # a dual license, so either license may be taken.
    "dual license consisting of the cddl v1.1 and gpl v2": "CDDL-1.1 OR GPL-2.0-with-classpath-exception",
    "dual license consisting of the cddl v1.0 and gpl v2": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "dual license consisting of the cddl v1.1 and gpl 2": "CDDL-1.1 OR GPL-2.0-with-classpath-exception",
    "3-clause bsd": "BSD-3-Clause",
    "3 clause bsd": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "newbsd": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "modified bsd license": "BSD-3-Clause",
    "revised bsd": "BSD-3-Clause",
    "revised bsd license": "BSD-3-Clause",
    "the 3-clause bsd license": "BSD-3-Clause",
    "bsd license (3-clause)": "BSD-3-Clause",
    "the bsd license": "BSD-3-Clause",  # bare form → conservative default
    "bsd-3": "BSD-3-Clause",
    "bsd3": "BSD-3-Clause",
    "bsd (3-clause)": "BSD-3-Clause",
    # FreeBSD's official license is the 2-clause BSD form.
    "freebsd": "BSD-2-Clause",
    "the freebsd license": "BSD-2-Clause",
    "bsd2": "BSD-2-Clause",
    "bsd-4-clause": "BSD-4-Clause",
    "original bsd": "BSD-4-Clause",
    # Apache variants
    "apache": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache v2.0": "Apache-2.0",
    "apache v2": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache2.0": "Apache-2.0",
    "apache 2 license": "Apache-2.0",
    "apachev2": "Apache-2.0",
    "apachev2.0": "Apache-2.0",
    "apache license (2.0)": "Apache-2.0",
    "apache software license (apache 2.0)": "Apache-2.0",
    "asl": "Apache-2.0",  # Red Hat / Fedora abbreviation for Apache Software License
    "asl 2": "Apache-2.0",
    "aslv2": "Apache-2.0",
    "al2": "Apache-2.0",  # less common Apache 2.0 abbreviation
    "al 2.0": "Apache-2.0",
    "al-2.0": "Apache-2.0",
    "apache license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license v2.0": "Apache-2.0",
    "apache license v2": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0",
    "apache 2.0 license": "Apache-2.0",
    "apache-2.0 license": "Apache-2.0",
    "apache 2.0 software license": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "apache software license, version 2.0": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "asl-2.0": "Apache-2.0",
    "apache-1.1": "Apache-1.1",
    "apache 1.1": "Apache-1.1",
    # ISC
    "isc": "ISC",
    "iscl": "ISC",
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    # GPL variants
    "gpl-2.0": "GPL-2.0-only",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-2.0-or-later": "GPL-2.0-or-later",
    "gplv2": "GPL-2.0-only",
    "gpl v2": "GPL-2.0-only",
    "gnu general public license v2": "GPL-2.0-only",
    "gnu general public license v2.0": "GPL-2.0-only",
    "gnu general public license version 2": "GPL-2.0-only",
    "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "gnu gplv2": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "gplv3": "GPL-3.0-only",
    "gpl v3": "GPL-3.0-only",
    "gpl v3.0": "GPL-3.0-only",
    "gpl2": "GPL-2.0-only",
    "gpl3": "GPL-3.0-only",
    "gplv2+": "GPL-2.0-or-later",
    "gpl-2.0+": "GPL-2.0-or-later",
    "gpl-2+": "GPL-2.0-or-later",
    "gpl-3+": "GPL-3.0-or-later",
    "gpl-3.0+": "GPL-3.0-or-later",
    "gplv3+": "GPL-3.0-or-later",
    "gnu gpl 3": "GPL-3.0-only",
    "gnu gplv3+": "GPL-3.0-or-later",
    "gnu general public license v3": "GPL-3.0-only",
    "gnu general public license v3.0": "GPL-3.0-only",
    "gnu general public license version 3": "GPL-3.0-only",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "gnu gplv3": "GPL-3.0-only",
    # LGPL variants
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "lgpl-2.1-or-later": "LGPL-2.1-or-later",
    "lgplv2.1": "LGPL-2.1-only",
    "lgpl-2.0": "LGPL-2.0-only",
    "lgpl-2.0-only": "LGPL-2.0-only",
    "lgpl-2.0-or-later": "LGPL-2.0-or-later",
    "lgplv2": "LGPL-2.0-only",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.0-only",
    "gnu lesser general public license version 2": "LGPL-2.0-only",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
    "lgpl 2.1": "LGPL-2.1-only",
    "lgpl v2.1": "LGPL-2.1-only",
    "lgpl-2.1+": "LGPL-2.1-or-later",
    "lgplv2+": "LGPL-2.0-or-later",
    "lgplv2.1+": "LGPL-2.1-or-later",
    "gnu lesser general public license v2.1 (lgplv2.1)": "LGPL-2.1-only",
    "gnu lesser general public license version 2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "lgpl-3.0-or-later": "LGPL-3.0-or-later",
    "lgpl-3.0-or-newer": "LGPL-3.0-or-later",
    "lgplv3": "LGPL-3.0-only",
    "lgpl v3": "LGPL-3.0-only",
    "lgplv3+": "LGPL-3.0-or-later",
    "lgpl v3+": "LGPL-3.0-or-later",
    "gnu lgpl v3": "LGPL-3.0-only",
    "gnu lgpl v3+": "LGPL-3.0-or-later",
    "gnu lesser general public license v3": "LGPL-3.0-only",
    "gnu lesser general public license v3.0": "LGPL-3.0-only",
    "gnu lesser general public license version 3": "LGPL-3.0-only",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    # AGPL
    "agpl-3.0": "AGPL-3.0-only",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agpl-3.0-or-later": "AGPL-3.0-or-later",
    "agpl-3.0+": "AGPL-3.0-or-later",  # SPDX `+` → -or-later, matching gpl-3.0+/lgpl-2.1+
    "agplv3": "AGPL-3.0-only",
    "agplv3+": "AGPL-3.0-or-later",
    "agpl v3": "AGPL-3.0-only",
    "agpl v3+": "AGPL-3.0-or-later",
    "gnu agpl v3": "AGPL-3.0-only",
    "gnu agpl v3+": "AGPL-3.0-or-later",
    "gnu agplv3": "AGPL-3.0-only",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "gnu affero general public license v3.0": "AGPL-3.0-only",
    "gnu affero general public license version 3": "AGPL-3.0-only",
    "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    # The spelled-out "GNU AFFERO GPL <ver>" form — sibling of the existing
    # "gnu affero gpl" / "...v3" entries, just with the version as a bare
    # trailing number. Used by some publishers of AGPL-licensed PyPI bindings.
    "gnu affero gpl 3.0": "AGPL-3.0-only",
    "gnu affero gpl 3": "AGPL-3.0-only",
    # Artifex's dual license, declared as free-form prose in the PyPI
    # ``license`` field. The AGPL arm is the one that constrains a permissive
    # consumer, so map the whole string to the structured dual expression —
    # otherwise the prose slips through as an unmatchable pseudo-identifier and
    # the copyleft arm never reaches the risk engine. Same idiom as the
    # CDDL/GPL "dual license consisting of…" entries above.
    "dual licensed - gnu affero gpl 3.0 or artifex commercial license": "AGPL-3.0-only OR Proprietary",
    "artifex commercial license": "Proprietary",
    # MPL
    "mpl-2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license v2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "mplv2.0": "MPL-2.0",
    "mpl v2.0": "MPL-2.0",
    "mpl v2": "MPL-2.0",
    "mplv2": "MPL-2.0",
    "mpl-1.0": "MPL-1.0",
    "mpl 1.0": "MPL-1.0",
    "mpl-1.1": "MPL-1.1",
    "mpl 1.1": "MPL-1.1",
    "mozilla public license 1.1": "MPL-1.1",
    # EPL
    "epl-1.0": "EPL-1.0",
    "epl-2.0": "EPL-2.0",
    "eclipse public license 1.0": "EPL-1.0",
    "eclipse public license v1.0": "EPL-1.0",
    "eclipse public license - v 1.0": "EPL-1.0",
    "eclipse public license 2.0": "EPL-2.0",
    "eclipse public license v2.0": "EPL-2.0",
    "eclipse public license - v 2.0": "EPL-2.0",
    # Eclipse Distribution License is BSD-3-Clause text (Eclipse Foundation
    # state this equivalence explicitly).
    "edl 1.0": "BSD-3-Clause",
    "edl-1.0": "BSD-3-Clause",
    "eclipse distribution license 1.0": "BSD-3-Clause",
    "eclipse distribution license v1.0": "BSD-3-Clause",
    "eclipse distribution license - v 1.0": "BSD-3-Clause",
    # Common Public License (predecessor to EPL, used by older JVM libraries).
    "cpl": "CPL-1.0",
    "cpl-1.0": "CPL-1.0",
    "cpl 1.0": "CPL-1.0",
    "common public license": "CPL-1.0",
    "common public license version 1.0": "CPL-1.0",
    "common public license - v 1.0": "CPL-1.0",
    "common public license v1.0": "CPL-1.0",
    # Apache Foundation publisher variants surfaced by the Java corpus.
    # The alias map already has "the apache software license, version 2.0";
    # these are the parallel "license without 'Software'" variants and the
    # abbreviation "ASF" used by some Apache projects.
    "the apache license, version 2.0": "Apache-2.0",
    "the apache license version 2.0": "Apache-2.0",
    # The ``The Apache Software License`` family — the leading ``The`` is
    # NOT covered by the bare ``apache software license`` entry above, and
    # without it the comma-decompose path tries to normalize ``"The Apache
    # Software License"`` standalone, which hits a proprietary-signal
    # regex and returns Proprietary (false positive).
    "the apache software license": "Apache-2.0",
    "the apache software license, version 2.0": "Apache-2.0",
    "the apache software license version 2.0": "Apache-2.0",
    "the apache software license, version 1.1": "Apache-1.1",
    "asf 2.0": "Apache-2.0",
    "asf license 2.0": "Apache-2.0",
    "apache software foundation 2.0": "Apache-2.0",
    # CDDL long-form variants (common across the JSR-specification API
    # artifacts). The long-form name's
    # parenthesized "(CDDL)" hint trips the comma-split heuristic
    # without an alias entry.
    "common development and distribution license (cddl) v1.0": "CDDL-1.0",
    "common development and distribution license (cddl) version 1.0": "CDDL-1.0",
    "common development and distribution license (cddl) 1.0": "CDDL-1.0",
    "common development and distribution license (cddl) 1.1": "CDDL-1.1",
    "common development and distribution license (cddl) v1.1": "CDDL-1.1",
    "common development and distribution license (cddl) version 1.1": "CDDL-1.1",
    # The GlassFish dual-license shorthand (CDDL + GPL-2.0-with-classpath-
    # exception) for javax.* APIs that Sun originally released under both.
    # Each of these strings is a name of that one dual license, whose terms
    # let the recipient take either license; none is a list of two.
    "cddl+gpl": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl+gpl license": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl + gpl": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl/gplv2+ce": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    # Sun/Oracle ``javax.*`` API canonical publisher string — used verbatim
    # across the JSR specification artifacts.
    # Without this entry the embedded ``+`` and free-form ``with classpath
    # exception`` clause trip every compound-decomposition branch and the
    # name falls through to UNKNOWN; the resolver then probes deps.dev,
    # which returns ``"non-standard"`` for these artifacts, and the result
    # gets classified as Proprietary — losing real CDDL+GPL+CPE signal.
    "cddl + gplv2 with classpath exception": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl + gpl2 with classpath exception": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl+gplv2 with classpath exception": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    "cddl + gpl with the classpath exception": "CDDL-1.0 OR GPL-2.0-with-classpath-exception",
    # GPL-2.0-with-classpath-exception abbreviations seen in JVM API POMs.
    "gpl2 w/ cpe": "GPL-2.0-with-classpath-exception",
    "gpl2 w/cpe": "GPL-2.0-with-classpath-exception",
    "gplv2+ce": "GPL-2.0-with-classpath-exception",
    "gpl-2.0+ce": "GPL-2.0-with-classpath-exception",
    "gpl-2.0 with classpath exception": "GPL-2.0-with-classpath-exception",
    "gpl 2.0 with classpath exception": "GPL-2.0-with-classpath-exception",
    "gpl with the classpath exception": "GPL-2.0-with-classpath-exception",
    # Some JVM API artifacts declare a dual license: EPL 2.0 (current) OR
    # GPL-2.0-with-classpath-exception (legacy). Some POMs write "AND"
    # but the legal intent is OR (either license suffices). We keep
    # the publisher's literal AND to match what the POM said; the risk
    # engine classifies GPL-with-classpath as weak copyleft (the
    # exception grants LGPL-style linking permission), so the AND form
    # still aggregates to weak copyleft rather than a strong-copyleft
    # violation.
    "epl 2.0 and gpl2 w/ cpe": "EPL-2.0 AND GPL-2.0-with-classpath-exception",
    "cddl 1.1 and gpl2 w/ cpe": "CDDL-1.1 AND GPL-2.0-with-classpath-exception",
    "cddl 1.0 and gpl2 w/ cpe": "CDDL-1.0 AND GPL-2.0-with-classpath-exception",
    # BSD variant phrasing
    "the bsd 2-clause license": "BSD-2-Clause",
    "the bsd 3-clause license": "BSD-3-Clause",
    # Some publishers ship an MIT-text license under a non-standard name
    # (the literal phrase below is the publisher's own wording, mapped
    # to canonical MIT here).
    "bouncy castle licence": "MIT",
    "bouncy castle license": "MIT",
    "the bouncy castle licence": "MIT",
    # ICU / Unicode — Unicode-DFS-2016 is the canonical SPDX ID.
    "unicode/icu license": "Unicode-DFS-2016",
    "icu license": "Unicode-DFS-2016",
    "unicode license": "Unicode-DFS-2016",
    # Apple's stock license text is proprietary commercial terms; map to
    # the Proprietary sentinel so the compat engine's short-circuit fires
    # (the LicenseRef-* fallthrough at the bottom of normalize_license
    # would route here too, but a direct alias is more explicit).
    "apple license": "Proprietary",
    # EPL variants that appear as split halves of compound POM strings
    # ("EPL 2.0 AND GPL2 w/ CPE"); decompose-and-normalize needs each
    # half to map independently.
    "epl 2.0": "EPL-2.0",
    "epl 1.0": "EPL-1.0",
    # Apache split-half variants surfaced by "Apache Software License -
    # Version 2.0 AND ..." compound POM strings.
    "apache software license - version 2.0": "Apache-2.0",
    "apache software license version 2.0": "Apache-2.0",
    # ``Eclipse Public License, Version 1.0`` (and v2.0) — with the literal
    # comma. Without these direct aliases the comma-decompose path would
    # split into ``Eclipse Public License`` (unknown) + ``Version 1.0``
    # (passes ``_looks_like_spdx``) and emit a nonsense compound.
    "eclipse public license, version 1.0": "EPL-1.0",
    "eclipse public license, version 2.0": "EPL-2.0",
    # Eclipse Public License split-half variants surfaced by some JVM POMs.
    "eclipse public license - version 1.0": "EPL-1.0",
    "eclipse public license - version 2.0": "EPL-2.0",
    # LGPL variants surfaced by various JVM analysis / dataset libraries.
    "gnu lesser general public license 2.1": "LGPL-2.1-only",
    "gnu lesser general public license, version 2.1": "LGPL-2.1-only",
    "gnu lesser general public license 3.0": "LGPL-3.0-only",
    "gnu lesser general public license, version 3.0": "LGPL-3.0-only",
    # CDDL split-half variants for compound POMs like "CDDL 1.1 AND GPL2 w/ CPE"
    "cddl 1.0": "CDDL-1.0",
    "cddl 1.1": "CDDL-1.1",
    "cddl-1.0": "CDDL-1.0",
    "cddl-1.1": "CDDL-1.1",
    "gnu lesser general public licence 2.1": "LGPL-2.1-only",
    # Mozilla variants
    "mozilla public license version 2.0": "MPL-2.0",
    "mozilla public license version 1.1": "MPL-1.1",
    # Universal Permissive License — used by some JVM / Java EE projects.
    "upl": "UPL-1.0",
    "upl-1.0": "UPL-1.0",
    "upl 1.0": "UPL-1.0",
    "universal permissive license, version 1.0": "UPL-1.0",
    "universal permissive license version 1.0": "UPL-1.0",
    "universal permissive license v1.0": "UPL-1.0",
    "the universal permissive license (upl)": "UPL-1.0",
    # "Go License" string used by some Go-to-Java ports — Go itself ships
    # under BSD-3-Clause, so map the bare phrase to BSD-3-Clause.
    "go license": "BSD-3-Clause",
    "the go license": "BSD-3-Clause",
    # Some JVM imaging-library POMs label a BSD-3-Clause
    # license with a "w/nuclear disclaimer" suffix the comma-decomposer
    # treats as a proprietary signal. The underlying license is BSD-3-Clause.
    "bsd 3-clause license w/nuclear disclaimer": "BSD-3-Clause",
    # Oracle/MySQL Universal FOSS Exception — proprietary-leaning umbrella
    # over a GPL-2.0 base. The exception modifies the licensee's
    # obligations but doesn't change the underlying license-family
    # classification; map to GPL-2.0-only so the risk engine routes it
    # correctly. (Compat with a permissive project is still a violation;
    # FOSS exception scope is documented separately and outside the
    # coarse-matrix.)
    "the gnu general public license, v2 with universal foss exception, v1.0": "GPL-2.0-only",
    # JCP / JSR specifications use these stock license texts. Treat as
    # proprietary since the spec licenses restrict implementation rights;
    # the Proprietary sentinel routes through the compat engine's
    # short-circuit (manual review required for spec-license terms).
    "spec evaluation license": "Proprietary",
    "spec implementation license": "Proprietary",
    "spec evaluation license and spec implementation license": "Proprietary",
    # SPDX list publishers spell BSD-3-Clause's full name with embedded
    # ``"New" or "Revised"`` — the lowercase "or" trips the compound
    # decomposer. Map the full publisher string directly.
    'bsd 3-clause "new" or "revised" license': "BSD-3-Clause",
    'bsd 3-clause "new" or "revised" license (bsd-3-clause)': "BSD-3-Clause",
    # Oracle Free Use Terms — proprietary commercial license used by some
    # vendor JDBC / JVM client libraries. Embedded "and" trips the
    # decomposer; map directly to the Proprietary sentinel so the compat
    # engine's short-circuit fires (manual review required for FUTC terms).
    "oracle free use terms and conditions (futc)": "Proprietary",
    "oracle free use terms and conditions": "Proprietary",
    # EUPL
    "eupl-1.2": "EUPL-1.2",
    "european union public license 1.2": "EUPL-1.2",
    # Public domain / Unlicense / CC0
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "public domain": "LicenseRef-Public-Domain",
    "public-domain": "LicenseRef-Public-Domain",  # hyphenated publisher variant
    "cc0": "CC0-1.0",
    "cc0-1.0": "CC0-1.0",
    "cc0 1.0": "CC0-1.0",
    "cc0 1.0 universal": "CC0-1.0",
    # PSF / Python
    "psf": "PSF-2.0",
    "psf2": "PSF-2.0",
    "psfl": "PSF-2.0",
    "psf-2.0": "PSF-2.0",
    "psf 2.0": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "python software foundation license version 2": "PSF-2.0",
    "python software foundation license, version 2": "PSF-2.0",
    "python-2.0": "Python-2.0",
    "python-2.0.1": "Python-2.0.1",
    "psf license": "PSF-2.0",
    # Artistic
    "artistic-2.0": "Artistic-2.0",
    "artistic license 2.0": "Artistic-2.0",
    # 0BSD
    "0bsd": "0BSD",
    # BSL (Boost)
    "bsl-1.0": "BSL-1.0",
    "boost": "BSL-1.0",
    "boost software license": "BSL-1.0",
    "boost software license 1.0": "BSL-1.0",
    # Zlib
    "zlib": "Zlib",
    "zlib license": "Zlib",
    # WTFPL
    "wtfpl": "WTFPL",
    # LaTeX Project Public License — GUST Font License (GFL) is built on
    # LPPL-1.3c with additional font-specific addenda; treat as LPPL-1.3c for
    # risk purposes (OSI-approved permissive).
    "gust font license (gfl)": "LPPL-1.3c",
    "gust font license": "LPPL-1.3c",
    "lppl-1.3c": "LPPL-1.3c",
    # NCSA — University of Illinois/NCSA Open Source License. OSI permissive.
    "ncsa": "NCSA",
    "university of illinois/ncsa open source license": "NCSA",
    # Zope Public License (OSI-approved permissive)
    "zpl-1.1": "ZPL-1.1",
    "zpl 1.1": "ZPL-1.1",
    "zpl-2.0": "ZPL-2.0",
    "zpl 2.0": "ZPL-2.0",
    "zpl-2.1": "ZPL-2.1",
    "zpl 2.1": "ZPL-2.1",
    # Proprietary / no license
    "proprietary": "Proprietary",
    # npm convention: "UNLICENSED" means "private package, not for redistribution".
    # Semantically Proprietary; treat as such so private workspace packages
    # don't generate UNKNOWN noise in reports.
    "unlicensed": "Proprietary",
    # Cargo convention: when a publisher means "see source tree for license
    # details" without committing to an SPDX ID. Routing to Proprietary
    # triggers manual review via the dep-side override.
    "non-standard": "Proprietary",
    "custom": "Proprietary",
    # Source-available SPDX IDs — canonicalize English/abbreviated forms to
    # the SPDX identifier so the SPDX ID flows through the pipeline and shows
    # up in reports. `risk.py` overrides classify them as UNKNOWN, which
    # routes them through the compatibility matrix to manual review.
    "elastic license 2.0": "Elastic-2.0",
    "elv2": "Elastic-2.0",
    "business source license 1.1": "BUSL-1.1",
    "server side public license": "SSPL-1.0",
    "sspl": "SSPL-1.0",
    # Names in common use, as one wording each: `_name_key` covers the others.
    "2-clause bsd": "BSD-2-Clause",
    "2-clause bsdl": "BSD-2-Clause",
    "blue oak model license": "BlueOak-1.0.0",
    "bsd 2-clause simplified": "BSD-2-Clause",
    "bsd 3-clause clear": "BSD-3-Clause-Clear",
    "bsd 3-clause new": "BSD-3-Clause",
    "bsd 4-clause original or old": "BSD-4-Clause",
    "bsd license (2-clause)": "BSD-2-Clause",
    "bsd new": "BSD-3-Clause",
    "bsd (new)": "BSD-3-Clause",
    "bsd (revised)": "BSD-3-Clause",
    "bsd (simplified)": "BSD-2-Clause",
    "bsd 2-clause freebsd license": "BSD-2-Clause",
    "bsd v3": "BSD-3-Clause",
    "modified bsd 3-clause": "BSD-3-Clause",
    "new bsd 3-clause": "BSD-3-Clause",
    "revised bsd 3-clause": "BSD-3-Clause",
    "simplified bsd 2-clause": "BSD-2-Clause",
    "bsd zero clause": "0BSD",
    "zero-clause bsd": "0BSD",
    "cc0 1.0 universal public domain dedication": "CC0-1.0",
    "cecill-b free software license agreement": "CECILL-B",
    "cecill-c free software license agreement": "CECILL-C",
    "cmu license": "MIT-CMU",
    "creative commons attribution 3.0 unported": "CC-BY-3.0",
    "creative commons attribution 4.0 international": "CC-BY-4.0",
    "creative commons attribution share alike 3.0 unported": "CC-BY-SA-3.0",
    "creative commons attribution share alike 4.0 international": "CC-BY-SA-4.0",
    "creative commons attribution-sharealike 3.0 unported": "CC-BY-SA-3.0",
    "creative commons attribution-sharealike 4.0 international": "CC-BY-SA-4.0",
    "creative commons cc0": "CC0-1.0",
    "creative commons zero": "CC0-1.0",
    "creative commons zero v1.0 universal": "CC0-1.0",
    "public domain, per creative commons cc0": "CC0-1.0",
    "do what the f*ck you want to public license": "WTFPL",
    "do what the fuck you want to public license": "WTFPL",
    # The Eclipse Distribution License has one version.
    "eclipse distribution license": "BSD-3-Clause",
    "gnu general public license v2.0 with classpath exception": "GPL-2.0-with-classpath-exception",
    "gnu general public license v2.0 only, with classpath exception": "GPL-2.0-with-classpath-exception",
    # The exception only adds permissions to the license it is named beside.
    "gnu general public license, v2 with foss exception": "GPL-2.0-only",
    "historical permission notice and disclaimer": "HPND",
    "standard pil license": "HPND",
    "json license": "JSON",
    "microsoft public license": "MS-PL",
    "microsoft reciprocal license": "MS-RL",
    # The X11 license of the X Consortium is what is known as the MIT license.
    "mit x11": "MIT",
    "mit (x11)": "MIT",
    # The version is in the name, the parentheses hold the bare abbreviation.
    "mozilla public license 1.0 (mpl)": "MPL-1.0",
    "openssl license": "OpenSSL",
    "postgresql license": "PostgreSQL",
    "ruby license": "Ruby",
    "sleepycat license": "Sleepycat",
    "universal permissive license": "UPL-1.0",
    "vim license": "Vim",
    "w3c license": "W3C",
    "w3c software license": "W3C",
    "w3c software notice and license": "W3C",
    "x11 license": "X11",
    "zlib/libpng license": "Zlib",
    # Placeholders (`_PLACEHOLDERS`)
    "": "UNKNOWN",
    "dual license": "UNKNOWN",
    "dual licensed": "UNKNOWN",
    "dual-license": "UNKNOWN",
    "dual-licensed": "UNKNOWN",
    "free software": "UNKNOWN",
    "license file": "UNKNOWN",
    "multiple licenses": "UNKNOWN",
    "n.a.": "UNKNOWN",
    "n/a": "UNKNOWN",
    "none": "UNKNOWN",
    "not applicable": "UNKNOWN",
    "not specified": "UNKNOWN",
    "null": "UNKNOWN",
    "open source": "UNKNOWN",
    "open source license": "UNKNOWN",
    "osi approved": "UNKNOWN",
    "osi approved license": "UNKNOWN",
    "other": "UNKNOWN",
    "see license file": "UNKNOWN",
    "see the license file": "UNKNOWN",
    "tbd": "UNKNOWN",
    "todo": "UNKNOWN",
    "undefined": "UNKNOWN",
    "unknown": "UNKNOWN",
    "unspecified": "UNKNOWN",
    # Bare "License" / "LICENSE" — publisher gestured at the bundled license
    # file rather than declaring an SPDX identifier. Treated the same as
    # ``LICENSE.txt`` / ``SEE LICENSE IN ...``: route to Proprietary for
    # manual review (the bundled file might be permissive, but a metadata-only
    # scanner can't tell, and elevating to scrutiny is the safe direction).
    "license": "Proprietary",
    "licence": "Proprietary",
    "license :: osi approved": "UNKNOWN",
}

# What stands before the license name in a trove classifier.
_CLASSIFIER_PREFIX_RE = re.compile(r"^(?:License :: )?(?:OSI Approved :: )?", re.IGNORECASE)

# PyPI trove classifier to SPDX mapping. A classifier that is not here is
# looked up by the license name it ends in.
_CLASSIFIER_MAP: dict[str, str] = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
    "License :: OSI Approved :: GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)": "GPL-3.0-or-later",
    "License :: OSI Approved :: GNU Lesser General Public License v2 (LGPLv2)": "LGPL-2.0-only",
    "License :: OSI Approved :: GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.0-or-later",
    "License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "License :: OSI Approved :: GNU Lesser General Public License v3 or later (LGPLv3+)": "LGPL-3.0-or-later",
    "License :: OSI Approved :: GNU Affero General Public License v3": "AGPL-3.0-only",
    "License :: OSI Approved :: GNU Affero General Public License v3 or later (AGPLv3+)": "AGPL-3.0-or-later",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: Eclipse Public License 2.0 (EPL-2.0)": "EPL-2.0",
    "License :: OSI Approved :: Eclipse Public License 1.0 (EPL-1.0)": "EPL-1.0",
    "License :: OSI Approved :: The Unlicense (Unlicense)": "Unlicense",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: zlib/libpng License": "Zlib",
    "License :: OSI Approved :: University of Illinois/NCSA Open Source License": "NCSA",
    "License :: CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
    "License :: Public Domain": "LicenseRef-Public-Domain",
    # The publisher's own statement that the terms are not an open-source
    # license; routed to manual review like any proprietary declaration.
    "License :: Other/Proprietary License": "Proprietary",
}


# Canonical license URLs published by major projects → SPDX identifier.
# Used by both :func:`spdx_from_license_url` (the direct helper consumed
# by Maven POM ``<license><url>`` reads) and the URL-detection branch of
# :func:`normalize_license` (when a project-license detector returns a
# URL — common for Python ``setup.py`` / ``pyproject.toml`` that put
# ``license="https://www.apache.org/licenses/LICENSE-2.0"``).
#
# Each row is ``<host>/<path>``. The host must equal the URL's hostname or
# be a dot-suffix of it (``www.`` and other subdomains of the license
# steward), and the path, without the ending that names its format or language
# (``_PAGE_SUFFIX_RE``), must end there or go on with ``/`` — so a different
# document that merely starts the same way (``…/LICENSE-2.0-with-…``) is not
# recognized. A host-only row matches every path on that host. First match
# wins; matching is case-insensitive. The OSI's pages are named after the
# license and need no rows (``_osi_page_license``).
_LICENSE_URL_PREFIXES: tuple[tuple[str, str], ...] = (
    # Apache Foundation
    ("apache.org/licenses/license-2.0", "Apache-2.0"),
    ("apache.org/licenses/license-1.1", "Apache-1.1"),
    ("apache.org/licenses/license-1.0", "Apache-1.0"),
    # GNU family. A license page names a version, not an upgrade clause, so
    # each maps to the ``-only`` ID — the same reading SPDX gives the
    # deprecated bare ID (``GPL-3.0``).
    ("gnu.org/licenses/lgpl-3.0", "LGPL-3.0-only"),
    ("gnu.org/licenses/lgpl-2.1", "LGPL-2.1-only"),
    ("gnu.org/licenses/lgpl-2.0", "LGPL-2.0-only"),
    ("gnu.org/licenses/gpl-3.0", "GPL-3.0-only"),
    ("gnu.org/licenses/gpl-2.0", "GPL-2.0-only"),
    ("gnu.org/licenses/gpl-1.0", "GPL-1.0-only"),
    ("gnu.org/licenses/agpl-3.0", "AGPL-3.0-only"),
    ("gnu.org/licenses/fdl-1.3", "GFDL-1.3-only"),
    ("gnu.org/licenses/fdl-1.2", "GFDL-1.2-only"),
    ("gnu.org/licenses/fdl-1.1", "GFDL-1.1-only"),
    # Eclipse Foundation
    ("eclipse.org/legal/epl-v20", "EPL-2.0"),
    ("eclipse.org/legal/epl-2.0", "EPL-2.0"),
    ("eclipse.org/legal/epl-v10", "EPL-1.0"),
    ("eclipse.org/legal/epl-1.0", "EPL-1.0"),
    ("eclipse.org/org/documents/epl-2.0", "EPL-2.0"),
    ("eclipse.org/org/documents/epl-v10", "EPL-1.0"),
    ("eclipse.org/org/documents/edl-v10", "BSD-3-Clause"),
    ("eclipse.org/org/documents/edl-1.0", "BSD-3-Clause"),
    # Mozilla
    ("mozilla.org/mpl/2.0", "MPL-2.0"),
    ("mozilla.org/mpl/1.1", "MPL-1.1"),
    ("mozilla.org/mpl/1.0", "MPL-1.0"),
    ("mozilla.org/mpl/mpl-2.0", "MPL-2.0"),
    ("mozilla.org/mpl/mpl-1.1", "MPL-1.1"),
    ("mozilla.org/mpl/mpl-1.0", "MPL-1.0"),
    # GlassFish / Java legacy
    ("glassfish.dev.java.net/public/cddlv1.0", "CDDL-1.0"),
    ("glassfish.java.net/public/cddl-gplv2-ce", "GPL-2.0-with-classpath-exception"),
    ("oracle.com/technetwork/java/javase/terms/license", "Oracle-BCL"),
    # JSON.org (unique restrictive license)
    ("json.org/license", "JSON"),
    # Creative Commons
    ("creativecommons.org/publicdomain/zero/1.0", "CC0-1.0"),
    ("creativecommons.org/licenses/by/4.0", "CC-BY-4.0"),
    ("creativecommons.org/licenses/by-sa/4.0", "CC-BY-SA-4.0"),
    ("creativecommons.org/licenses/by/3.0", "CC-BY-3.0"),
    ("creativecommons.org/licenses/by-sa/3.0", "CC-BY-SA-3.0"),
    # Unlicense + public-domain markers
    ("unlicense.org", "Unlicense"),
    # WTFPL
    ("wtfpl.net", "WTFPL"),
    # MIT-text license under a vendor-specific name (URL on a publisher
    # site that hosts MIT-equivalent terms).
    ("bouncycastle.org/licence", "MIT"),
    # Public-domain / aopalliance-style URLs. Emit the internal permissive
    # sentinel directly: a bare "Public-Domain" matches neither the risk
    # overrides nor any family pattern and would route a known
    # public-domain artifact to manual review.
    ("aopalliance.sourceforge.net/license", "LicenseRef-Public-Domain"),
)

# Pages that show whatever version of a license is the current one. Their
# address names the family and states no version, so it stands for the family
# alone. Matched as the whole path.
_UNVERSIONED_LICENSE_URLS: dict[str, str] = {
    "gnu.org/copyleft/gpl": "GPL",
    "gnu.org/copyleft/lesser": "LGPL",
    "gnu.org/licenses/agpl": "AGPL",
    "gnu.org/licenses/fdl": "GFDL",
    "gnu.org/licenses/gpl": "GPL",
    "gnu.org/licenses/lgpl": "LGPL",
    "mozilla.org/mpl": "MPL",
}

# What the address of one license page ends in for each format and language it
# is published in: ``gpl-3.0.html``, ``gpl-3.0.en.html``,
# ``gpl-3.0-standalone.html``, ``LICENSE-2.0.txt``.
_PAGE_SUFFIX_RE = re.compile(
    r"(?:-standalone)?(?:(?:\.[a-z]{2}(?:-[a-z]{2})?)?\.(?:html?|txt|md|php|json|xml))?$",
    re.IGNORECASE,
)
# The directories the GNU project and Mozilla keep a license page in beside
# its short address: ``/licenses/old-licenses/gpl-2.0.html``,
# ``/en-US/MPL/1.1/``, ``/media/MPL/1.1/``.
_PAGE_DIRECTORY_RE = re.compile(
    r"(?<=^/licenses/)old-licenses/|^/(?:[a-z]{2,3}(?:-[a-z]{2,4})?|media)(?=/mpl(?:/|$))"
)

# Addresses of the OSI's older pages that neither are an SPDX ID nor hold a
# name the license is known by.
_OSI_PAGES: dict[str, str] = {
    "bsd-license": "BSD-2-Clause",
    "eclipse-1.0": "EPL-1.0",
    "ibmpl": "IPL-1.0",
    "mozilla1.0": "MPL-1.0",
    "mozilla1.1": "MPL-1.1",
    "uoi-ncsa": "NCSA",
}

# Deprecated SPDX IDs that keep a page under ``spdx.org/licenses/`` but are
# absent from the bundled list (current IDs only). Recognized so an
# ``spdx.org`` URL and the steward's own URL for one license agree; each is
# returned in its current spelling (see :func:`canonical_license_id`). All
# copyleft: recognizing them can only add scrutiny.
_DEPRECATED_SPDX_URL_IDS: frozenset[str] = frozenset(
    {
        "AGPL-3.0",
        "GPL-1.0",
        "GPL-2.0",
        "GPL-2.0-with-classpath-exception",
        "GPL-3.0",
        "LGPL-2.0",
        "LGPL-2.1",
        "LGPL-3.0",
    }
)


def canonical_license_id(license_id: str) -> str:
    """Current SPDX spelling of a deprecated GNU-family license ID.

    SPDX replaced the bare ``GPL-2.0`` (that version only) and the ``+``
    suffix (that version or any later one) with the explicit
    ``GPL-2.0-only`` / ``GPL-2.0-or-later``. The pair-level conflict rules
    key on the explicit IDs, so a deprecated spelling has to be rewritten
    before it reaches them — and ``+`` has to become ``-or-later``, never
    ``-only``.

    The rewrite is applied only when it lands on a listed SPDX ID. Anything
    else is returned unchanged: a current ID, a ``WITH`` leaf, the
    ``GPL-2.0-with-classpath-exception`` compound ID, a ``+`` on a license
    with no ``-or-later`` ID (``MPL-2.0+``), a sentinel.
    """
    suffix = "-or-later" if license_id.endswith("+") else "-only"
    current = license_id.rstrip("+") + suffix
    return current if current in KNOWN_SPDX_IDS else license_id


# Every listed SPDX license ID by its lowercase form: SPDX matches license IDs
# without regard to case. The current ones, the deprecated ones, and the bare
# form of each ``-only`` ID.
_LISTED_IDS_BY_LOWERCASE: dict[str, str] = {
    license_id.lower(): license_id
    for license_id in (
        *KNOWN_SPDX_IDS,
        *DEPRECATED_SPDX_IDS,
        *(license_id.removesuffix("-only") for license_id in KNOWN_SPDX_IDS),
    )
}

# The same IDs the way the OSI writes them in the address of a page
# (``/license/gpl-2-0``): the dots are hyphens.
_LISTED_IDS_BY_SLUG: dict[str, str] = {
    key.replace(".", "-"): license_id for key, license_id in _LISTED_IDS_BY_LOWERCASE.items()
}

# The name of a license family and a version, the way package metadata writes
# them next to each other: ``GPL-3``, ``GPL-v3``, ``EPL v1``, ``LGPL version
# 2.1``, ``GNU AGPL 3``, ``GNU General Public License v. 2``. ``name`` holds no
# digit, so it ends where the version starts.
_FAMILY_AND_VERSION_RE = re.compile(
    r"^(?P<name>[a-z][a-z\s._-]*)(?P<version>\d+(?:\.\d+)*)"
    r"(?P<suffix>\+|[ -]only|-or-later)?$",
    re.IGNORECASE,
)
_NAME_SEPARATORS = " \t\r\n._-"
# The abbreviation each license family is listed under, by the family's name.
_FAMILY_ABBREVIATIONS: dict[str, str] = {
    "academic free license": "afl",
    "affero general public license": "agpl",
    "affero gpl": "agpl",
    "apache license": "apache",
    "apache public license": "apache",
    "apache software license": "apache",
    "artistic license": "artistic",
    "blue oak model license": "blueoak",
    "cc by": "cc-by",
    "cc by-sa": "cc-by-sa",
    "cea cnrs inria logiciel libre license": "cecill",
    "cecill free software license agreement": "cecill",
    "common development and distribution license": "cddl",
    "common public license": "cpl",
    "creative commons attribution": "cc-by",
    "creative commons attribution-sharealike": "cc-by-sa",
    "eclipse public license": "epl",
    "educational community license": "ecl",
    "elastic license": "elastic",
    "european union public license": "eupl",
    "fdl": "gfdl",
    "free documentation license": "gfdl",
    "general public library": "gpl",  # typo for "License", seen in POMs
    "general public license": "gpl",
    "gnu public license": "gpl",
    "lesser general public license": "lgpl",
    "lesser gpl": "lgpl",
    "lesser public license": "lgpl",
    "library general public license": "lgpl",
    "library or lesser general public license": "lgpl",
    "lucent public license": "lpl",
    "mozilla public license": "mpl",
    "mulan permissive software license": "mulanpsl",
    "open software license": "osl",
    "python software foundation license": "psf",
    "server side public license": "sspl",
    "sil ofl": "ofl",
    "sil open font license": "ofl",
    "unicode license": "unicode",
    "zope public license": "zpl",
}

# The wordings in which one license name is written, each with the one that
# stands for all of them in the alias table. None drops a word that could be a
# condition. ``2`` and ``2.0`` stay apart: ``BSD License 2`` is the 2-clause
# license, ``BSD License 2.0`` the revised one of three clauses.
_NAME_WORDINGS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'"'), ""),
    (re.compile(r"^the\s+"), ""),
    (re.compile(r"\blicen[cs]es?\b"), "license"),
    (re.compile(r"\btwo(?=[\s-]clause\b)"), "2"),
    (re.compile(r"\bthree(?=[\s-]clause\b)"), "3"),
    (re.compile(r"\bfour(?=[\s-]clause\b)"), "4"),
    # ``Apache License (Version 2.0)``, ``Modified BSD (3-clause)``
    (
        re.compile(
            r"\((?:(?:version|ver|v)[\s.]*(?=\d))?(\d+(?:\.\d+)+\+?|(?<!\()\d+\+?|\d[\s-]clause)\)"
        ),
        r"\1",
    ),
    # ``, Version 1.0`` (the comma is `_VERSION_COMMA_RE`), ``- v 1.0``,
    # ``v. 1.0``, ``1.0``
    (re.compile(r"(?<![\s._-])[\s._-]*(?:version|ver|v)[\s._-]*(?=\d)"), " v"),
    (re.compile(r"\s(?=\d+\.\d)"), " v"),
    # ``BSD-3-Clause``, ``BSD 3 Clause``
    (re.compile(r"(?<![\s-])[\s-]*\b(\d|zero)[\s-]clause\b"), r" \1-clause"),
    (
        re.compile(r",?\s(?:with|w/)\s?(?:the\s)?(?:gnu\s)?classpath[\s-]exception\b"),
        " with classpath exception",
    ),
)
# A name that ends in the word license, as in ``GPL-3.0 license``,
# ``MIT-License`` and ``MIT Licensed``.
_LICENSE_WORD_RE = re.compile(r"(?<![\s-])[\s-]+licen[cs]e[ds]?$", re.IGNORECASE)
# A name with a URL behind it, and the pages of the stewards that list their
# licenses and state none.
_NAME_BESIDE_URL_RE = re.compile(
    r"^(?P<name>[^\s:]+(?: [^\s:]+)*?)[,(:-]* \(?(?P<url>https?://[^\s()]+)\)?$", re.IGNORECASE
)
_LICENSE_INDEX_RE = re.compile(
    r"^https?://(?:www\.)?(?:apache|gnu|opensource)\.org/licenses/?$", re.IGNORECASE
)
# A name with one parenthesized part, as in ``Mozilla Public License 1.1 (MPL
# 1.1)`` and ``GNU General Public License (GPL), Version 2``.
_NAME_IN_PARENS_RE = re.compile(r"^(?P<name>[^()]+)\((?P<short>[^()]+)\)(?P<rest>[^()]*)$")


def _listed_license_id(text: str) -> str:
    """The listed SPDX ID ``text`` spells in any case, as its current ID, or ``""``."""
    listed = _LISTED_IDS_BY_LOWERCASE.get(text.rstrip("+").lower(), "")
    return canonical_license_id(listed + "+" * text.endswith("+")) if listed else ""


def is_listed_license(license_id: str) -> bool:
    """True for a listed SPDX license ID, deprecated or with ``+`` included.

    The public-domain sentinel counts as one. A copyleft family pattern gives
    a risk class to an ID that is not listed (``GPL-4.0``, ``GPL-Custom``).
    That class can make it a violation, but never a license the project can
    take: the pair-level rules key on listed IDs, so none of them was checked.
    """
    return license_id == "LicenseRef-Public-Domain" or bool(_listed_license_id(license_id))


def _family_abbreviation(name: str) -> str:
    """The lowercase abbreviation a license family is listed under, by any name of it."""
    name = _name_key(name)
    for spelling in (
        name,
        name.removeprefix("gnu").strip(_NAME_SEPARATORS),
        # ``GPL license``, ``PSF License``
        name.removeprefix("gnu").removesuffix(" license").strip(_NAME_SEPARATORS),
    ):
        family = _FAMILY_ABBREVIATIONS.get(spelling, spelling)
        if family in _PUBLISHED_VERSIONS:
            return family
    return name


def _family_named(name: str) -> str:
    """The abbreviation of the license family ``name`` is the bare name of, or ``""``.

    ``GPL``, ``Eclipse Public License``, ``Eclipse Public License (EPL)``. A
    name that says anything more, a version included, is not one.
    """
    match = _NAME_IN_PARENS_RE.match(name)
    names = [match["name"], match["short"]] if match and not match["rest"].strip() else [name]
    families = {_family_abbreviation(each) for each in names}
    family = families.pop()
    return family if not families and family in _PUBLISHED_VERSIONS else ""


def _family_of_version(license_id: str) -> str:
    """The abbreviation of the license family ``license_id`` is a version of, or ``""``."""
    base = license_id.lower().rstrip("+").removesuffix("-only").removesuffix("-or-later")
    family, _, version = base.rpartition("-")
    return family if version in _PUBLISHED_VERSIONS.get(family, ()) else ""


def is_family_without_version(license_id: str) -> bool:
    """True for the ID that stands for a license family whose version is not stated.

    ``GPL``, ``MPL``. Not a listed SPDX ID: the versions of a family have
    different terms, so it is judged at each of :func:`licenses_of_family`.
    """
    return license_id in _FAMILY_LICENSES


def licenses_of_family(license_id: str) -> list[str]:
    """The licenses a family without a version can be, empty for any other license.

    Every version SPDX lists, a GNU one both as ``-only`` and as ``-or-later``.
    """
    return _FAMILY_LICENSES.get(license_id, [])


def versions_stated_beside(name: str, others: Iterable[str]) -> list[str]:
    """The entries of ``others`` that state the version ``name`` leaves open.

    ``name`` is a declared license, and ``others`` what a second structured
    source beside it holds: a license URL's ID, trove classifiers. Empty
    unless ``name`` is the bare name of a license family. This is the one
    rule that completes such a name; no version is ever assumed.
    """
    family = _family_declared(name)
    return [
        other
        for other in others
        if family and _family_of_version(normalize_license(other)) == family
    ]


def _family_declared(name: str) -> str:
    """The license family the declared license ``name`` is the bare name of, or ``""``."""
    if len(name) > _MAX_LICENSE_LENGTH:
        return ""
    return _family_named(_plain_name(_CLASSIFIER_PREFIX_RE.sub("", name.strip())))


def _published_versions() -> dict[str, list[str]]:
    """The versions SPDX lists of each license family, lowest first, by abbreviation."""
    versions: dict[str, list[str]] = {}
    for license_id in KNOWN_SPDX_IDS:
        family, _, version = license_id.lower().removesuffix("-only").rpartition("-")
        if re.fullmatch(r"\d+(?:\.\d+)*", version):
            versions.setdefault(family, []).append(version)
    return {family: sorted(listed, key=_version_key) for family, listed in versions.items()}


def _version_key(version: str) -> tuple[int, ...]:
    """``version`` as numbers to compare; ``2`` and ``2.0`` are the same version."""
    numbers = [int(number) for number in version.split(".")]
    while numbers and not numbers[-1]:
        numbers.pop()
    return tuple(numbers)


_PUBLISHED_VERSIONS = _published_versions()

# What a family with several versions is reported as when none is stated: its
# abbreviation, in the case of its SPDX IDs.
_UNVERSIONED_FAMILY_IDS: dict[str, str] = {
    family: license_id[: len(family)]
    for license_id in KNOWN_SPDX_IDS
    for family in _FAMILY_ABBREVIATIONS.values()
    if license_id.lower().startswith(f"{family}-") and len(_PUBLISHED_VERSIONS[family]) > 1
}

# The listed licenses of each such family, by that abbreviation.
_FAMILY_LICENSES: dict[str, list[str]] = {
    family_id: [
        license_id
        for license_id in sorted(KNOWN_SPDX_IDS)
        if _family_of_version(license_id) == family
        and canonical_license_id(license_id) == license_id
    ]
    for family, family_id in _UNVERSIONED_FAMILY_IDS.items()
}


def _family_with_version(key: str) -> str:
    """The listed SPDX ID a license family's name with a version stands for, or ``""``.

    ``key`` is a :func:`_name_key`. ``GPL-3`` is ``GPL-3.0-only``, ``CDDL-1``
    ``CDDL-1.0`` and ``GNU General Public License v. 2`` ``GPL-2.0-only``.
    Accepted only when the result is a listed ID, so no version is made up:
    ``GPL-4`` and ``MPL-3`` stand for nothing.
    """
    match = _FAMILY_AND_VERSION_RE.match(key)
    if not match:
        return ""
    family = match["name"].rstrip(_NAME_SEPARATORS).removesuffix(" v")
    version = match["version"]
    if "." not in version:
        version += ".0"
    suffix = (match["suffix"] or "").replace(" ", "-")
    return _listed_license_id(f"{_family_abbreviation(family)}-{version}{suffix}")


def _join_version(text: str) -> str:
    """``text`` with each version written as one with its license name.

    Without the comma between the two, and with a later-version clause as the
    ``+`` of an SPDX ID. A ``;`` separates licenses as a comma does.
    """
    text = _LATER_VERSION_RE.sub("+", text.replace(";", ","))
    text = _MINIMUM_VERSION_RE.sub(r" \g<version>+", text)
    return _VERSION_COMMA_RE.sub(" ", text)


def _name_key(name: str) -> str:
    """``name`` in the one wording that stands for all of its wordings (`_NAME_WORDINGS`)."""
    key = _join_version(" ".join(name.lower().split()))
    for wording, replacement in _NAME_WORDINGS:
        key = wording.sub(replacement, key)
    return key.strip()


_LICENSES_BY_NAME_KEY: dict[str, str] = {
    _name_key(alias): license_id for alias, license_id in _NORMALIZATION_MAP.items()
}

# Values that say nothing about the license, neither a name nor a condition,
# so a second source answers in their place (`declares_unlisted_license`).
_PLACEHOLDERS: frozenset[str] = frozenset(
    {"custom", "non-standard"}
    | {key for key, license_id in _LICENSES_BY_NAME_KEY.items() if license_id == "UNKNOWN"}
)

# A pointer to a file that is named as a license file is, in the words it is
# written in: ``see LICENSE``, ``refer to the LICENSE.md file for details``.
_LICENSE_FILE = (
    r"['\"`<]?(?:licen[cs]es?|copying|readme)"
    r"(?:\.(?:adoc|html?|lesser|markdown|md|pdf|rst|txt))?['\"`>]?"
)
_FILE_POINTER = (
    r"(?:please )?(?:see|refer to|read|check) (?:licen[cs]e in )?(?:the )?"
    r"(?:(?:accompanying|attached|bundled|enclosed|included) )?(?:file )?"
    rf"{_LICENSE_FILE}(?: file)?"
    r"(?: for (?:the )?(?:(?:complete|full|further|more) )?(?:licen[cs]e )?"
    r"(?:details?|info|information|terms|text))?"
)
_FILE_POINTER_RE = re.compile(
    rf"(?:{_FILE_POINTER}|\{{? ?file ?[:=]? ?{_LICENSE_FILE} ?\}}?|{_LICENSE_FILE} file)\.?",
    re.IGNORECASE,
)
_MONTH = (
    r"(?:january|february|march|april|may|june|july|august|september|october|november|december)"
)
# What package metadata writes around a license name that states nothing about
# the license. Each is a fixed phrase at one end of the value, or in one place
# of it, that goes with any license; words of any other kind stay, and the
# value then names no license.
_NEUTRAL_WORDINGS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        # ``This software is licensed under the terms of the``
        r"^(?:(?:this|the) \w+ is )?(?:distributed|licen[cs]ed|provided|released) under "
        r"(?:(?:the )?terms of )?(?=\S)",
        r"^licen[cs]e ?: ?(?=[^\s:])",
        r"^(?:open[ -]source|osi[ -]approved)(?: ?(?:::|[:,-]) ?| )(?=\S)",
        # ``MIT Open Source License``
        r" open[ -]source(?= licen[cs]e\b)",
        # ``MIT (see LICENSE)``, ``Apache 2.0 - see LICENSE for details``
        rf"(?<!\band)(?<!\bor)(?<!\bwith)(?<!^please)(?<![ ,:(-])[ ,:(-]+{_FILE_POINTER}\)?$",
        # ``Apache License, Version 2.0 (the "License")``
        r" \((?:the )?[\"“]licen[cs]e[\"”]\)$",
        # ``GNU General Public License Version 3, 29 June 2007``: the date in
        # the license's own heading
        rf"(?<=\d),? \(?(?:\d{{1,2}} )?{_MONTH} \d{{4}}\)?$",
        r"(?<!\.)\.+$",
    )
)


def _plain_name(text: str) -> str:
    """``text`` without the wording around a license name that states nothing.

    See ``_NEUTRAL_WORDINGS``. A copyright notice behind the name goes too.
    """
    text = " ".join(text.split())
    before = ""
    while text != before:
        before = text
        for wording in _NEUTRAL_WORDINGS:
            text = wording.sub("", text)
        notice = _NOTICE_MARK_RE.search(text)
        if notice and notice.start() and _is_copyright_notice(text[notice.start() :]):
            text = text[: notice.start()].rstrip(" ,.;-")
    return text


# The mark a copyright notice starts with.
_NOTICE_MARK_RE = re.compile(r"(?:\bcopyright\b|©|\(c\))", re.IGNORECASE)
_RIGHTS_RESERVED_RE = re.compile(r"\ball rights reserved\b", re.IGNORECASE)
# What a notice holds beside the name of the holder: marks, years, ``by``.
_NOTICE_FILLER_RE = re.compile(
    r"\bcopyright\b|©|\(c\)|\b(?:19|20)\d\d\b|\bpresent\b|\bby\b|<[^<>\s]*>", re.IGNORECASE
)
# The words of a holder that are not written with a capital letter.
_HOLDER_WORDS = frozenset(
    {"al", "and", "authors", "contributors", "de", "der", "et", "of", "team", "the", "van", "von"}
)
# Words that make a line a statement about the license, not only a notice.
_TERM_WORD_RE = re.compile(
    r"\b(?:commercial|confidential|free|gpl|licen[cs]\w*|mit|no|non|not|only|permi\w+|"
    r"prohibited|proprietary|public|restricted|terms|under|use|without)\b",
    re.IGNORECASE,
)


def _is_copyright_notice(line: str) -> bool:
    """True when ``line`` is a copyright notice and names no license.

    ``(c) 2020 Example Inc.``, ``Copyright 2019-2024 Jane Doe. All rights
    reserved.`` and ``All rights reserved`` alone. Nothing but the marks, the
    years and a holder's name may stand in it.
    """
    holder, reserved = _RIGHTS_RESERVED_RE.subn(" ", line)
    if not reserved and not _NOTICE_MARK_RE.match(line.lstrip()):
        return False
    if _TERM_WORD_RE.search(holder):
        return False
    words = re.findall(r"\w[\w'’-]*", _NOTICE_FILLER_RE.sub(" ", holder))
    return all(not word[0].islower() or word.lower() in _HOLDER_WORDS for word in words)


def _without_notices(raw: str) -> str:
    """``raw`` without the lines of it that are blank or a copyright notice."""
    lines = [line for line in raw.splitlines() if line.strip() and not _is_copyright_notice(line)]
    return "\n".join(lines)


def _named_license(text: str) -> str:
    """The license ``text`` is a name of, or ``""``.

    The one place a license name is looked up, for a whole declared string
    and for each operand of an expression alike: the URL of a license, the
    alias table, a listed SPDX ID in any case, a family's name with a version
    or without, and any of these with ``license`` behind it, restated in
    parentheses, or in wording that states nothing (`_NEUTRAL_WORDINGS`). A
    name of a dual license gives an expression, a placeholder gives
    ``UNKNOWN``, and a family without a version its abbreviation
    (:func:`is_family_without_version`).
    """
    if _looks_like_url(text):
        return spdx_from_license_url(text)
    plain = _plain_name(text)
    return _license_by_name(text) or (_license_by_name(plain) if plain != text else "")


def _license_by_name(text: str) -> str:
    """The license ``text`` is a name of as it is worded, or ``""``."""
    key = _name_key(text)
    return (
        _LICENSES_BY_NAME_KEY.get(key, "")
        or _listed_license_id(text)
        or _family_with_version(key)
        or _name_before_license_word(text)
        or _name_restated_in_parens(text)
        or _name_beside_url(text)
        or _UNVERSIONED_FAMILY_IDS.get(_family_named(text), "")
    )


def _name_before_license_word(text: str) -> str:
    """The license of ``GPL-3.0 license`` or ``Boost License``, or ``""``.

    An SPDX ID that is an ordinary word may be part of another license's name
    (``Intel License``), so only an alias or a name with a digit in it counts.
    A placeholder before the word (``Other License``) is still no license.
    """
    name = _LICENSE_WORD_RE.sub("", text)
    if name == text:
        return ""
    license_id = _LICENSES_BY_NAME_KEY.get(_name_key(name), "")
    if not license_id and any(char.isdigit() for char in name):
        license_id = _license_by_name(name)
    if not license_id:
        license_id = _UNVERSIONED_FAMILY_IDS.get(_family_named(name), "")
    return "" if license_id in ("UNKNOWN", "Proprietary") else license_id


def _name_beside_url(text: str) -> str:
    """The license of a name with that license's own URL behind it, or ``""``.

    ``Apache License 2.0 http://www.apache.org/licenses/LICENSE-2.0``. The URL
    of another license, or of a page nobody knows, may be a condition.
    """
    match = _NAME_BESIDE_URL_RE.match(text)
    if not match:
        return ""
    name, url = match["name"], match["url"]
    license_id = _license_by_name(name)
    stated = spdx_from_license_url(url)
    if stated and versions_stated_beside(name, [stated]):
        return stated
    return license_id if stated == license_id or _LICENSE_INDEX_RE.match(url) else ""


def _name_restated_in_parens(text: str) -> str:
    """The license of a name that repeats itself in parentheses, or ``""``.

    The parentheses are left out only when they hold another name of the same
    license (``Mozilla Public License 1.1 (MPL 1.1)``) or of the same family
    (``Eclipse Public License (EPL) 1.0``), whose version they may also be the
    only one to state (``GNU General Public License (GPLv3)``). Anything else
    in them may be a condition (``MIT (non-commercial use only)``) or another
    license.
    """
    match = _NAME_IN_PARENS_RE.match(text)
    if not match:
        return ""
    name, short = match["name"].strip(), match["short"].strip()
    if not match["rest"].strip() and versions_stated_beside(name, [short]):
        return _named_license(short)
    family = _family_abbreviation(name)
    if family not in _PUBLISHED_VERSIONS or _family_abbreviation(short) != family:
        license_id = _license_by_name(name)
        if license_id in ("", "UNKNOWN") or _named_license(short) != license_id:
            return ""
    return _license_by_name(name + match["rest"])


def _url_host_is(host: str, domain: str) -> bool:
    """True when ``host`` is ``domain`` itself or a subdomain of it."""
    return host == domain or host.endswith("." + domain)


def spdx_from_license_url(url: str) -> str:
    """Map a license URL to an SPDX identifier when the URL points at a
    canonical publisher / SPDX license page.

    Only an ``http``/``https`` URL is considered, and only its parsed
    hostname and path are matched: a canonical host or path that appears
    elsewhere in the string (in a lookalike host, the user-info, the path
    of another site, the query, or surrounding prose) is not a match.

    Returns ``""`` when no canonical URL match is found. The caller treats
    that as "URL fallback didn't help."
    """
    url = url.strip()
    # A URL is a single token. Whitespace means the caller handed over field
    # text that merely contains a URL; a backslash is read as a path separator
    # by browsers but as part of the authority here, so the host is ambiguous.
    if any(c.isspace() or c == "\\" for c in url):
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    host = parts.hostname or ""
    if parts.scheme not in ("http", "https") or not host:
        return ""
    cased_path = _PAGE_SUFFIX_RE.sub("", parts.path.rstrip("/"), count=1)
    path = _PAGE_DIRECTORY_RE.sub("", cased_path.lower())

    # SPDX canonical (some publishers point directly at SPDX): the ID is the
    # path segment after ``/licenses/``, accepted only when it is a real ID.
    if _url_host_is(host, "spdx.org"):
        if not path.startswith("/licenses/"):
            return ""
        tail = cased_path[len("/licenses/") :].split("/", 1)[0]
        # A deprecated GNU ID and its ``+`` form each keep a page. Recognize
        # the page by its bare ID and return the current spelling: ``-only``
        # for the bare ID, ``-or-later`` for ``+``. A ``+`` on any other ID
        # is dropped.
        base = tail.rstrip("+")
        if base in KNOWN_SPDX_IDS or base in _DEPRECATED_SPDX_URL_IDS:
            return canonical_license_id(tail).rstrip("+")
        return ""

    if _url_host_is(host, "opensource.org"):
        return _osi_page_license(path)
    for marker, spdx in _LICENSE_URL_PREFIXES:
        marker_host, slash, marker_path = marker.partition("/")
        if _url_host_is(host, marker_host) and f"{path}/".startswith(f"{slash}{marker_path}/"):
            return spdx
    return _UNVERSIONED_LICENSE_URLS.get(host.removeprefix("www.") + path, "")


def _osi_page_license(path: str) -> str:
    """The license of a page below ``opensource.org/licenses/``, or ``""``.

    A page is named after the SPDX ID (``/licenses/GPL-2.0``,
    ``/license/gpl-2-0``) or, in the older addresses, after the license
    (``/licenses/mit-license.php``, ``/license/artistic-license-2-0-php``).
    """
    match = re.match(r"/licenses?/([^/]+)", path)
    if not match:
        return ""
    page = re.sub(r"-(?:html|php|txt)$", "", match[1])
    license_id = _OSI_PAGES.get(page) or _LISTED_IDS_BY_SLUG.get(page.replace(".", "-"))
    if not license_id:
        license_id = _license_by_name(re.sub(r"(?<=\d)-(?=\d)", ".", page).replace("-", " "))
    return "" if license_id in ("UNKNOWN", "Proprietary") else canonical_license_id(license_id)


def _looks_like_url(value: str) -> bool:
    lower = value.lower()
    return lower.startswith(("http://", "https://"))


def _split_top_level(expr: str, sep: str, *, ignore_case: bool = False) -> list[str]:
    """Split ``expr`` on ``sep`` at paren-depth 0 only.

    ``"A OR (B AND C) OR D"`` split on ``" OR "`` returns
    ``["A", "(B AND C)", "D"]`` — the inner ``OR``-less ``AND`` at
    depth 1 is not a split point. Used by the SPDX-operand
    canonicalizer below; the publisher's `OR`/`AND` placement carries
    grouping that surface-level string split would clobber. ``sep`` is
    lowercase when ``ignore_case`` is set.
    """
    parts: list[str] = []
    depth = 0
    start = 0
    i = 0
    sep_len = len(sep)
    # Only the ASCII letters change, so the positions are those of ``expr``.
    text = expr.translate(_ASCII_LOWERCASE) if ignore_case else expr
    while i <= len(expr) - sep_len:
        c = expr[i]
        if c == "(":
            depth += 1
            i += 1
        elif c == ")":
            depth -= 1
            i += 1
        elif depth == 0 and text[i : i + sep_len] == sep:
            parts.append(expr[start:i].strip())
            i += sep_len
            start = i
        else:
            i += 1
    parts.append(expr[start:].strip())
    return parts


def _strip_outer_parens(expr: str) -> str:
    """Strip every matched outer-paren wrap that encloses the whole expression.

    ``"(A OR B)"`` and ``"((A OR B))"`` → ``"A OR B"``; ``"(A) AND (B)"`` →
    unchanged (outer ``(`` closes before end-of-string). Peels to a
    fixpoint so the number of redundant wraps never changes the result —
    the canonicalizer only recurses into a level that has a top-level
    operator, so a wrap left behind here would survive into the output.
    """
    while expr.startswith("(") and expr.endswith(")"):
        depth = 0
        for i, c in enumerate(expr):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0 and i < len(expr) - 1:
                    # Outer ``(`` closed before string end → these are NOT matched
                    # outermost parens (e.g. ``"(A) AND (B)"``). Leave unchanged.
                    return expr
        if depth != 0:
            return expr  # unbalanced — leave alone
        expr = expr[1:-1].strip()
    return expr


def _canonicalize_spdx_operands(expr: str) -> str:
    """Sort OR/AND operands case-insensitively at every nesting level.

    SPDX's ``OR`` and ``AND`` operators are commutative — ``"MIT OR
    Apache-2.0"`` and ``"Apache-2.0 OR MIT"`` are semantically identical
    but compare as different strings, which silently inflates
    disagreement when comparing licenses sourced from different
    registries (Cargo.toml's publisher field vs deps.dev's
    ``licensecheck`` output is the canonical case — 90% of apparent Rust
    cross-source disagreement is operand-order, verified by
    ``licenseal-scans/_probe_deps_dev_rust_disagreement.py``).

    Algorithm:
    * ``OR`` binds looser than ``AND`` binds looser than ``WITH`` (SPDX
      precedence). We split first on top-level ``OR``, then ``AND`` for
      each operand, then leave ``WITH``-compounds as opaque leaves
      (``WITH`` is NOT commutative — ``"Apache-2.0 WITH LLVM-exception"``
      is a single leaf for the purposes of operand sorting).
    * Each leaf is rewritten to its canonical spelling
      (:func:`_canonical_leaf`).
    * At each ``OR`` / ``AND`` node, a child that is itself a group of
      the same operator is spliced in (``(A OR B) OR C`` is one
      three-way choice), repeated operands are dropped (``A AND A`` is
      ``A``), and the rest are sorted case-insensitively.
    * Re-serialize with the minimum parens needed: ``AND`` children that
      contain a top-level ``OR`` get wrapped; ``OR`` children never do
      (since ``OR`` is the lowest-precedence operator).

    The result is a fixpoint: canonicalizing it again returns it
    unchanged.

    Whitespace inside the expression is collapsed to single spaces so
    ``"MIT  OR Apache-2.0"`` canonicalizes the same as the well-spaced
    form. The parens of ``expr`` pair up: a string whose parens do not is
    never passed on as an expression (:func:`_looks_like_spdx`).
    """
    return _canon(" ".join(expr.split()))


def _canon(expr: str) -> str:
    """Recursive worker for :func:`_canonicalize_spdx_operands`."""
    if nests_too_deep(expr):
        return "UNKNOWN"
    expr = _strip_outer_parens(expr.strip())
    or_parts = _split_top_level(expr, " OR ")
    if len(or_parts) > 1:
        operands = [arm for p in or_parts for arm in _split_top_level(_canon(p), " OR ")]
        return " OR ".join(sorted(dict.fromkeys(operands), key=str.lower))
    and_parts = _split_top_level(expr, " AND ")
    if len(and_parts) > 1:
        operands: list[str] = []
        for p in and_parts:
            c = _canon(p)
            # Wrap children that contain a top-level ``OR``: ``AND`` binds
            # tighter, so the group is what keeps the choice together.
            # ``AND``/``WITH`` children need no wrap.
            if len(_split_top_level(c, " OR ")) > 1:
                operands.append(f"({c})")
            else:
                operands.extend(_split_top_level(c, " AND "))
        operands = sorted(dict.fromkeys(operands), key=str.lower)
        # When every operand was the same ``OR`` group, one is left and it
        # no longer needs its wrap.
        return _strip_outer_parens(" AND ".join(operands))
    return _canonical_leaf(expr)


def _canonical_leaf(leaf: str) -> str:
    """Canonical spelling of one expression leaf.

    A leaf is a license name, optionally followed by ``WITH`` and an
    exception. A custom ``LicenseRef-*`` leaf becomes ``Proprietary``; any
    name :func:`_named_license` knows becomes the license it names, before
    ``WITH`` too, so the risk classes and the pair rules, which key on
    current SPDX IDs, see one spelling of each license. The same goes for an
    exception the rules recognize; any other text after ``WITH`` is kept as
    written. A name of a dual license before ``WITH`` is left alone, since
    nothing says which of the two the exception is for.
    """
    name, with_keyword, exception = leaf.partition(" WITH ")
    exception = canonical_exception(exception)
    name = _strip_outer_parens(name)
    term = name + with_keyword + exception
    if _LICENSE_REF_RE.match(term):
        return "Proprietary"
    license_id = _named_license(name)
    if not license_id or (with_keyword and " " in license_id):
        return term
    return license_id + with_keyword + exception


def and_join_licenses(expressions: Iterable[str]) -> str:
    """Compose independent license expressions into one ``AND`` expression.

    ``AND`` binds tighter than ``OR``, so an operand that carries a
    top-level ``OR`` is parenthesised: joined bare, ``A OR B`` and ``C``
    would read as ``A OR (B AND C)`` and let ``A`` escape ``C``. Other
    operands need no wrap. Whitespace is collapsed first so an ``OR`` set
    off by tabs or runs of spaces is still seen.
    """
    operands = (" ".join(expression.split()) for expression in expressions)
    return " AND ".join(
        f"({operand})" if len(_split_top_level(operand, " OR ")) > 1 else operand
        for operand in operands
    )


def conjoin_licenses(expressions: Iterable[str]) -> str:
    """Canonical conjunction of normalized license expressions.

    For the entries of a license list, each normalized by itself: an entry
    that is an expression stays one operand of the result, and the length of
    the list does not count against the cap of a declared string, which
    bounds each entry. ``UNKNOWN`` past :data:`_MAX_CONJUNCTION_LENGTH`.
    """
    conjunction = and_join_licenses(expressions)
    return "UNKNOWN" if len(conjunction) > _MAX_CONJUNCTION_LENGTH else _canon(conjunction)


_LGPL_VARIANT_RE = re.compile(
    r"^LGPL-(?P<ver>\d+(?:\.\d+)*)(?:-only|-or-later)?$",
    re.IGNORECASE,
)
_GPL_VARIANT_RE = re.compile(
    r"^GPL-(?P<ver>\d+(?:\.\d+)*)(?:-only|-or-later)?$",
    re.IGNORECASE,
)
_CDDL_RE = re.compile(r"^CDDL-\d+(?:\.\d+)*$")


def collapse_bundled_license_pairs(entries: list[str]) -> list[str]:
    """Rewrite the two license pairs a deps.dev array lists side by side
    without both binding.

    For the normalized entries of a multi-entry deps.dev ``licenses`` array,
    and nothing else: an entry there is a license text the matcher found, not
    an operand a publisher wrote. An entry that is itself an expression is
    left as it is. The entries of a POM's ``<licenses>`` never pass through
    here.

    * ``LGPL-X.Y AND GPL-X.Y`` → ``LGPL-X.Y``. The LGPL license text
      embeds the GPL by reference (LGPL packages routinely ship both
      LICENSE files), so deps.dev's ``licensecheck`` returns both when
      it scans the source tree. Complying with LGPL already satisfies
      GPL. Triggered when the array holds
      ``LGPL-X.Y[-only|-or-later]`` and any ``GPL-X.Y[-only|-or-later]``
      of the same X.Y; the GPL variants are dropped. The LGPL-2.1 +
      GPL-2.0 case is also covered (LGPL-2.1 explicitly references
      GPL-2.0).

    * Exactly ``CDDL-X.Y`` and ``GPL-2.0-with-classpath-exception`` →
      ``CDDL-X.Y OR GPL-2.0-with-classpath-exception``. The
      Sun/Oracle dual license used by ``javax.*`` APIs and most Jakarta
      EE specifications, whose two license texts arrive as two entries.
      Narrow to an array of these two, so that a longer one, which may
      genuinely mean all-apply, is not reinterpreted.
    """
    cddl = [entry for entry in entries if _CDDL_RE.match(entry)]
    if len(cddl) == 1 and set(entries) == {*cddl, "GPL-2.0-with-classpath-exception"}:
        return [" OR ".join(entries)]

    included: set[str] = set()
    for entry in entries:
        lgpl = _LGPL_VARIANT_RE.match(entry)
        if lgpl:
            included.add(lgpl.group("ver"))
            if lgpl.group("ver") == "2.1":
                # LGPL-2.1 explicitly references GPL-2.0.
                included.add("2.0")
    return [
        entry
        for entry in entries
        if not ((gpl := _GPL_VARIANT_RE.match(entry)) and gpl.group("ver") in included)
    ]


def normalize_license(raw: str) -> str:
    """Normalize a license string to an SPDX identifier.

    Handles PyPI license fields, trove classifiers, npm license fields,
    and common variations. Compound SPDX expressions in the result are
    operand-canonicalized (``OR``/``AND`` children sorted
    case-insensitively at every level) so equality comparison reflects
    SPDX semantics rather than source string order. The operators of an
    expression are kept as written: ``GPL-3.0-only AND LGPL-3.0-only`` is
    both licenses.

    A comma- or slash-separated list of licenses is returned as a choice
    (``OR``). Nothing in such a string says its entries are alternatives,
    so a caller whose source does not define the separator also asks for
    :func:`all_apply_reading` and has the license judged under both.

    Normalizing a result again returns it unchanged, for any result
    within the expression length limit of :func:`_looks_like_spdx`.
    """
    return _canonicalize_spdx_operands(_normalize_license_inner(raw))


# Pairs that are alternatives by the license's own terms, in whatever list
# they arrive. The Ruby license offers the 2-clause BSD license as an
# alternative to its own conditions.
_ALTERNATIVES_BY_OWN_TERMS: frozenset[frozenset[str]] = frozenset(
    {frozenset({"BSD-2-Clause", "Ruby"})}
)


def license_list_items(raw: str, *, slash_is_choice: bool = False) -> tuple[str, ...]:
    """Entries of a license list whose source does not say what the list means.

    ``raw`` is one license string. When :func:`normalize_license` reads it
    as a comma- or slash-separated list, the normalized entries are
    returned, sorted. Returns ``()`` when ``raw`` is not such a list, when
    ``slash_is_choice`` is set and the separator is ``/`` (a source that
    documents ``/`` as a choice), and for a list that is one license or a
    pair in :data:`_ALTERNATIVES_BY_OWN_TERMS`. A list with an entry that is
    not a recognized license is not read as a list here; its readings come
    from :func:`unresolved_list_readings`.
    """
    found: list[tuple[str, list[str]]] = []
    _normalize_license_inner(raw, found)
    if not found or "UNKNOWN" in found[0][1] or (found[0][0] == "/" and slash_is_choice):
        return ()
    return _unconfirmed_alternatives(found[0][1])


def reads_as_license_list(raw: str) -> bool:
    """Whether :func:`normalize_license` splits ``raw`` on its commas or slashes.

    False for one license whose own name holds a separator (``Apache
    License, Version 2.0``), which is matched whole, and for a license URL.
    """
    found: list[tuple[str, list[str]]] = []
    _normalize_license_inner(raw, found)
    return bool(found)


def _unconfirmed_alternatives(items: Iterable[str]) -> tuple[str, ...]:
    """Distinct ``items``, sorted, when they are a list with no defined meaning.

    ``()`` for a single license and for a pair that is a choice by the
    license's own terms.
    """
    distinct = sorted(set(items), key=str.lower)
    if len(distinct) < 2 or frozenset(distinct) in _ALTERNATIVES_BY_OWN_TERMS:
        return ()
    return tuple(distinct)


def all_apply_reading(raw: str, *, slash_is_choice: bool = False) -> str:
    """``raw`` read with every entry of its license list applying.

    The counterpart of :func:`normalize_license`, which reads the same list
    as a choice. ``""`` when ``raw`` is not a list with an undefined meaning
    (:func:`license_list_items`).
    """
    items = license_list_items(raw, slash_is_choice=slash_is_choice)
    return conjoin_licenses(items) if items else ""


def unresolved_list_readings(raw: str) -> tuple[str, str]:
    """Both readings of a license list with an entry that is not a recognized license.

    :func:`normalize_license` returns ``UNKNOWN`` for such a string
    (``GPL-3.0-only, acme internal license``): it names no license a caller
    can report or fall back from. The entries it does recognize still bind,
    so this returns the list as ``(choice, all_apply)`` expressions, with
    one ``UNKNOWN`` operand standing for every entry that did not resolve.

    ``("", "")`` when ``raw`` normalizes to a license, is not a comma- or
    slash-separated list, has no recognized entry, or has an unrecognized
    entry that is itself a list.
    """
    found: list[tuple[str, list[str]]] = []
    if _normalize_license_inner(raw, found) != "UNKNOWN" or not found:
        return "", ""
    items = sorted(set(found[0][1]), key=str.lower)
    if len(items) < 2:
        return "", ""
    return _canon(" OR ".join(items)), _canon(and_join_licenses(items))


def read_license_array(entries: Iterable[str]) -> tuple[str, str]:
    """Both readings of a license array whose source does not define it.

    For a registry field that is an array of license strings with no stated
    relation between them. Returns ``(license_id, all_apply_license_id)``:
    the entries as a choice, and the entries all applying. The second is
    ``""`` when the array holds one license, or a pair that is a choice by
    the license's own terms. An entry that is itself a comma- or
    slash-separated list contributes its items. A family without a version
    beside a version of it (``GPL``, ``GPL-2.0-only``) adds no license. An
    array of more than :data:`_MAX_ARRAY_ENTRIES` distinct entries is
    ``UNKNOWN``.
    """
    distinct = dict.fromkeys(entries)
    if not 0 < len(distinct) <= _MAX_ARRAY_ENTRIES:
        return "UNKNOWN", ""
    items: dict[str, None] = {}
    for entry in distinct:
        items.update(dict.fromkeys(license_list_items(entry) or (normalize_license(entry),)))
    # The one rule of `versions_stated_beside`, asked once for each license.
    stated = {_family_of_version(item) for item in items} - {""}
    items = {item: None for item in items if _family_declared(item) not in stated} or items
    alternatives = _unconfirmed_alternatives(items)
    return (
        _canonicalize_spdx_operands(" OR ".join(items)),
        conjoin_licenses(alternatives) if alternatives else "",
    )


def is_license_file_pointer(raw: str) -> bool:
    """True when ``raw`` names a bundled license file instead of a license.

    ``LICENSE``, ``LICENSE.txt``, ``SEE LICENSE IN <file>``, ``See COPYING``.
    :func:`normalize_license` routes these to ``Proprietary`` for manual
    review; this tells them apart from a value that declares a proprietary
    license.
    """
    stripped = _strip_outer_parens(raw.strip())
    return bool(_SEE_FILE_RE.match(stripped) or _LICENSE_FILENAME_RE.match(stripped))


def declares_proprietary(raw: str) -> bool:
    """True when ``raw`` is a declared value saying the package is proprietary.

    ``Proprietary``, ``Commercial License``, ``Closed source``, ``Internal
    use only``. That is the publisher's declaration: :func:`normalize_license`
    reads it as ``Proprietary``, and a resolver with a second source beside
    the field (a classifier, a license URL) must not let that source replace
    it. A placeholder (``non-standard``) and a pointer to a bundled file
    (:func:`is_license_file_pointer`) also read as ``Proprietary`` and
    declare nothing.

    Only a short single-line value is a declaration. Anything longer, or
    spread over several lines, is license text, where the same words say
    nothing about the license.
    """
    stripped = raw.strip()
    return (
        len(stripped) <= _MAX_DECLARATION_LENGTH
        and len(stripped.splitlines()) == 1
        and _PROPRIETARY_DECLARATION_RE.search(stripped) is not None
        and not is_license_file_pointer(stripped)
    )


def _states_no_license(raw: str) -> bool:
    """True when ``raw`` says nothing about the license, neither a name nor a condition.

    Empty or a dash, a placeholder (``UNKNOWN``, ``N/A``, ``non-standard``), a
    pointer to a bundled license file, or a copyright notice alone. A pointer
    to a file whose own name says the license is a commercial one (``See
    EULA``) states that much, and a notice that reserves all rights, with
    nothing beside it, says that no license is granted. A URL is no
    placeholder: the terms are those of its page, whichever they are.
    """
    stated = _strip_outer_parens(" ".join(_without_notices(raw).split()))
    if not any(char.isalnum() for char in stated):
        return not _RIGHTS_RESERVED_RE.search(raw)
    pointer = any(
        pattern.fullmatch(stated)
        for pattern in (_FILE_PATH_POINTER_RE, _LICENSE_FILENAME_RE, _FILE_POINTER_RE)
    )
    return (pointer and not re.search(r"eula|commercial|proprietary", stated, re.IGNORECASE)) or (
        _name_key(_plain_name(stated)) in _PLACEHOLDERS
    )


def declares_unlisted_license(raw: str) -> bool:
    """True when ``raw`` declares a license that is none licenseal knows.

    ``Apache 2.0 with Commons Clause``, ``MIT (non-commercial use only)``,
    ``GPL-3.0-only, house terms``, ``Commercial License``, ``All rights
    reserved``, the URL of a page nobody knows. The publisher said something
    about the license: a resolver with a second source beside the
    field (a classifier, a license URL, a license scan) must keep the
    ``UNKNOWN`` or ``Proprietary`` that :func:`normalize_license` reads, since
    that source may name the very license the value restricts. It hands the
    second source on as ``LicenseInfo.second_readings`` instead.

    A value that says nothing declares none (:func:`_states_no_license`).
    Any other one does, however long it is: a caller whose field may hold a
    whole license text tells that apart first.
    """
    return len(raw.strip()) > _MAX_LICENSE_LENGTH or (
        normalize_license(raw) in ("UNKNOWN", "Proprietary") and not _states_no_license(raw)
    )


def names_only_listed_licenses(license_id: str) -> bool:
    """True when every license of the normalized expression ``license_id`` is a listed one.

    False for ``UNKNOWN``, ``Proprietary``, an ID nobody listed and a family
    without a version, alone or as an operand.
    """
    leaves = re.split(r" (?:OR|AND) ", license_id.replace("(", "").replace(")", ""))
    return all(is_listed_license(split_exception(leaf)[0]) for leaf in leaves)


def _normalize_part(raw: str) -> str:
    """Normalize one part of a string that was split on a separator or connector.

    A part is not split further into a license list: a list nested in
    another construct has no single reading.
    """
    return _canonicalize_spdx_operands(_normalize_license_inner(raw, part=True))


def _license_list(text: str) -> tuple[str, list[str]]:
    """Separator and normalized entries of a comma- or slash-separated license list.

    An entry that is not a recognized license is ``UNKNOWN``. ``("", [])``
    when the commas and slashes of ``text`` separate no licenses: in a URL or
    in the path of a bundled file they are part of it, and beside a connector
    (``MIT/Apache-2.0 and GPL-3.0-only``) the separator's precedence against
    the connector is anyone's guess.

    A comma list inside a slash list (``MIT/GPL-3.0-only, ISC``) has no
    reading either. Its separator is ``""``, and its entries only tell which
    licenses it names.
    """
    lowered = text.lower()
    if "://" in text or " or " in lowered or " and " in lowered:
        return "", []
    if _FILE_PATH_POINTER_RE.match(text):
        return "", []
    if "/" in text:
        parts = [part.strip() for part in text.split("/")]
        entries = [_normalize_part(part) for part in parts]
        for part, entry in zip(parts, entries, strict=True):
            if "," in part and entry in ("UNKNOWN", "Proprietary"):
                _, inner = _license_list(part)
                if entry == "UNKNOWN" or any(map(_names_license, inner)):
                    return "", [*entries, *inner]
        return "/", entries
    if "," in text:
        # Drop recognized non-license descriptor tokens (e.g. "dependency
        # licenses") so a comma list of real SPDX IDs isn't lost to the
        # all-or-nothing guard of the caller just because the publisher
        # tacked on a bundled-deps note. Unrecognized tokens are NOT dropped
        # (see _LICENSE_NOISE_RE) — they still block the compound.
        parts = [part.strip() for part in text.split(",")]
        entries = [_normalize_part(part) for part in parts if not _LICENSE_NOISE_RE.match(part)]
        return ",", entries
    return "", []


def _names_license(entry: str) -> bool:
    """True when a normalized list entry is a license, not a name nobody knows."""
    return is_listed_license(entry) or classify_risk(entry) != RiskLevel.UNKNOWN


def _normalize_license_inner(
    raw: str, found: list[tuple[str, list[str]]] | None = None, *, part: bool = False
) -> str:
    """Source-string-to-SPDX mapping without operand canonicalization.

    When ``raw`` is a comma- or slash-separated license list, its separator
    and normalized entries are appended to ``found``. A list with an entry
    that is not a recognized license is not read as a license — the result
    is ``UNKNOWN``, or whatever a later rule makes of the whole string — but
    its entries are appended all the same, with ``UNKNOWN`` for each
    unrecognized one. With ``part`` set, ``raw`` is a piece of a larger
    string and is never read as a list.
    """
    if not raw or len(raw) > _MAX_LICENSE_LENGTH:
        return "UNKNOWN"

    stripped = _without_notices(raw).strip()

    # URL inputs: some publishers populate the ``license`` field with a
    # URL to the canonical license text (common in Python ``setup.py`` /
    # ``pyproject.toml`` and a few Maven ``<license><name>`` slots that
    # mistakenly hold the URL). Route through the URL-prefix table.
    if _looks_like_url(stripped):
        # An unrecognized URL is not a license, and nothing below reads one:
        # its slashes are not list separators.
        return spdx_from_license_url(stripped) or "UNKNOWN"
    # Strip outer parens that wrap the whole expression — common Java
    # publisher convention is to write ``(Apache-2.0 OR EPL-2.0)`` or
    # ``(MIT)``. Every redundant wrap goes (``((MIT))`` too), so the
    # compound-expression branches below and every downstream consumer of
    # the normalized string see the same form at any wrap depth.
    stripped = _strip_outer_parens(stripped)

    if nests_too_deep(stripped):
        return "UNKNOWN"

    # Check classifier map first (exact match)
    if stripped in _CLASSIFIER_MAP:
        return _CLASSIFIER_MAP[stripped]

    # The lookup of the whole string runs before it is split into a list, so
    # that a license name with a slash or a comma in it (``"University of
    # Illinois/NCSA Open Source License"``, ``"Apache License, Version 2.0"``)
    # is one license.
    named = _named_license(_CLASSIFIER_PREFIX_RE.sub("", stripped))
    if named:
        return named

    declared = stripped
    stripped = _join_version(_plain_name(stripped))
    if part and "/" in stripped:
        return "UNKNOWN"

    # Comma- and slash-separated lists: ``"MIT/Apache-2.0"`` in older Cargo
    # manifests, ``"BSD, Public Domain"`` in PyPI metadata. Read as an ``OR``
    # only when every entry is a license by itself.
    separator, entries = ("", []) if part else _license_list(stripped)
    names_license = any(_names_license(entry) for entry in entries)

    # File-pointer / filename-mistake strings name a bundled file, not a
    # license. `LicenseRef-*` is not handled here: it is mapped per leaf
    # once the expression is parsed (`_canonical_leaf`), so a leading
    # reference cannot stand in for the operands that follow it.
    #
    # Free-form proprietary signals (`\bproprietary\b`, EULA, "License
    # Agreement", etc.) use `search`, so we suppress them inside SPDX
    # compound expressions — otherwise `"MIT OR LicenseRef-NVIDIA-Proprietary"`
    # would lose its MIT branch.
    #
    # Neither reads the whole string when it is a list that names a license
    # beside the pointer or the signal: that license still binds.
    in_expression = any(operator in stripped for operator in (" OR ", " AND ", " WITH "))
    # A choice is read before the signals: the licenses beside the one that
    # says proprietary bind too (``AGPL-3.0 or proprietary``).
    if not in_expression and " or " in stripped.lower():
        connected = _connected_names(stripped)
        if connected:
            return connected
    proprietary = not names_license and (
        is_license_file_pointer(stripped)
        or (not in_expression and _PROPRIETARY_SIGNAL_RE.search(stripped))
    )
    if proprietary:
        return "Proprietary"
    if separator and entries:
        if found is not None:
            found.append((separator, entries))
        if "UNKNOWN" not in entries:
            return " OR ".join(entries)

    if part and "," in stripped:
        return "UNKNOWN"

    # Informal " -or- " separator: the publisher states the choice. Seen in
    # PyPI publisher prose like ``"MIT -or- Apache License 2.0"``.
    # Conservative split — only treat as compound when every part
    # normalizes cleanly.
    if " -or- " in stripped and " OR " not in stripped and " AND " not in stripped:
        parts = [p.strip() for p in stripped.split(" -or- ")]
        normalized_parts = [_normalize_part(p) for p in parts]
        if all(p != "UNKNOWN" for p in normalized_parts):
            return " OR ".join(normalized_parts)

    # If it looks like a valid SPDX ID already (contains uppercase, hyphens),
    # return as-is
    expression = _INNER_PAREN_SPACE_RE.sub("", stripped)
    if _looks_like_spdx(expression):
        return expression

    connected = _connected_names(" ".join(expression.split()))
    if connected:
        return connected

    # A declared value that says the package is proprietary in a wording the
    # signals above leave out. Read last, in place of UNKNOWN alone, so a
    # string any rule above finds a license in keeps that reading. Not read
    # inside an expression, nor in a list that names a license beside it:
    # that license still binds (`unresolved_list_readings`).
    if not (part or in_expression or names_license) and declares_proprietary(declared):
        return "Proprietary"

    return "UNKNOWN"


def _connected_names(text: str) -> str:
    """Expression for license names of any wording joined by ``and`` / ``or``.

    ``"MIT and ISC"``, ``"GPL v3 AND Apache License 2.0"``: publisher prose
    where an expression has single tokens. Each operand is normalized as a
    string of its own, the same way whatever the case of the connectors.
    ``or`` splits first and an ``and`` join keeps each operand's grouping, so
    a string mixing the two reads with SPDX precedence. A lone name before
    ``WITH`` is normalized too.

    Returns ``""`` when there is no connector or an operand names no license,
    and for a string that mixes upper and lower case connectors: which of
    them was meant to bind tighter is a guess.
    """
    upper = " OR " in text or " AND " in text
    split_before = False
    for connector, join in ((" or ", " OR ".join), (" and ", and_join_licenses)):
        separator = connector.upper() if upper else connector
        parts = _split_top_level(text, separator, ignore_case=not upper)
        if len(parts) == 1:
            continue
        if split_before or (upper and any(map(_has_connector, parts))):
            # Only a name that holds a connector itself (``BSD 3-Clause "New"
            # or "Revised" License``) is still an operand here.
            operands = [_named_license(part) or "UNKNOWN" for part in parts]
        else:
            operands = [_normalize_part(part) for part in parts]
            if connector == " or " and any(map(_names_license, operands)):
                # ``AGPL-3.0 or commercial license`` is a choice between two
                # licenses, one of them custom, as ``AGPL-3.0 OR Commercial`` is.
                operands = [
                    "Proprietary"
                    if operand == "UNKNOWN" and declares_proprietary(part)
                    else operand
                    for part, operand in zip(parts, operands, strict=True)
                ]
        if "UNKNOWN" not in operands:
            return join(operands)
        split_before = True
    name, with_keyword, exception = text.partition(" WITH ")
    if with_keyword and not split_before:
        license_id = _named_license(_strip_outer_parens(name))
        term = f"{license_id} WITH {exception}"
        if license_id and _looks_like_spdx(term):
            return term
    return ""


def _has_connector(text: str) -> bool:
    """True when ``text`` holds a connector that is not an upper-case operator."""
    return any(
        len(_split_top_level(text, connector, ignore_case=True))
        > len(_split_top_level(text, connector.upper()))
        for connector in (" or ", " and ")
    )


def malformed_expression_conjunction(raw: str) -> str:
    """Conjunction that stands in for a malformed license expression.

    A string made only of license IDs, the operators ``OR`` / ``AND`` /
    ``WITH`` and parentheses, but with an operator that lacks an operand or
    with parentheses that do not pair up, has no reliable reading: nothing
    says its ``OR`` was meant as a choice. :func:`normalize_license` returns
    ``UNKNOWN`` for it. This returns what it is judged as instead — every
    license it names applying together, plus one ``UNKNOWN`` operand for the
    part that could not be read — so it can be a violation and is never
    compatible. A string that is nothing but listed license IDs, with no
    operator between them (``MIT GPL-3.0-only``), is read the same way.

    The result is in canonical form. It is ``""`` when ``raw`` is a
    well-formed expression, is not made of expression tokens (prose is never
    mined for identifiers), or names no license. A license next to a
    dangling ``WITH`` is not named: its exception is the missing part.
    """
    text = _INNER_PAREN_SPACE_RE.sub("", " ".join(raw.split()))
    if len(text) > _MAX_EXPRESSION_LENGTH or _looks_like_spdx(text):
        return ""
    words = text.split()
    if len(words) > 1 and all(
        canonical_license_id(word).rstrip("+") in KNOWN_SPDX_IDS for word in words
    ):
        # Any other word beside the licenses, and the string is prose.
        return _canon(" AND ".join([*words, "UNKNOWN"]))
    operands: list[str] = []
    tokens = text.replace("(", " ").replace(")", " ").split()
    # Operands sit between ``AND`` / ``OR``; within one, ``WITH`` separates
    # the license from its exception.
    for operand in _split_tokens(tokens, frozenset({"AND", "OR"})):
        parts = _split_tokens(operand, frozenset({"WITH"}))
        ids = [token for part in parts for token in part]
        if any(len(part) > 1 for part in parts) or not all(
            _OPERAND_TOKEN_RE.match(token) and _is_license_token(token) for token in ids
        ):
            # Two IDs with no operator between them, or a token that is not
            # an ID: prose, not an expression.
            return ""
        if len(ids) == len(parts) <= 2 and ids[0] not in ("UNKNOWN", "NOASSERTION"):
            # A license, alone or with its exception.
            operands.append(" WITH ".join(ids))
    if not operands:
        return ""
    return _canon(" AND ".join([*operands, "UNKNOWN"]))


def _split_tokens(tokens: list[str], separators: frozenset[str]) -> list[list[str]]:
    """Split ``tokens`` into the runs between ``separators``, empty runs included."""
    runs: list[list[str]] = [[]]
    for token in tokens:
        if token in separators:
            runs.append([])
        else:
            runs[-1].append(token)
    return runs


def unresolved_operand_expression(raw: str) -> str:
    """Conjunction that stands in for a license string with an operand that is not a license.

    A string that splits at its ``AND`` operators into operands, of which
    one is several words, a pointer to a bundled file, or a wording that says
    proprietary, is not an expression :func:`normalize_license` returns: it
    reads ``UNKNOWN``, or ``Proprietary`` when a rule for the whole string
    matched first. The operands that are licenses still bind, whatever the
    rest says. This returns the conjunction the operands form, with
    ``UNKNOWN`` for each one that is not a license, so that the rule for an
    unresolved operand of an ``AND`` applies to it: a violating operand makes
    it a violation.

    Only ``AND`` is read. In a string with an ``OR`` at its top level the
    operand that is not a license may be one the consumer could have chosen,
    so nothing in it binds for certain and it has no reading here. A group
    that holds an ``OR`` is, as a whole, one operand that is not a license.

    The operators are read in either case and outside parentheses. An
    operand is the whole text between two of them, normalized as one value:
    it resolves or it does not, and no text is searched for license names.

    The result is in canonical form. It is ``""`` when ``raw`` is a
    well-formed expression, is longer than an expression gets, has no
    ``AND``, or has no operand that resolves. It is ``""`` as well when an
    operand that does not resolve holds a comma or a slash: whether such a
    list separator binds tighter than the operator is anyone's guess.
    """
    text = _INNER_PAREN_SPACE_RE.sub("", _join_version(" ".join(raw.split())))
    if len(text) > _MAX_EXPRESSION_LENGTH or _looks_like_spdx(text):
        return ""
    if len(_operator_runs(_strip_outer_parens(text).split(), "OR")) > 1:
        return ""
    operands: list[str] = []
    conjunction = _operand_conjunction(text, operands)
    if (
        conjunction is None
        or len(operands) < 2
        or all(operand == "UNKNOWN" for operand in operands)
    ):
        return ""
    return _canon(conjunction)


def _operand_conjunction(text: str, operands: list[str]) -> str | None:
    """Conjunction for ``text``, split at ``AND`` where it does not resolve whole.

    Each operand is appended to ``operands`` as the license it resolves to,
    or as ``UNKNOWN``. A value that reads as ``Proprietary`` on its own names
    no license among other operands, and is unresolved like any other text;
    so is text with an ``OR`` in it. ``None`` when an unresolved operand is a
    list, which has no single reading beside an operator; a URL's slashes
    separate nothing.
    """
    text = _strip_outer_parens(text)
    resolved = _normalize_part(text)
    if resolved in ("UNKNOWN", "Proprietary"):
        tokens = text.split()
        runs = _operator_runs(tokens, "AND")
        if len(runs) > 1 and len(_operator_runs(tokens, "OR")) == 1:
            parts: list[str] = []
            for run in runs:
                part = _operand_conjunction(" ".join(run), operands)
                if part is None:
                    return None
                parts.append(part)
            return and_join_licenses(parts)
        if ("," in text or "/" in text) and "://" not in text:
            return None
        resolved = "UNKNOWN"
    operands.append(resolved)
    return resolved


def _operator_runs(tokens: list[str], operator: str) -> list[list[str]]:
    """Split ``tokens`` into the runs between ``operator`` tokens outside parentheses.

    The operator is matched in either case, and an empty run is kept: it is
    the operand a dangling operator lacks.
    """
    runs: list[list[str]] = [[]]
    depth = 0
    for token in tokens:
        if depth == 0 and token.upper() == operator:
            runs.append([])
        else:
            runs[-1].append(token)
            depth += token.count("(") - token.count(")")
    return runs


def _looks_like_spdx(value: str) -> bool:
    """Heuristic: does this look like a valid SPDX expression?

    An SPDX expression is a sequence of license-ID *leaves* joined by the
    operators ``OR`` / ``AND`` / ``WITH``. These shape rules follow from
    that grammar:

    * **Each non-operator token must be ID-shaped or a license name**
      (:func:`_is_license_token`). The hyphen/digit branch catches
      all-lowercase SPDX IDs that SPDX defines this way
      (``zlib-acknowledgement``, ``cc-by-sa-4.0`` raw forms); without it an
      ``X OR Y`` compound where one side is such an ID would flunk even
      though the OR classifier would correctly pick the other branch.
    * **ID leaves must be separated by an operator** — a run of two or more
      adjacent non-operator tokens is prose, not an expression. Without this
      rule, capitalized vendor prose such as ``"Dual Licensed - GNU AFFERO
      GPL 3.0"`` or ``"Artifex Commercial License"`` slips through as a fake
      identifier (every word is individually ID-shaped) and pollutes the
      compatibility engine with an unmatchable pseudo-license that reads as
      ``UNKNOWN`` only after the matrix lookup, losing the real signal.
    * **Every operator must sit between two leaves** — one that leads,
      trails, follows another operator, or touches a paren (the edge of a
      group) has an operand missing. Such a string is not an expression:
      passed through, the dangling half becomes an unresolvable ``OR`` arm
      that the classifier drops, and the remaining arm alone decides the
      verdict (``MIT OR GPL-3.0-only AND`` would read as compatible).
    * **Parentheses pair up around leaves** — a group opens directly before
      a leaf and closes directly after one, and every ``(`` has its ``)``.
      A group left open hides the operators inside it from the classifier
      the same way (``MIT OR (GPL-3.0-only`` would read as compatible).
    * **A list is no operand** — in a string without an operator, a comma or
      a slash separates licenses (``MIT/GPL-3.0-only,ISC``) and it is no ID.
      Beside an ``OR``, which of the two binds tighter is a guess, and as a
      guess it would offer a choice (``GPL-3.0-only/MIT OR ISC``). Beside
      ``AND`` alone it stays an operand that names no license, and the
      others bind. The slashes of a URL separate nothing, and a lone URL is
      no ID either.
    * **``WITH`` follows one license** — never a group of several
      (``(GPL-3.0-only AND MIT) WITH Classpath-exception-2.0``): SPDX defines
      an exception for a single license, and which one of the group it is
      for is not said. Redundant parens around one license are fine.
    """
    if len(value) > _MAX_EXPRESSION_LENGTH:
        return False
    parts = value.split()
    if not parts:
        return False
    prev_was_leaf = closes_group = holds_list = False
    operators: set[str] = set()
    depth = 0
    for tok in parts:
        # Grouping parens are set aside before testing the token, so `(MIT`
        # and `Apache-2.0)` are judged on the ID.
        opens = len(tok) - len(tok.lstrip("("))
        closes = len(tok) - len(tok.rstrip(")"))
        bare = tok[opens : len(tok) - closes]
        if bare in _EXPRESSION_OPERATORS:
            if not prev_was_leaf or bare != tok or (bare == "WITH" and closes_group):
                return False
            prev_was_leaf = False
            operators.add(bare)
            continue
        if not _is_license_token(bare):
            return False
        if prev_was_leaf or "(" in bare or ")" in bare:
            # Two ID leaves with no operator between them ⇒ prose. A paren
            # inside a token groups nothing.
            return False
        if ("/" in bare or "," in bare) and "://" not in bare:
            holds_list = True
        depth += opens - closes
        if depth < 0:
            return False
        prev_was_leaf = True
        # A leaf that closes more parens than it opens ends a group with an
        # operator in it.
        closes_group = closes > opens
    # The last token has to be a leaf: an operator there is dangling.
    if holds_list and "OR" in operators:
        return False
    if not operators and ("/" in value or "," in value):
        return False
    return prev_was_leaf and depth == 0


def _is_license_token(token: str) -> bool:
    """True when one token of an expression can stand for a license.

    Either it is shaped like an ID, with an uppercase letter, a digit, or a
    hyphen beside a letter in it, or it is a license name in lowercase
    (``mit``, ``gpl``). Any other lowercase word is prose, and a dash alone
    is a placeholder. The SPDX ``+`` suffix is set aside.
    """
    license_id = token.rstrip("+").strip("-")
    return any(c.isupper() or c.isdigit() or c == "-" for c in license_id) or bool(
        license_id and _named_license(token)
    )


# --- R / CRAN license translation -------------------------------------------
#
# R's ``DESCRIPTION`` ``License:`` field is not SPDX. Its grammar:
#   * ``|`` separates alternatives the user may choose between (disjunction).
#   * ``+ file LICEN[CS]E`` points at a bundled file with terms that go with
#     the license before it. For the template licenses (MIT, BSD) the file is
#     the year and copyright holder the template asks for. For any other
#     license it restricts or extends that license, and the file is never
#     read: a dependency's license then carries an ``UNKNOWN`` operand beside
#     the named one. A bare ``file LICENSE`` is opaque to a metadata-only
#     scanner → UNKNOWN (manual review), per the no-prose-extraction rule.
#     Anything else after a ``+`` is not R's grammar: it is read as one more
#     license that applies, never dropped.
#   * ``(>= N)`` / ``(>= N, < M)`` version bounds sit in parens after the name.
#   * tokens use R abbreviations (``GPL-2``, ``BSD_3_clause``, ``Unlimited``)
#     the generic normalizer misses — ``GPL-2`` even looks SPDX-shaped and would
#     pass straight through ``normalize_license`` unchanged.

_R_FILE_RE = re.compile(r"^file\s+\S+$", re.IGNORECASE)

# The ``+`` that joins something to a license. One with nothing behind it is
# the suffix of the version before it (``GPL-2+``, ``GPL-2+ + file LICENSE``).
_R_PLUS_RE = re.compile(r"(?<=\s)\+|\+(?=\s*[^\s+])")

# One bound of a version requirement on a license, ``>= 2``.
_R_VERSION_BOUND_RE = re.compile(
    r"^(?P<op>[<>]=?|[!=]=)\s*(?P<version>[0-9]{1,6}(?:\.[0-9]{1,6})*)$"
)
_R_VERSION_OPERATORS: dict[str, Callable[[tuple[int, ...], tuple[int, ...]], bool]] = {
    "<": lt,
    "<=": le,
    ">": gt,
    ">=": ge,
    "==": eq,
    "!=": ne,
}

# R license abbreviations that the generic ``normalize_license`` map misses or
# would mis-handle.
_R_LICENSE_ALIASES: dict[str, str] = {
    "bsd_2_clause": "BSD-2-Clause",
    "bsd_3_clause": "BSD-3-Clause",
    # ``Unlimited`` is an R keyword ("unlimited distribution"), not a license —
    # route to scrutiny rather than guessing a permissive verdict.
    "unlimited": "UNKNOWN",
}


# Licenses CRAN ships as templates. ``+ file LICENSE`` after one of them
# names the file that fills the template in, not further terms.
_R_TEMPLATE_LICENSES: frozenset[str] = frozenset({"MIT", "BSD-2-Clause", "BSD-3-Clause"})


def _translate_r_operand(operand: str, *, file_terms_bind: bool) -> str:
    """Translate one ``|``-separated R license alternative to an SPDX expression.

    In ``<license> + file LICENSE`` the license is translated and the file
    is never read. With ``file_terms_bind``, the file's terms are kept as an
    ``UNKNOWN`` operand beside a license that is not a template license. Any
    other text after a ``+`` is an operand of its own (``MIT + GPL-3``),
    ``UNKNOWN`` when it names no license.
    """
    parts = [part.strip() for part in _R_PLUS_RE.split(operand)]
    terms = [_translate_r_license_name(parts[0])]
    for part in parts[1:]:
        if not _R_FILE_RE.match(part):
            terms.append(_translate_r_license_name(part))
        elif file_terms_bind and terms[-1] not in _R_TEMPLATE_LICENSES:
            terms.append("UNKNOWN")
    return conjoin_licenses(terms)


def _translate_r_license_name(operand: str) -> str:
    """Translate the license name of one R license alternative to an SPDX expression."""
    # Bare ``file LICENSE`` / ``file LICENCE`` (or an empty name) is opaque.
    if not operand or _R_FILE_RE.match(operand):
        return "UNKNOWN"
    name, paren, bounds = operand.partition("(")
    matches = [_R_VERSION_BOUND_RE.match(bound.strip()) for bound in bounds[:-1].split(",")]
    if paren and bounds.endswith(")") and all(matches):
        return _r_license_versions(name, [(m["op"], m["version"]) for m in matches if m])
    # R separates alternatives with ``|`` only; a comma or slash inside one
    # alternative is not a list R defines.
    return _R_LICENSE_ALIASES.get(operand.lower()) or _normalize_part(operand)


def _r_license_versions(name: str, bounds: list[tuple[str, str]]) -> str:
    """The versions of the license ``name`` that satisfy every version bound.

    The published versions are those of the listed SPDX IDs. A GNU license
    with nothing but lower bounds is its lowest version in range ``-or-later``
    (``GPL (> 2)`` is ``GPL-3.0-or-later``). Any other range is a choice of
    the published versions in it (``MPL (< 2.0)`` is ``MPL-1.0 OR MPL-1.1``),
    and ``UNKNOWN`` when there is none.

    MPL-2.0 is left out beside an earlier version: section 1.5 of the MPL 2.0
    denies what was also offered under one the combination with GPL code that
    ``MPL-2.0`` stands for.
    """
    family = _family_abbreviation(name)
    in_range = [
        version
        for version in _PUBLISHED_VERSIONS.get(family, ())
        if all(
            _R_VERSION_OPERATORS[op](_version_key(version), _version_key(bound))
            for op, bound in bounds
        )
    ]
    if not in_range:
        return "UNKNOWN"
    if family == "mpl" and len(in_range) > 1:
        in_range = [version for version in in_range if version != "2.0"]
    if all(op in (">", ">=") for op, _ in bounds):
        or_later = _LISTED_IDS_BY_LOWERCASE.get(f"{family}-{in_range[0]}-or-later")
        if or_later:
            return or_later
    return _canon(" OR ".join(_listed_license_id(f"{family}-{version}") for version in in_range))


def normalize_r_license(raw: str, *, file_terms_bind: bool = False) -> str:
    """Normalize an R ``DESCRIPTION`` ``License:`` string to an SPDX expression.

    R's ``|`` is a user-choice disjunction → ``OR``. Alternatives that resolve
    to UNKNOWN (a bare ``file LICENSE`` reference, the ``Unlimited`` keyword)
    are dropped when at least one alternative resolves cleanly — the user may
    elect the known branch. When every alternative is UNKNOWN the whole field
    is UNKNOWN (manual review).

    ``file_terms_bind`` is for a dependency's license: ``<license> + file
    LICENSE`` on a license other than MIT or BSD becomes ``<license> AND
    UNKNOWN``, because the file adds terms nobody read. Without it the
    result is the named license alone, which is what the project's own
    license needs — the terms a project adds for its users do not change
    which dependencies it can take.
    """
    if not raw or not raw.strip():
        return "UNKNOWN"
    operands = [
        _translate_r_operand(part, file_terms_bind=file_terms_bind) for part in raw.split("|")
    ]
    known = [op for op in operands if op != "UNKNOWN"]
    if not known:
        return "UNKNOWN"
    if len(known) == 1:
        return known[0]
    return normalize_license(" OR ".join(known))
