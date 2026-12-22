"""Minimal Debian-control-file (DCF) parser.

R's ``DESCRIPTION`` manifest and the legacy ``packrat/packrat.lock`` both use
DCF: records separated by blank lines, each a set of ``Field: value`` pairs
where a value continues onto subsequent whitespace-indented lines. We read only
structured fields (no R execution), consistent with the manifest-only rule.
"""

from __future__ import annotations

# The fields that hold a list of packages.
_LIST_FIELDS = frozenset(
    {"Depends", "Imports", "LinkingTo", "Suggests", "Enhances", "Remotes", "Requires"}
)


def parse_dcf(text: str) -> list[dict[str, str]]:
    """Parse DCF ``text`` into a list of records (field name → joined value).

    Continuation lines (leading whitespace) are appended to the current field's
    value separated by a single space. Blank lines separate records. Field names
    are kept verbatim (case-sensitive, as R writes them). A line that is neither
    a continuation nor a ``Field: value`` pair is skipped, and so is a comment,
    a line that starts with ``#``. Of a field written twice R reads the last
    value; a list of packages is read from both.
    """
    # The lines of the value of each field. They are joined at the end: a
    # value that grows line by line is copied for each of its lines.
    records: list[dict[str, list[str]]] = [{}]
    lines: list[str] | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            if records[-1]:
                records.append({})
                lines = None
        elif raw_line[0] in (" ", "\t"):
            if lines is not None:
                lines.append(stripped)
        elif raw_line[0] != "#":
            field, sep, value = raw_line.partition(":")
            if sep:
                field = field.strip()
                before = records[-1].get(field) if field in _LIST_FIELDS else None
                lines = [*before, ",", value.strip()] if before else [value.strip()]
                records[-1][field] = lines
    return [
        {field: " ".join(filter(None, value)) for field, value in record.items()}
        for record in records
        if record
    ]


def parse_package_list(value: str) -> list[tuple[str, str]]:
    """Parse a DCF dependency field into ``(name, version_constraint)`` pairs.

    The field is a comma-separated list of ``name`` or ``name (>= 1.2.3)``
    entries (``Imports`` / ``Depends`` / ``Suggests`` / ``LinkingTo`` /
    ``Enhances`` in a DESCRIPTION, ``Requires`` in a packrat.lock). The
    parenthesized version constraint is returned without its parens, or ``""``
    when absent. Empty entries are skipped.
    """
    out: list[tuple[str, str]] = []
    for raw_entry in value.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        name, _, rest = entry.partition("(")
        name = name.strip()
        if not name:
            continue
        constraint = rest.rstrip(")").strip() if rest else ""
        out.append((name, constraint))
    return out
