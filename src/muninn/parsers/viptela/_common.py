"""Helpers shared by the Viptela OS parsers."""

import re

# Values the CLI prints when a field has nothing to show.
EMPTY = frozenset({"N/A", "-NA-", "-", "None", "."})
_RULE_RE = re.compile(r"^-{10,}\s*$")


def key_values(output: str) -> dict[str, str]:
    """Return ``key value`` lines (a hyphenated key, two or more spaces, a value)."""
    found: dict[str, str] = {}
    for line in output.splitlines():
        match = re.match(r"^([a-z][\w/-]*)\s{2,}(\S.*?)\s*$", line)
        if match:
            found.setdefault(match[1], match[2])
    return found


def tables(output: str) -> list[tuple[str, list[list[str]]]]:
    """Return each table as (header line, rows split on whitespace).

    A table is the rows that follow a line of dashes, up to a blank line or a
    line that is not part of the table. Its header is the run of non-blank lines
    directly above the dashes (at most three).
    """
    lines = output.splitlines()
    found: list[tuple[str, list[list[str]]]] = []
    for index, line in enumerate(lines):
        if not _RULE_RE.match(line):
            continue
        above: list[str] = []
        for previous in reversed(lines[max(0, index - 3) : index]):
            if not previous.strip():
                break
            above.insert(0, previous)
        header = " ".join(above)
        rows = []
        for row in lines[index + 1 :]:
            if not row.strip() or _RULE_RE.match(row):
                break
            rows.append(row.split())
        found.append((header, rows))
    return found
