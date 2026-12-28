"""Common IOS-XE routing table and report readers."""

import re
from collections.abc import Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.utils import canonical_interface_name

T = TypeVar("T")

# Keep command keywords out of the name slot, including before a trailing filter.
VRF_ARGUMENT = r"(?!(?:all|detail|summary|interfaces?|vrf|ipv[46])(?: |$))[^\s|*]+"
NUMBER = r"(?:\d+|(?i:-{1,3}|n/?a|none|unknown|not set))"


def lines(output: str, *, aligned: bool = False) -> list[str]:
    """Strip blank lines, an initial command echo and a final prompt."""
    rows = [line.rstrip() for line in output.splitlines() if line.strip()]
    if rows and re.match(
        r"(?:\S+[>#]\s*)?show (?:ip(?:v6)?|track) ", rows[0].strip(), re.I
    ):
        rows.pop(0)
    if rows and re.fullmatch(r"\S+[>#]", rows[-1].strip()):
        rows.pop()
    return rows if aligned else [row.strip() for row in rows]


def present(value: str) -> bool:
    """Keep zeroes but omit empty cells and unavailable values."""
    return not is_placeholder(value) and value.casefold() not in {"unknown", "not set"}


def interface(name: str) -> str:
    """Expand abbreviations in IOS-XE interface names."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def add(entries: dict[str, T], key: str, entry: T, line: str) -> None:
    """Require a unique identifier in a keyed collection."""
    if key in entries:
        raise ValueError(f"Duplicate entry: {line}")
    entries[key] = entry


def table_rows(output: str, heading: str) -> list[str]:
    """Require the column heading and at least one data row."""
    rows = lines(output)
    if not rows or " ".join(rows[0].split()) != heading:
        raise ValueError(f"Expected {heading!r}, got {rows[:1]}")
    if len(rows) == 1:
        raise ValueError(f"No entries under {heading}")
    return rows[1:]


def blocks(
    rows: list[str], heading: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split a report on full heading lines and reject orphaned data."""
    header = None
    body: list[str] = []
    for row in rows:
        if match := heading.fullmatch(row):
            if header:
                yield header, body
            header, body = match, []
        elif header:
            body.append(row)
        else:
            raise ValueError(f"Missing heading before: {row}")
    if not header:
        raise ValueError("Missing report heading")
    yield header, body
