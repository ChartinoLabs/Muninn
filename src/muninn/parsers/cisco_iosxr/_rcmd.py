"""Shared IOS-XR RCMD table headings and event timing sections."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict

from muninn.schema import SchemaDoc

from ._igp_lines import MISSING, Lines

EventId = Annotated[str, SchemaDoc("RCMD event ID.")]
SpfRun = Annotated[str, SchemaDoc("IS-IS SPF run number.")]
Priority = Annotated[str, SchemaDoc("Prefix priority.")]
Stage = Annotated[str, SchemaDoc("Processing stage in the event timeline.")]

PERCENT = rf"(?:(\d+(?:\.\d+)?)%|{MISSING}%?)"
TIME = r"\w+\s+\d+ \d+:\d+:\d+\.\d+"


def heading(lines: Lines, columns: str) -> None:
    """Check the column order without depending on padding around pipes."""
    lines.require("-+")
    row = lines.require(".+")[0]
    if [cell.strip() for cell in row.split("|")] != columns.split("|"):
        raise ValueError(row)
    lines.require("-+")


def instances(lines: Lines, pattern: str) -> Iterator[str]:
    """Read each printed instance once, leaving its table to the caller."""
    seen: set[str] = set()
    while lines.line:
        row = lines.require(pattern)
        if row[1] in seen:
            raise ValueError(f"Duplicate instance in {row[0]}")
        seen.add(row[1])
        yield row[1]
    if not seen:
        raise ValueError("Missing ISIS instance")


def rows(
    lines: Lines, pattern: str, *, section: bool = False
) -> Iterator[re.Match[str]]:
    """Read a nonempty table with a unique identifier in the first group."""
    seen: set[str] = set()
    while row := lines.take(pattern):
        if row[1] in seen:
            raise ValueError(f"Duplicate {row[1]} in {row[0]}")
        seen.add(row[1])
        yield row
    if not seen or (not section and lines.line):
        raise ValueError(lines.line or "Missing RCMD table rows")


def legend(lines: Lines, *labels: str) -> None:
    """Consume the explanatory lines preceding a table."""
    lines.require("Legend:")
    for label in labels:
        lines.require(re.escape(label) + r"\s+.+")


class ProgramTime(TypedDict):
    """Fastest and slowest programming times and the reporting locations."""

    min_ms: int
    min_location: str
    max_ms: int
    max_location: str


class ProgramTimes(TypedDict, total=False):
    """Reported IP and MPLS programming times."""

    ip_route: ProgramTime
    mpls_label: ProgramTime


def program_times(lines: Lines) -> ProgramTimes:
    """A dash in place of a minimum and maximum means no timing was reported."""
    result = ProgramTimes()
    for label, key in (("IP Route", "ip_route"), ("MPLS Label", "mpls_label")):
        row = lines.take(
            label
            + rf" Program Time:\s+(?:{MISSING}(?:\s+{MISSING})?|Min:\s+(\d+)\((\S+)\)"
            r"\s+Max:\s+(\d+)\((\S+)\))"
        )
        if row and row[1]:
            result[key] = ProgramTime(
                min_ms=int(row[1]),
                min_location=row[2],
                max_ms=int(row[3]),
                max_location=row[4],
            )
    return result
