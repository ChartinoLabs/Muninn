"""Ethernet service instance headers and EFP statistics on IOS-XE."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.schema import SchemaDoc

from ._mpls import NUMBER, MplsLines

InstanceId = Annotated[str, SchemaDoc("Ethernet service instance ID.")]


class Statistics(TypedDict):
    """Service instance packet and byte counters."""

    packets_in: NotRequired[int]
    bytes_in: NotRequired[int]
    packets_out: NotRequired[int]
    bytes_out: NotRequired[int]


def service_lines(output: str) -> MplsLines:
    """Remove a leading command echo before reading the optional load banner."""
    output = re.sub(
        r"^\s*(?:\S+[#>]\s*)?show ethernet service\s+instance [^\n]*\n", "", output
    )
    return MplsLines(output)


def count_row(lines: MplsLines, pattern: str, ends: list[int]) -> re.Match[str]:
    """Use right-aligned heading ends to locate gaps in a short counter row."""
    if row := lines.accept(pattern):
        return row
    raw = lines.raw
    values = [
        raw[start:end].strip() or "-"
        for start, end in zip([0, *ends[:-1]], ends, strict=True)
    ]
    if (
        not raw[ends[-1] :]
        and any(value.isdecimal() for value in values)
        and all(raw[end : end + 1].strip() == "" for end in ends)
        and (row := re.fullmatch(pattern, " ".join(values)))
    ):
        lines.take(r".+")
        return row
    raise ValueError(f"Invalid counter row: {raw or 'end of output'}")


def statistics(lines: MplsLines) -> Statistics:
    """Read the same four counters in detail and stats output."""
    lines.take(r"Pkts In\s+Bytes In\s+Pkts Out\s+Bytes Out")
    # The counters occupy four right-aligned ten-character fields.
    row = count_row(lines, r"\s+".join([NUMBER] * 4), [10, 21, 32, 43])
    stats = Statistics()
    if row[1]:
        stats["packets_in"] = int(row[1])
    if row[2]:
        stats["bytes_in"] = int(row[2])
    if row[3]:
        stats["packets_out"] = int(row[3])
    if row[4]:
        stats["bytes_out"] = int(row[4])
    return stats
