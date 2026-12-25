"""Read class counters and match criteria in IOS-XE service policies."""

from typing import Annotated, NotRequired, TypedDict

from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.schema import SchemaDoc

ClassName = Annotated[str, SchemaDoc("Class map name.")]
PolicyName = Annotated[str, SchemaDoc("Service policy name.")]
CLASS_HEADER = r"Class-map:\s+(\S+)\s+\(([^)]+)\)"


class ClassStats(TypedDict):
    """Traffic and rate statistics for a class."""

    match_type: str
    packets: NotRequired[int]
    bytes: NotRequired[int]
    interval_minutes: NotRequired[int]
    offered_rate_bps: NotRequired[int]
    drop_rate_bps: NotRequired[int]
    match: NotRequired[list[str]]


def read_stats(lines: Lines, entry: ClassStats) -> None:
    """Consume the optional counters and ordered criteria below a class header."""
    if counts := lines.take(rf"{NUMBER} packets(?:, {NUMBER} bytes)?"):
        if counts[1]:
            entry["packets"] = int(counts[1])
        if counts[2]:
            entry["bytes"] = int(counts[2])
    if rate := lines.take(
        rf"{NUMBER} minute offered rate {NUMBER} bps(?:, drop rate {NUMBER} bps)?"
    ):
        if rate[1]:
            entry["interval_minutes"] = int(rate[1])
        if rate[2]:
            entry["offered_rate_bps"] = int(rate[2])
        if rate[3]:
            entry["drop_rate_bps"] = int(rate[3])
    while criterion := lines.take(r"Match: (.+)"):
        if has_value(criterion[1]):
            entry.setdefault("match", []).append(criterion[1])
