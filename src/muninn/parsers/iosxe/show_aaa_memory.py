"""Parse IOS-XE show aaa memory output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_fields
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_memory import ShowAaaMemoryResultWithNulls


AllocatorName = Annotated[str, SchemaDoc("AAA allocator name.")]


class Allocator(TypedDict):
    """Memory usage and count for one allocator."""

    in_use: NotRequired[int]
    allocated: NotRequired[int]
    in_use_percent: NotRequired[int]
    count: NotRequired[int]
    type: NotRequired[str]


class LowMemoryStatistics(TypedDict):
    """Low-memory thresholds, failures, and packet drops."""

    authentication_threshold_percent: NotRequired[int]
    accounting_threshold_percent: NotRequired[int]
    unique_id_failures: NotRequired[int]
    local_server_packets_dropped: NotRequired[int]
    coa_packets_dropped: NotRequired[int]
    pod_packets_dropped: NotRequired[int]


class ShowAaaMemoryResult(TypedDict):
    """Allocator usage and the independently printed totals."""

    allocators: dict[AllocatorName, Allocator]
    total_allocated_mb: NotRequired[float]
    total_allocated_kb: NotRequired[int]
    total_allocated_bytes: NotRequired[int]
    low_memory_statistics: NotRequired[LowMemoryStatistics]


_ALLOCATOR = (
    rf"(.+?)\s*:\s*{NUMBER}/{NUMBER}\s+\(\s*{NUMBER}%\)\s*"
    rf"\[\s*{NUMBER}\](?:\s+(.+))?"
)
_TOTAL = (
    rf"Total allocated:\s+(?:(\d+(?:\.\d+)?)|{PLACEHOLDER}) Mb, "
    rf"{NUMBER} Kb, {NUMBER} bytes"
)
_COUNTERS = {
    "Authentication low-memory threshold": "authentication_threshold_percent",
    "Accounting low-memory threshold": "accounting_threshold_percent",
    "AAA Unique ID Failure": "unique_id_failures",
    "Local server Packet dropped": "local_server_packets_dropped",
    "CoA Packet dropped": "coa_packets_dropped",
    "PoD Packet dropped": "pod_packets_dropped",
}


def _totals(lines: Lines, result: ShowAaaMemoryResult) -> None:
    if total := lines.take(_TOTAL):
        if total[1]:
            result["total_allocated_mb"] = float(total[1])
        if total[2]:
            result["total_allocated_kb"] = int(total[2])
        if total[3]:
            result["total_allocated_bytes"] = int(total[3])


def _allocator(row: re.Match[str]) -> Allocator:
    entry = Allocator()
    if row[2]:
        entry["in_use"] = int(row[2])
    if row[3]:
        entry["allocated"] = int(row[3])
    if row[4]:
        entry["in_use_percent"] = int(row[4])
    if row[5]:
        entry["count"] = int(row[5])
    if row[6] and has_value(row[6]):
        entry["type"] = row[6]
    return entry


@register(OS.CISCO_IOSXE, "show aaa memory")
class ShowAaaMemoryParser(
    BaseParser[ShowAaaMemoryResult, "ShowAaaMemoryResultWithNulls"]
):
    """Parse show aaa memory on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA, ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowAaaMemoryResult:
        """Read the CLI output."""
        lines = Lines(output, r"sh(?:ow)? aaa memory")
        lines.expect(r"Allocator-Name\s+In-use/Allocated\s+Count")
        lines.expect("-+")
        result = ShowAaaMemoryResult(allocators={})
        while row := lines.take(_ALLOCATOR):
            add(result["allocators"], row[1], _allocator(row), row[0])
        if not result["allocators"]:
            raise ValueError(f"Missing allocator: {lines.next_line}")
        _totals(lines, result)
        if lines.take("AAA Low Memory Statistics:"):
            lines.expect("_+")
            rows = [" ".join(line.split()).removesuffix("%") for line in lines.rows]
            result["low_memory_statistics"] = cast(
                LowMemoryStatistics, counter_fields(rows, _COUNTERS)
            )
        else:
            lines.finish()
        return result
