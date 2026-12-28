"""Parse IOS-XE CPM IS-IS interface counters and timestamps."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._platform_cpm import (
    INDEXED_INTERFACE,
    InterfaceCounters,
    counter_lines,
    counters,
    interface,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_counters_interface_isis import (
        ShowPlatformSoftwareCpmCountersInterfaceIsisResultWithNulls,
    )


TimestampIndex = Annotated[str, SchemaDoc("Bracketed timestamp buffer index.")]


class Timing(TypedDict, total=False):
    """Packet timestamps and maximum gap in one direction."""

    timestamps: dict[TimestampIndex, str]
    maximum_time_gap_seconds: int
    maximum_time_gap_microseconds: int
    maximum_gap_timestamp: str


class InterfaceEntry(InterfaceCounters):
    """Port index, traffic counters, and timing statistics."""

    index: int
    rx_timing: NotRequired[Timing]
    tx_timing: NotRequired[Timing]


class ShowPlatformSoftwareCpmCountersInterfaceIsisResult(TypedDict):
    """IS-IS packet counts and timing by interface."""

    interfaces: dict[InterfaceName, InterfaceEntry]
    timestamp_now: NotRequired[str]


_TIMESTAMP = r"\S+\s+\d+ \d+:\d+:\d+\.\d+"


def _timing(lines: Lines, direction: str) -> Timing:
    prefix = f"ISIS {direction} "
    timing = Timing()
    seen: set[str] = set()
    while row := lines.take(
        prefix + rf"Timestamp: ({_TIMESTAMP}|{PLACEHOLDER}) \[(\d+)\]"
    ):
        if row[2] in seen:
            raise ValueError(f"Duplicate timestamp index: {row[0]}")
        seen.add(row[2])
        if not is_placeholder(row[1]):
            timing.setdefault("timestamps", {})[row[2]] = row[1]
    if gap := lines.take(
        prefix + rf"Maximum Time Gap:\s+({NUMBER}) sec,\s+({NUMBER}) usec"
    ):
        if not is_placeholder(gap[1]):
            timing["maximum_time_gap_seconds"] = int(gap[1])
        if not is_placeholder(gap[2]):
            timing["maximum_time_gap_microseconds"] = int(gap[2])
    if stamp := lines.value(prefix + r"Maximum Gap Timestamp: (.+)"):
        timing["maximum_gap_timestamp"] = stamp
    return timing


def _timestamps(lines: Lines, interfaces: dict[str, InterfaceEntry]) -> None:
    seen: set[str] = set()
    while lines.rows:
        row = lines.expect(INDEXED_INTERFACE)
        name = interface(row)
        entry = interfaces.get(name)
        if name in seen or not entry or entry["index"] != int(row[2]):
            raise ValueError(f"Unmatched or duplicate timestamp interface: {row[0]}")
        seen.add(name)
        before = len(lines.rows)
        if rx := _timing(lines, "RX"):
            entry["rx_timing"] = rx
        if tx := _timing(lines, "TX"):
            entry["tx_timing"] = tx
        if len(lines.rows) == before:
            raise ValueError(f"Expected timestamps after {row[0]}: {lines.next_line}")


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>active|standby|\d+) "
    r"bp active counters interface isis",
    doc_template="show platform software cpm switch <switch> bp active "
    "counters interface isis",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>\S+) b0 counters interface isis",
    doc_template="show platform software cpm switch <switch> b0 "
    "counters interface isis",
)
class ShowPlatformSoftwareCpmCountersInterfaceIsisParser(
    BaseParser[
        ShowPlatformSoftwareCpmCountersInterfaceIsisResult,
        "ShowPlatformSoftwareCpmCountersInterfaceIsisResultWithNulls",
    ]
):
    """Read CPM IS-IS interface counters and timestamps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ISIS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmCountersInterfaceIsisResult:
        """Parse CPM IS-IS interface counters and timestamps."""
        lines = counter_lines(output, "isis")
        result = ShowPlatformSoftwareCpmCountersInterfaceIsisResult(interfaces={})
        while row := lines.take(INDEXED_INTERFACE):
            if lines.next_line.startswith("ISIS "):
                lines.rows.appendleft(row[0])
                break
            entry = InterfaceEntry(index=int(row[2]), **counters(lines))
            add(result["interfaces"], interface(row), entry, row[0])
        if not result["interfaces"]:
            raise ValueError(f"Expected an IS-IS interface: {lines.next_line}")
        if now := lines.value(r"Timestamp Now: (.+)"):
            result["timestamp_now"] = now
        _timestamps(lines, result["interfaces"])
        return result
