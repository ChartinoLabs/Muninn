"""Parse IOS-XE CPM punt and injection counters and timestamps."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    is_placeholder,
)
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.patterns import SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_switch_counters_punt_inject import (  # noqa: E501
        ShowPlatformSoftwareCpmSwitchCountersPuntInjectResultWithNulls,
    )


TrafficType = Annotated[str, SchemaDoc("Traffic type from the counter table.")]
TrafficName = Annotated[str, SchemaDoc("Traffic name in the timestamp report.")]
Direction = Annotated[str, SchemaDoc("Traffic direction.")]
TimestampIndex = Annotated[str, SchemaDoc("Bracketed timestamp slot.")]


class Counts(TypedDict, total=False):
    """Injected and punted counts for one counter group."""

    inject: int
    punt: int


class TrafficCounters(TypedDict):
    """Packet and drop counts for one traffic type."""

    packets: Counts
    drop: Counts


class Timing(TypedDict, total=False):
    """Recent timestamps and maximum gap for one direction."""

    timestamps: dict[TimestampIndex, str]
    maximum_time_gap_seconds: int
    maximum_time_gap_microseconds: int
    maximum_gap_timestamp: str


class ShowPlatformSoftwareCpmSwitchCountersPuntInjectResult(TypedDict):
    """Traffic counters and optional timing report."""

    traffic_types: dict[TrafficType, TrafficCounters]
    timestamp_now: NotRequired[str]
    timing: NotRequired[dict[TrafficName, dict[Direction, Timing]]]


def _counts(inject: str | None, punt: str | None) -> Counts:
    entry: Counts = {}
    if inject:
        entry["inject"] = int(inject)
    if punt:
        entry["punt"] = int(punt)
    return entry


def _traffic(lines: Lines) -> dict[str, TrafficCounters]:
    lines.expect(r"Traffic Type\s+PACKETS\s+DROP")
    lines.expect(r"\s*INJECT\s+\|\s+PUNT\s+INJECT\s+\|\s+PUNT")
    width = len(lines.expect(SEPARATOR_DASH_SPACE)[0])
    traffic: dict[str, TrafficCounters] = {}
    pattern = re.compile(r"(\S+(?:\s+\S+)?)" + rf"\s+{NUMBER}" * 4)
    while lines.rows and ":" not in lines.next_line:
        # The four counters are right-aligned under the end of each rule.
        line = lines.rows.popleft()
        if lines.next_line.startswith(" " * 10) and "  " not in line:
            line += lines.rows.popleft()
        shift = max(0, len(line) - width)
        if len(line) < 24 and not pattern.fullmatch(line):
            raise ValueError(f"Invalid traffic counters: {line}")
        row = match_columns(
            pattern, line, [0, 10 + shift, 24 + shift, 40 + shift, 57 + shift]
        )
        counts = TrafficCounters(
            packets=_counts(row[2], row[3]), drop=_counts(row[4], row[5])
        )
        add(traffic, row[1], counts, line)
    if not traffic:
        raise ValueError("Missing traffic counters")
    return traffic


def _gap(entry: Timing, row: re.Match[str]) -> None:
    gap = re.fullmatch(
        rf"Maximum Time Gap:\s*{NUMBER}\s+sec,\s*{NUMBER}\s*usec", row[3]
    )
    if gap:
        if gap[1]:
            entry["maximum_time_gap_seconds"] = int(gap[1])
        if gap[2]:
            entry["maximum_time_gap_microseconds"] = int(gap[2])
    elif stamp := re.fullmatch(r"Maximum Gap Timestamp:\s*(.*)", row[3]):
        if not is_placeholder(stamp[1]):
            entry["maximum_gap_timestamp"] = stamp[1]
    else:
        raise ValueError(f"Invalid timing row: {row[0]}")


def _timing(lines: Lines) -> dict[str, dict[str, Timing]]:
    timing: dict[str, dict[str, Timing]] = {}
    seen: set[tuple[str, str, str]] = set()
    while lines.rows:
        row = lines.expect(r"(\S+)\s+(\S+)\s+(.+)")
        entry = timing.setdefault(row[1], {}).setdefault(row[2], {})
        stamp = re.fullmatch(r"Timestamp:\s*(.*?)\s+\[(\d+)\]", row[3])
        label = stamp[2] if stamp else row[3].partition(":")[0]
        key = (row[1], row[2], label)
        if key in seen:
            raise ValueError(f"Duplicate timing row: {row[0]}")
        seen.add(key)
        if stamp:
            if not is_placeholder(stamp[1]):
                entry.setdefault("timestamps", {})[stamp[2]] = stamp[1]
        else:
            _gap(entry, row)
    return timing


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>[^\s|]+) b0 counters punt-inject",
    doc_template="show platform software cpm switch <switch> b0 counters punt-inject",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>[^\s|]+) bp (?P<bp>[^\s|]+)"
    " counters punt-inject",
    doc_template="show platform software cpm switch <switch> bp <bp>"
    " counters punt-inject",
)
class ShowPlatformSoftwareCpmSwitchCountersPuntInjectParser(
    BaseParser[
        ShowPlatformSoftwareCpmSwitchCountersPuntInjectResult,
        "ShowPlatformSoftwareCpmSwitchCountersPuntInjectResultWithNulls",
    ]
):
    """Parse CPM punt and injection counters and timestamps on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareCpmSwitchCountersPuntInjectResult:
        """Keep timing slots by their printed indices, including wrapped sequences."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        result = ShowPlatformSoftwareCpmSwitchCountersPuntInjectResult(
            traffic_types=_traffic(lines)
        )
        if now := lines.value(r"Timestamp Now:\s*(.*)"):
            result["timestamp_now"] = now
        if lines.rows:
            result["timing"] = _timing(lines)
        return result
