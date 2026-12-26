"""Parse IOS-XE QFP interface statistics and drop summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_interface_all_statistics import (  # noqa: E501
        ShowQfpInterfaceAllStatisticsResultWithNulls,
    )


TrafficType = Annotated[str, SchemaDoc("Traffic classification as printed.")]
DropReason = Annotated[str, SchemaDoc("Interface packet drop reason.")]


class Traffic(TypedDict, total=False):
    """Packet and octet counts."""

    packets: int
    octets: int


class InterfaceDrops(TypedDict, total=False):
    """Interface receive and transmit drops."""

    rx_pkts: int
    tx_pkts: int


class DropSummary(TypedDict):
    """Summary scope and interface counters."""

    notes: NotRequired[list[str]]
    interfaces: dict[InterfaceName, InterfaceDrops]


class ShowQfpInterfaceAllStatisticsResult(TypedDict, total=False):
    """QFP traffic, drops by reason, and per-interface drop summary."""

    receive_stats: dict[TrafficType, Traffic]
    transmit_stats: dict[TrafficType, Traffic]
    input_drop_stats: dict[DropReason, Traffic]
    output_drop_stats: dict[DropReason, Traffic]
    drop_stats_summary: DropSummary


def _lines(output: str) -> Lines:
    """Preserve counter positions when an interface wraps onto its own line."""
    rows: list[str] = []
    for raw in cli_lines(output, aligned=True):
        row = raw.lstrip()
        if (
            rows
            and INTERFACE_NAME_RE.fullmatch(rows[-1])
            and re.fullmatch(rf"{NUMBER}(?:\s+{NUMBER})?", row)
        ):
            name = rows.pop()
            row = (name + " ").ljust(len(raw) - len(row)) + row
        rows.append(row)
    return Lines.from_rows(rows)


def _row(lines: Lines, first_end: int) -> tuple[str, str, str | None, str | None]:
    """Locate a lone counter by the right edge of the first count column."""
    pattern = rf"(\S+)\s+{NUMBER}\s+{NUMBER}"
    if match := lines.take(pattern):
        return match[0], match[1], match[2], match[3]
    single = lines.expect(rf"(\S+)\s+{NUMBER}")
    if len(single[0]) <= first_end:
        return single[0], single[1], single[2], None
    return single[0], single[1], None, single[2]


def _traffic(lines: Lines, header: re.Match[str]) -> dict[str, Traffic]:
    lines.expect("-+")
    traffic: dict[str, Traffic] = {}
    while lines.rows and not re.fullmatch("-+", lines.next_line):
        row = _row(lines, header.end(1))
        counts = Traffic()
        if row[2]:
            counts["packets"] = int(row[2])
        if row[3]:
            counts["octets"] = int(row[3])
        add(traffic, row[1], counts, row[0])
    if not traffic:
        raise ValueError(f"Missing traffic counters: {lines.next_line}")
    lines.expect("-+")
    return traffic


def _summary(lines: Lines) -> DropSummary:
    summary = DropSummary(interfaces={})
    if note := lines.take(r"note:\s+1\) (.+)"):
        first = note[1]
        if first.endswith("PAL"):
            first += " " + lines.expect(r"reads the interface stats\.")[0]
        notes = [first]
        if second := lines.take(r"2\) (.+)"):
            notes.append(second[1])
        summary["notes"] = notes
    header = lines.expect(r"Interface\s+(Rx Pkts)\s+Tx Pkts")
    lines.expect("-+")
    while lines.rows:
        row = _row(lines, header.end(1))
        interface = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        drops = InterfaceDrops()
        if row[2]:
            drops["rx_pkts"] = int(row[2])
        if row[3]:
            drops["tx_pkts"] = int(row[3])
        add(summary["interfaces"], interface, drops, row[0])
    if not summary["interfaces"]:
        raise ValueError("Missing drop summary counters")
    return summary


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active interface all statistics drop_summary",
)
@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active "
    "interface all statistics drop_summary subinterface clear_drop",
)
@register(OS.CISCO_IOSXE, "show platform hardware qfp active interface all statistics")
class ShowQfpInterfaceAllStatisticsParser(
    BaseParser[
        ShowQfpInterfaceAllStatisticsResult,
        "ShowQfpInterfaceAllStatisticsResultWithNulls",
    ]
):
    """Parse QFP interface statistics and drop summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpInterfaceAllStatisticsResult:
        """Read the reported sections, including standalone drop summaries."""
        lines = _lines(output)
        lines.take("-+")
        result = ShowQfpInterfaceAllStatisticsResult()
        if header := lines.take(r"Receive Stats\s+(Packets)\s+Octets"):
            result["receive_stats"] = _traffic(lines, header)
        if header := lines.take(r"Transmit Stats\s+(Packets)\s+Octets"):
            result["transmit_stats"] = _traffic(lines, header)
        if header := lines.take(r"Input Drop Stats\s+(Packets)\s+Octets"):
            result["input_drop_stats"] = _traffic(lines, header)
        if header := lines.take(r"Output Drop Stats\s+(Packets)\s+Octets"):
            result["output_drop_stats"] = _traffic(lines, header)
        if lines.take("Drop Stats Summary:"):
            result["drop_stats_summary"] = _summary(lines)
        lines.finish()
        if not result:
            raise ValueError("Missing QFP interface statistics")
        return result
