"""Parse IOS-XE QFP interface packet and octet statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import (
    ReportHeader,
    add,
    cli_lines,
    report_header,
)
from ._inspect import counters
from ._security import NUMBER, Lines, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_interface_if_name_statistics import (  # noqa: E501
        ShowQfpInterfaceStatisticsResultWithNulls,
    )


TrafficType = Annotated[str, SchemaDoc("Traffic category in the statistics table.")]


class TrafficCounts(TypedDict, total=False):
    """Counters for a traffic category."""

    packets: int
    octets: int


class ShowQfpInterfaceStatisticsResult(ReportHeader):
    """Platform handle, traffic counters, and drop reporting status."""

    platform_handle: NotRequired[int]
    receive_stats: NotRequired[dict[TrafficType, TrafficCounts]]
    transmit_stats: NotRequired[dict[TrafficType, TrafficCounts]]
    input_drop_stats_enabled: NotRequired[bool]
    output_drop_stats_enabled: NotRequired[bool]


def traffic_counts(lines: Lines, header: re.Match[str]) -> dict[str, TrafficCounts]:
    """Read a QFP packets and octets table up to the next divider."""
    lines.expect("-+")
    columns = "Type".ljust(header.start(1)) + header[0][header.start(1) :]
    stats: dict[str, TrafficCounts] = {}
    while lines.rows and not re.fullmatch("-+", lines.next_line):
        row = lines.expect(rf"(\S+)(?:\s+{NUMBER}){{0,2}}")
        text = row[0]
        if text == row[1]:
            wrapped = lines.take(rf"{NUMBER}\s+{NUMBER}")
            if not wrapped:
                raise ValueError(f"Missing traffic counters: {text}")
            text += " " + wrapped[0]
        _, packets, octets = table_fields(text, columns)
        entry = TrafficCounts(**counters(packets=packets, octets=octets))
        add(stats, row[1], entry, row[0])
    if not stats:
        raise ValueError("Missing traffic counts")
    return stats


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) interface if-name "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) statistics",
    doc_template=(
        "show platform hardware qfp <status> interface if-name <interface> statistics"
    ),
)
class ShowQfpInterfaceStatisticsParser(
    BaseParser[
        ShowQfpInterfaceStatisticsResult, "ShowQfpInterfaceStatisticsResultWithNulls"
    ]
):
    """Parse QFP interface packet and octet statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpInterfaceStatisticsResult:
        """Read QFP interface packet and octet statistics."""
        rows = cli_lines(output)
        header = report_header(rows)
        lines = Lines.from_rows(rows)
        result = ShowQfpInterfaceStatisticsResult(**header)
        if (handle := lines.number(r"Platform Handle (.+)")) is not None:
            result["platform_handle"] = handle
        lines.expect("-+")
        if heading := lines.take(r"Receive Stats\s+(Packets)\s+(Octets)"):
            result["receive_stats"] = traffic_counts(lines, heading)
            lines.take("-+")
        if heading := lines.take(r"Transmit Stats\s+(Packets)\s+(Octets)"):
            result["transmit_stats"] = traffic_counts(lines, heading)
            lines.take("-+")
        if lines.take(r"Input Drop Stats\s+Packets\s+Octets"):
            lines.expect("-+")
            lines.expect("Ingress Drop stats are not enabled on this interface")
            result["input_drop_stats_enabled"] = False
            lines.take("-+")
        if lines.take(r"Output Drop Stats\s+Packets\s+Octets"):
            lines.expect("-+")
            lines.expect("The Egress Drop stats are not enabled on this interface")
            result["output_drop_stats_enabled"] = False
        lines.finish()
        return result
