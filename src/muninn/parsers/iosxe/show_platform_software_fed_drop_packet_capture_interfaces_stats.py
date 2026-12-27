"""Parse IOS-XE packet capture drops by interface."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._fed_punt import HEX, report, table, values
from ._fields import CELL, add
from ._lisp_reports import table_lines
from ._security import PLACEHOLDER, Lines
from ._timing import interface

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_drop_packet_capture_interfaces_stats import (  # noqa: E501
        ShowPlatformSoftwareFedDropPacketCaptureInterfacesStatsResultWithNulls,
    )


class DropCounters(TypedDict, total=False):
    """Interface ID and dropped packet count."""

    if_id: str
    dropped_packets: int


class ShowPlatformSoftwareFedDropPacketCaptureInterfacesStatsResult(TypedDict):
    """Packet capture drops by interface."""

    interfaces: dict[InterfaceName, DropCounters]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) drop "
    r"packet-capture interfaces-stats",
    doc_template=(
        "show platform software fed switch <switch> drop "
        "packet-capture interfaces-stats"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) drop "
    r"packet-capture interfaces-stats",
    doc_template=(
        "show platform software fed <mode> drop packet-capture interfaces-stats"
    ),
)
class ShowPlatformSoftwareFedDropPacketCaptureInterfacesStatsParser(
    BaseParser[
        ShowPlatformSoftwareFedDropPacketCaptureInterfacesStatsResult,
        "ShowPlatformSoftwareFedDropPacketCaptureInterfacesStatsResultWithNulls",
    ]
):
    """Parse packet capture drops by interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedDropPacketCaptureInterfacesStatsResult:
        """Read packet capture drops by interface."""
        lines = report(output)
        header = lines.expect(r"Interface\s+If id\s+Dropped Pkts")[0]
        width = header.index("If id")
        rows = [re.sub(rf"^(\S{{{width}}})(?=0x)", r"\1 ", line) for line in lines.rows]
        result = ShowPlatformSoftwareFedDropPacketCaptureInterfacesStatsResult(
            interfaces={}
        )
        for row in table(
            Lines.from_rows(list(table_lines(rows, width))),
            rf"(\S+)\s+(?P<if_id>{HEX}|{PLACEHOLDER})(?:\s+(?P<dropped_packets>{CELL}))?",
            starts=(width, header.index("Dropped Pkts")),
        ):
            entry = cast(DropCounters, values(row, "dropped_packets"))
            add(result["interfaces"], interface(row[1]), entry, row[0])
        return result
