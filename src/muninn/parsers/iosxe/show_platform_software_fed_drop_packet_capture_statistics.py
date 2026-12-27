"""Parse IOS-XE packet capture drops by trap."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, table, values
from ._fields import CELL, add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_drop_packet_capture_statistics import (  # noqa: E501
        ShowPlatformSoftwareFedDropPacketCaptureStatisticsResultWithNulls,
    )

TrapId = Annotated[str, SchemaDoc("Trap number.")]


class Trap(TypedDict, total=False):
    """Trap description, dropped packet count, and rate."""

    description: str
    dropped_packets: int
    rate: int


class ShowPlatformSoftwareFedDropPacketCaptureStatisticsResult(TypedDict):
    """Packet capture drops by trap."""

    traps: dict[TrapId, Trap]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) drop "
    r"packet-capture statistics",
    doc_template=(
        "show platform software fed switch <switch> drop packet-capture statistics"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) drop "
    r"packet-capture statistics",
    doc_template="show platform software fed <mode> drop packet-capture statistics",
)
class ShowPlatformSoftwareFedDropPacketCaptureStatisticsParser(
    BaseParser[
        ShowPlatformSoftwareFedDropPacketCaptureStatisticsResult,
        "ShowPlatformSoftwareFedDropPacketCaptureStatisticsResultWithNulls",
    ]
):
    """Parse packet capture drops by trap."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedDropPacketCaptureStatisticsResult:
        """Read packet capture drops by trap."""
        lines = report(output)
        header = lines.expect(r"Trap\s+Description\s+Dropped Pkts\s+Rate")
        result = ShowPlatformSoftwareFedDropPacketCaptureStatisticsResult(traps={})
        for row in table(
            lines,
            rf"(\d+)\s+(?P<description>.+?)\s+(?P<dropped_packets>{CELL})\s+(?P<rate>{CELL})",
            starts=tuple(header[0].index(label) for label in ("Dropped Pkts", "Rate")),
        ):
            entry = cast(Trap, values(row, "dropped_packets", "rate"))
            add(result["traps"], row[1], entry, row[0])
        return result
