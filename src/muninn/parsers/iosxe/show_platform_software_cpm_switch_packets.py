"""Parse IOS-XE CPM packet dumps."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    cli_lines,
    is_placeholder,
    named_blocks,
)
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_cpm_switch_packets import (
        ShowPlatformSoftwareCpmSwitchPacketsResultWithNulls,
    )


class Packet(TypedDict):
    """Timestamp and hexadecimal rows in their printed order."""

    timestamp: NotRequired[str]
    data: list[str]


class ShowPlatformSoftwareCpmSwitchPacketsResult(TypedDict):
    """Last packets of a given traffic type and direction."""

    packet_count: NotRequired[int]
    traffic_type: NotRequired[str]
    direction: NotRequired[str]
    packets: dict[SequenceNumber, Packet]


_PACKET = re.compile(r"Packet\s*::\s*(\d+)")
_HEX_ROW = re.compile(r"(?:[0-9a-fA-F]{4}\s+)*[0-9a-fA-F]{2}(?:[0-9a-fA-F]{2})?")


def _packet(number: str, rows: list[str]) -> Packet:
    packet = Packet(data=rows)
    if rows and re.fullmatch(r"\w+\s+\d+\s+\d+:\d+:\d+\.\d+", rows[0]):
        packet["timestamp"] = rows.pop(0)
    elif rows and is_placeholder(rows[0]):
        rows.pop(0)
    if not rows:
        raise ValueError(f"Missing data for Packet :: {number}")
    for line in rows:
        if not _HEX_ROW.fullmatch(line):
            raise ValueError(f"Invalid packet data: {line}")
    return packet


@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>[^\s|]+) b0"
    r" packets (?P<traffic_type>[^\s|]+) (?P<direction>[^\s|]+)",
    doc_template="show platform software cpm switch <switch> b0"
    " packets <traffic-type> <direction>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software cpm switch (?P<switch>[^\s|]+) bp (?P<bp>[^\s|]+)"
    r" packets (?P<traffic_type>[^\s|]+) (?P<direction>[^\s|]+)",
    doc_template="show platform software cpm switch <switch> bp <bp>"
    " packets <traffic-type> <direction>",
)
class ShowPlatformSoftwareCpmSwitchPacketsParser(
    BaseParser[
        ShowPlatformSoftwareCpmSwitchPacketsResult,
        "ShowPlatformSoftwareCpmSwitchPacketsResultWithNulls",
    ]
):
    """Parse CPM packet dumps on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareCpmSwitchPacketsResult:
        """Preserve the packet numbers, timestamps, and all hex words."""
        lines = Lines.from_rows(cli_lines(output))
        header = lines.expect(rf"=+Last\s+{NUMBER}\s+({CELL})\s+({CELL})\s+Packets=+")
        blocks = named_blocks(lines.rows, _PACKET)
        result = ShowPlatformSoftwareCpmSwitchPacketsResult(
            packets={number: _packet(number, rows) for number, rows in blocks.items()},
        )
        if header[1]:
            result["packet_count"] = int(header[1])
        if not is_placeholder(header[2]):
            result["traffic_type"] = header[2]
        if not is_placeholder(header[3]):
            result["direction"] = header[3]
        return result
