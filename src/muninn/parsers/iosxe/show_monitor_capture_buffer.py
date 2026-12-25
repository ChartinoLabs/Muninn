"""Parse IOS-XE buffer and capture file packet summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER, UNSET
from ._fields import add, cli_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_monitor_capture_buffer import (
        ShowMonitorCaptureBufferResultWithNulls,
    )

PacketNumber = Annotated[str, SchemaDoc("Packet number in the capture.")]


class Packet(TypedDict):
    """Packet summary with the complete protocol-specific information column."""

    time: NotRequired[str]
    source: str
    destination: str
    protocol: str
    length: NotRequired[int]
    info: NotRequired[str]


class ShowMonitorCaptureBufferResult(TypedDict):
    """Packet summaries by printed packet number."""

    packets: dict[PacketNumber, Packet]


_PACKET = re.compile(
    rf"(\d+)\s+(\d+\.\d+|{PLACEHOLDER})\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s+({NUMBER})(?:\s+(.+))?"
)


@register(
    OS.CISCO_IOSXE,
    r"show monitor capture file (?P<path>[^\s|]+)",
    doc_template="show monitor capture file <path>",
)
@register(
    OS.CISCO_IOSXE,
    r"show monitor capture (?P<name>(?!file\s)[^\s|]+) buffer(?: brief)?",
    doc_template="show monitor capture <name> buffer [brief]",
)
class ShowMonitorCaptureBufferParser(
    BaseParser[
        ShowMonitorCaptureBufferResult, "ShowMonitorCaptureBufferResultWithNulls"
    ]
):
    """Parse IOS-XE buffer and capture file packet summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMonitorCaptureBufferResult:
        """Preserve timestamp precision and gaps in the packet numbers."""
        result = ShowMonitorCaptureBufferResult(packets={})
        for line in cli_lines(output):
            if re.fullmatch(
                r"Starting the packet display \.+ Press Ctrl \+ Shift \+ 6 to exit",
                line,
            ):
                continue
            match = _PACKET.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid packet summary: {line}")
            number, time, source, destination, protocol, length, info = match.groups()
            packet = Packet(
                source=source,
                destination=destination,
                protocol=protocol,
            )
            if time.casefold() not in UNSET:
                packet["time"] = time
            if length.isdecimal():
                packet["length"] = int(length)
            if info and info.lower() not in UNSET:
                packet["info"] = info
            add(result["packets"], number, packet, line)
        if not result["packets"]:
            raise ValueError("Missing packet summaries")
        return result
