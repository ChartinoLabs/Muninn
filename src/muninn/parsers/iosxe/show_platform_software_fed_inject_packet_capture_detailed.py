"""Parse IOS-XE detailed inject packet captures."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, report, values
from ._fed_punt_capture import (
    CaptureStatus,
    Ethernet,
    Ipv4,
    Metadata,
    PacketInterface,
    PacketNumber,
    ethernet,
    ipv4,
    metadata,
    packet_interface,
)
from ._fields import add
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_inject_packet_capture_detailed import (  # noqa: E501
        ShowPlatformSoftwareFedInjectPacketCaptureDetailedResultWithNulls,
    )

DescriptorField = Annotated[str, SchemaDoc("Doppler frame descriptor field name.")]


class Udp(TypedDict, total=False):
    """UDP port numbers."""

    dest_port: int
    src_port: int


class Packet(TypedDict):
    """Injected packet headers, data, and Doppler frame descriptor."""

    timestamp: str
    interface: PacketInterface
    metadata: Metadata
    ether: Ethernet
    ipv4: NotRequired[Ipv4]
    udp: NotRequired[Udp]
    packet_data_length_bytes: NotRequired[int]
    packet_data_hex: NotRequired[list[str]]
    doppler_frame_descriptor: NotRequired[dict[DescriptorField, str]]
    descriptor_hex: NotRequired[list[str]]


class ShowPlatformSoftwareFedInjectPacketCaptureDetailedResult(TypedDict):
    """Inject capture settings and packets by number."""

    status: CaptureStatus
    capture_filter: NotRequired[str]
    packets: dict[PacketNumber, Packet]


def _dump(lines: Lines) -> list[str]:
    words: list[str] = []
    while row := lines.take(r"[\dA-Fa-f]+(?:\s+[\dA-Fa-f]+)*"):
        words.extend(row[0].split())
    if not words:
        raise ValueError(f"Missing hex dump at {lines.next_line}")
    return words


def _descriptor(lines: Lines) -> dict[str, str]:
    fields: dict[str, str] = {}
    pair = rf"(\w+)\s*=\s*({HEX}|\d+)"
    while row := lines.take(pair + r"\s+" + pair):
        add(fields, row[1], row[2], row[0])
        add(fields, row[3], row[4], row[0])
    if not fields:
        raise ValueError(f"Missing descriptor fields at {lines.next_line}")
    return fields


def _packet(lines: Lines, timestamp: str) -> Packet:
    packet = Packet(
        timestamp=timestamp,
        interface=packet_interface(lines),
        metadata=metadata(lines),
        ether=ethernet(lines),
    )
    if lines.next_line.startswith("ipv4"):
        packet["ipv4"] = ipv4(lines)
    if udp := lines.take(
        r"udp\s+hdr : dest port: (?P<dest_port>\S+), src port: (?P<src_port>\S+)"
    ):
        packet["udp"] = cast(Udp, values(udp, "dest_port", "src_port"))
    if length := lines.take(rf"Packet Data Hex-Dump \(length: {NUMBER} bytes\) :"):
        if length[1]:
            packet["packet_data_length_bytes"] = int(length[1])
        packet["packet_data_hex"] = _dump(lines)
    if lines.take("Doppler Frame Descriptor :"):
        packet["doppler_frame_descriptor"] = _descriptor(lines)
    if lines.take("Doppler Frame Descriptor Hex-Dump :"):
        packet["descriptor_hex"] = _dump(lines)
    return packet


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) inject "
    r"packet-capture detailed",
    doc_template="show platform software fed <mode> inject packet-capture detailed",
)
class ShowPlatformSoftwareFedInjectPacketCaptureDetailedParser(
    BaseParser[
        ShowPlatformSoftwareFedInjectPacketCaptureDetailedResult,
        "ShowPlatformSoftwareFedInjectPacketCaptureDetailedResultWithNulls",
    ]
):
    """Parse detailed inject packet captures."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedInjectPacketCaptureDetailedResult:
        """Read detailed inject packet captures."""
        lines = report(output)
        state = lines.expect(
            r"Inject packet capturing: (?P<packet_capturing>\S+)\. "
            r"Buffer wrapping: (?P<buffer_wrapping>\S+)"
        )
        counts = lines.expect(
            r"Total captured so far: (?P<total_captured_packets>\S+) packets\. "
            r"Capture capacity\s*: (?P<capture_capacity_packets>\S+) packets"
        )
        status = values(state) | values(
            counts, "total_captured_packets", "capture_capacity_packets"
        )
        result = ShowPlatformSoftwareFedInjectPacketCaptureDetailedResult(
            status=cast(CaptureStatus, status), packets={}
        )
        if capture_filter := lines.value(r'Capture filter\s*: "(.*)"'):
            result["capture_filter"] = capture_filter
        while lines.rows:
            row = lines.expect(r"-+ Inject Packet Number: (\d+), Timestamp: (.+) -+")
            add(result["packets"], row[1], _packet(lines, row[2]), row[0])
        if not result["packets"]:
            raise ValueError("Missing inject packets")
        return result
