"""Parse IOS-XE filtered punt packet captures."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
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
    punt_status,
)
from ._fields import add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_punt_packet_capture_brief import (  # noqa: E501
        ShowPlatformSoftwareFedPuntPacketCaptureBriefResultWithNulls,
    )


class MetaHeader(TypedDict, total=False):
    """Forwarding metadata."""

    next_header: str
    forward_header: str
    ssp: str
    dsp: str
    slp: str
    dlp: str


class Ipv6(TypedDict, total=False):
    """IPv6 header."""

    dest_ip: str
    src_ip: str
    next_header: str
    payload_len: int
    hop_count: int


class Arp(TypedDict, total=False):
    """ARP operation and addresses."""

    opcode: str
    opcode_name: str
    src_mac: str
    dest_mac: str
    src_ip: str
    dest_ip: str


class Icmp(TypedDict, total=False):
    """ICMP message type and code."""

    icmp_type: str
    code: str


class Packet(TypedDict):
    """Packet headers for the captured network protocol."""

    timestamp: str
    interface: PacketInterface
    misc_info: Metadata
    ce: NotRequired[Ethernet]
    meta: NotRequired[MetaHeader]
    ether: Ethernet
    ipv4: NotRequired[Ipv4]
    icmp: NotRequired[Icmp]
    ipv6: NotRequired[Ipv6]
    arp: NotRequired[Arp]


class ShowPlatformSoftwareFedPuntPacketCaptureBriefResult(TypedDict):
    """Punt packets by packet number with optional capture status."""

    status: NotRequired[CaptureStatus]
    packets: dict[PacketNumber, Packet]


def _meta(lines: Lines) -> MetaHeader:
    first = lines.expect(
        r"meta\s+hdr : Nxt\. Hdr: (?P<next_header>\S+), "
        r"Fwd\. Hdr: (?P<forward_header>\S+), SSP: (?P<ssp>\S+)"
    )
    last = lines.expect(
        r"meta\s+hdr : DSP: (?P<dsp>\S+), SLP: (?P<slp>\S+), DLP: (?P<dlp>\S+)"
    )
    return cast(MetaHeader, values(first) | values(last))


def _ipv6(lines: Lines) -> Ipv6:
    dest = lines.expect(r"ipv6\s+hdr : dest ip: (?P<dest_ip>\S+)")
    src = lines.expect(r"ipv6\s+hdr : src ip\s*: (?P<src_ip>\S+)")
    details = lines.expect(
        r"ipv6\s+hdr : payload len: (?P<payload_len>\S+), "
        r"hop count: (?P<hop_count>\S+), next hdr: (?P<next_header>\S+)"
    )
    return cast(
        Ipv6, values(dest) | values(src) | values(details, "payload_len", "hop_count")
    )


def _arp(lines: Lines) -> Arp:
    operation = lines.expect(
        r"arp\s+hdr : opcode: (?P<opcode>\S+) \((?P<opcode_name>.+)\), "
        r"src mac: (?P<src_mac>\S+) dest mac: (?P<dest_mac>\S+)"
    )
    addresses = lines.expect(
        r"arp\s+hdr : src ip: (?P<src_ip>\S+), dest ip: (?P<dest_ip>\S+)"
    )
    return cast(Arp, values(operation) | values(addresses))


def _packet(lines: Lines, timestamp: str) -> Packet:
    ports = packet_interface(lines)
    info = metadata(lines)
    ce = lines.take(
        r"CE\s+hdr : dest mac: (?P<dest_mac>\S+), "
        rf"src mac: (?P<src_mac>\S+), ethertype: (?P<ethertype>{HEX})"
    )
    packet = Packet(
        timestamp=timestamp,
        interface=ports,
        misc_info=info,
        ether=Ethernet(),
    )
    if ce:
        packet["ce"] = cast(Ethernet, values(ce))
    if lines.next_line.startswith("meta"):
        packet["meta"] = _meta(lines)
    packet["ether"] = ethernet(lines)
    if lines.next_line.startswith("ipv4"):
        packet["ipv4"] = ipv4(lines)
        if icmp := lines.take(
            r"icmp\s+hdr : icmp type: (?P<icmp_type>\S+), code: (?P<code>\S+)"
        ):
            packet["icmp"] = cast(Icmp, values(icmp))
    elif lines.next_line.startswith("ipv6"):
        packet["ipv6"] = _ipv6(lines)
    elif lines.next_line.startswith("arp"):
        packet["arp"] = _arp(lines)
    return packet


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt "
    r"packet-capture display-filter (?P<key>[^\s|]+) brief",
    doc_template=(
        "show platform software fed switch <switch> punt "
        "packet-capture display-filter <key> brief"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt "
    r"packet-capture display-filter (?P<key>[^\s|]+) brief",
    doc_template=(
        "show platform software fed <mode> punt packet-capture "
        "display-filter <key> brief"
    ),
)
class ShowPlatformSoftwareFedPuntPacketCaptureBriefParser(
    BaseParser[
        ShowPlatformSoftwareFedPuntPacketCaptureBriefResult,
        "ShowPlatformSoftwareFedPuntPacketCaptureBriefResultWithNulls",
    ]
):
    """Parse filtered punt packet captures."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPuntPacketCaptureBriefResult:
        """Read filtered punt packet captures."""
        lines = report(output)
        result = ShowPlatformSoftwareFedPuntPacketCaptureBriefResult(packets={})
        if lines.next_line.lower().startswith("punt packet capturing:"):
            result["status"] = punt_status(lines)
        while lines.rows:
            row = lines.expect(r"-+ Punt Packet Number: (\d+), Timestamp: (.+) -+")
            add(result["packets"], row[1], _packet(lines, row[2]), row[0])
        if not result["packets"]:
            raise ValueError("Missing punt packets")
        return result
