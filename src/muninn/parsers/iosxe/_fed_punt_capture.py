"""Shared headers in IOS-XE FED packet captures."""

from typing import Annotated, TypedDict, cast

from muninn.schema import SchemaDoc

from ._fed_punt import HEX, values
from ._security import NUMBER, Lines
from ._timing import interface

PacketNumber = Annotated[str, SchemaDoc("Capture packet number.")]


class CaptureStatus(TypedDict, total=False):
    """Punt capture state, capacity, and size limits."""

    packet_capturing: str
    buffer_wrapping: str
    total_captured_packets: int
    capture_capacity_packets: int
    max_meta_header_size_bytes: int
    max_packet_data_size_bytes: int


class PacketInterface(TypedDict, total=False):
    """Physical and PAL interface names and identifiers."""

    phy: str
    phy_if_id: str
    pal: str
    pal_if_id: str


class Metadata(TypedDict, total=False):
    """Punt or inject cause and link type."""

    cause: str
    cause_name: str
    sub_cause: str
    sub_cause_name: str
    q_no: str
    linktype: str
    linktype_id: str


class Ethernet(TypedDict, total=False):
    """MAC addresses and EtherType."""

    dest_mac: str
    src_mac: str
    ethertype: str
    ethertype_name: str
    vlan: int


class Ipv4(TypedDict, total=False):
    """IPv4 header."""

    dest_ip: str
    src_ip: str
    protocol: str
    protocol_name: str
    packet_len: int
    ttl: int


def punt_status(lines: Lines) -> CaptureStatus:
    """Read the status also printed before filtered packets."""
    state = lines.expect(
        r"(?i)punt packet capturing: (?P<packet_capturing>\S+)\. "
        r"buffer wrapping: (?P<buffer_wrapping>\S+)"
    )
    status = values(state)
    for label, key, unit in (
        ("total captured so far", "total_captured_packets", "packet"),
        ("capture capacity", "capture_capacity_packets", "packet"),
        (r"max\. meta header size", "max_meta_header_size_bytes", "byte"),
        (r"max\. packet data size", "max_packet_data_size_bytes", "byte"),
    ):
        if row := lines.take(rf"(?i){label}\s*:\s*{NUMBER} {unit}\(s\)"):
            if row[1]:
                status[key] = int(row[1])
    return cast(CaptureStatus, status)


def packet_interface(lines: Lines) -> PacketInterface:
    """Read interface IDs even when the interface name is blank."""
    row = lines.expect(
        r"interface\s*:\s*(?:phy:\s*(?P<phy>\S+)?\s*"
        rf"\[if-id: (?P<phy_if_id>{HEX})\], )?pal:\s*(?P<pal>\S+)?\s*"
        rf"\[if-id: (?P<pal_if_id>{HEX})\]"
    )
    entry = cast(PacketInterface, values(row))
    if "phy" in entry:
        entry["phy"] = interface(entry["phy"])
    if "pal" in entry:
        entry["pal"] = interface(entry["pal"])
    return entry


def metadata(lines: Lines) -> Metadata:
    """Read cause codes and any bracketed descriptions."""
    row = lines.expect(
        r"(?:misc info|metadata)\s*:\s*cause: (?P<cause>\d+) "
        r"\[(?P<cause_name>[^]]+)\], sub-cause: (?P<sub_cause>\d+)"
        r"(?: \[(?P<sub_cause_name>[^]]+)\])?, "
        r"(?:q-no: (?P<q_no>\S+), )?linktype: (?P<linktype>\S+) "
        r"\[(?P<linktype_id>\d+)\]"
    )
    return cast(Metadata, values(row))


_MAC = r"dest mac: (?P<dest_mac>\S+), src mac: (?P<src_mac>\S+)"


def ethernet(lines: Lines) -> Ethernet:
    """Read the Ethernet header across two lines."""
    mac = lines.expect(r"ether\s+hdr\s*:\s*" + _MAC)
    protocol = lines.expect(
        r"ether\s+hdr\s*:\s*(?:vlan: (?P<vlan>\S+), )?"
        rf"ethertype: (?P<ethertype>{HEX})(?: \((?P<ethertype_name>[^)]+)\))?"
    )
    return cast(Ethernet, values(mac) | values(protocol, "vlan"))


def ipv4(lines: Lines) -> Ipv4:
    """Read IPv4 addresses and protocol information."""
    addresses = lines.expect(
        r"ipv4\s+hdr\s*:\s*dest ip: (?P<dest_ip>\S+), src ip: (?P<src_ip>\S+)"
    )
    protocol = lines.expect(
        r"ipv4\s+hdr\s*:\s*packet len: (?P<packet_len>\S+), "
        r"ttl: (?P<ttl>\S+), protocol: (?P<protocol>\S+) \((?P<protocol_name>[^)]+)\)"
    )
    return cast(Ipv4, values(addresses) | values(protocol, "packet_len", "ttl"))
