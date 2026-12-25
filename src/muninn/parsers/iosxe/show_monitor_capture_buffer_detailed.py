"""Parse detailed IOS-XE packet capture displays."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import add, cli_lines
from ._security import Lines
from .show_monitor_capture_buffer import PacketNumber

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_monitor_capture_buffer_detailed import (
        ShowMonitorCaptureBufferDetailedResultWithNulls,
    )

BitField = Annotated[str, SchemaDoc("Decoded bit field label.")]
Offset = Annotated[str, SchemaDoc("Hexadecimal offset in the payload dump.")]


class Bits(TypedDict):
    """Printed bit pattern and its decoded meaning."""

    pattern: str
    value: str | bool


class MacEndpoint(TypedDict):
    """Displayed name, hardware address, and decoded address bits."""

    name: str
    address: str
    bits: dict[BitField, Bits]


class Ethernet(TypedDict):
    """Ethernet II header."""

    source: MacEndpoint
    destination: MacEndpoint
    type: str


class CiscoMetadata(TypedDict):
    """Cisco metadata header and security group tag."""

    version: int
    length: int
    options: str
    sgt: NotRequired[int]
    type: str


class Ipv4(TypedDict):
    """IPv4 header fields and bit-level interpretations."""

    source: str
    destination: str
    version: int
    header_length_bytes: int
    header_length_words: int
    differentiated_services_field: str
    total_length: int
    identification: str
    flags: str
    fragment_offset: int
    time_to_live: NotRequired[int]
    protocol: str
    header_checksum: str
    header_checksum_status: NotRequired[str]
    bits: dict[BitField, Bits]


class Udp(TypedDict):
    """UDP header and stream timestamps."""

    source_port: int
    destination_port: int
    length: int
    checksum: str
    checksum_status: NotRequired[str]
    stream_index: NotRequired[str]
    time_since_first_frame_seconds: NotRequired[str]
    time_since_previous_frame_seconds: NotRequired[str]


class VendorAttribute(TypedDict):
    """Vendor-specific RADIUS value."""

    name: str
    type: int
    length: int
    value: str


class Attribute(TypedDict):
    """One RADIUS attribute, including its printed name and numeric type."""

    name: str
    type: int
    length: int
    value: NotRequired[str]
    vendor_id: NotRequired[str]
    vsa: NotRequired[VendorAttribute]


class Radius(TypedDict):
    """RADIUS header and ordered attribute value pairs."""

    code: str
    packet_identifier: str
    length: int
    authenticator: str
    attribute_value_pairs: NotRequired[list[Attribute]]


class Icmp(TypedDict):
    """ICMP header with both byte orders preserved."""

    type: str
    code: int
    checksum: str
    checksum_status: NotRequired[str]
    identifier_be: str
    identifier_le: str
    sequence_number_be: str
    sequence_number_le: str


class DumpRow(TypedDict):
    """Hexadecimal and character representations at one offset."""

    hex: str
    ascii: str


class Payload(TypedDict):
    """Payload bytes and the separate, sometimes truncated data string."""

    length_bytes: int
    dump: dict[Offset, DumpRow]
    data: str


class Frame(TypedDict):
    """Frame metadata and decoded protocol layers."""

    frame_length_bytes: int
    frame_length_bits: int
    capture_length_bytes: int
    capture_length_bits: int
    section_number: NotRequired[int]
    interface_id: str
    interface_name: str
    encapsulation_type: str
    arrival_time: str
    utc_arrival_time: NotRequired[str]
    epoch_arrival_time: NotRequired[str]
    time_shift_seconds: str
    epoch_time_seconds: NotRequired[str]
    time_delta_previous_captured_frame_seconds: str
    time_delta_previous_displayed_frame_seconds: str
    time_since_reference_or_first_frame_seconds: str
    marked: bool
    ignored: bool
    protocols: list[str]
    ethernet: NotRequired[Ethernet]
    cisco_metadata: NotRequired[CiscoMetadata]
    ipv4: NotRequired[Ipv4]
    udp: NotRequired[Udp]
    radius: NotRequired[Radius]
    icmp: NotRequired[Icmp]
    data: NotRequired[Payload]


class ShowMonitorCaptureBufferDetailedResult(TypedDict):
    """Decoded frames by packet number."""

    frames: dict[PacketNumber, Frame]


_FRAME = (
    r"Frame (\d+): (\d+) bytes on wire \((\d+) bits\), "
    r"(\d+) bytes captured \((\d+) bits\) on interface (\S+), id (\d+)"
)
_TIME = r"(-?\d+\.\d+) seconds"
_MAC = rf"(\S+) \(({MAC_ADDRESS_COLON})\)"
_BIT_PATTERN = r"([01. ]+) = "


def _timestamp(lines: Lines, label: str) -> str:
    return lines.expect(rf"\[{label}: {_TIME}\]")[1]


def _metadata(lines: Lines, header: re.Match[str]) -> Frame:
    number, size, bits, captured, cap_bits, interface, index = header.groups()
    section = lines.take(r"Section number: (\d+)")
    lines.expect(rf"Interface id: {index} \({re.escape(interface)}\)")
    lines.expect(rf"Interface name: {re.escape(interface)}")
    encapsulation = lines.expect(r"Encapsulation type: (.+)")[1]
    arrival = lines.expect(r"Arrival Time: (.+)")[1]
    utc = lines.take(r"UTC Arrival Time: (.+)")
    epoch_arrival = lines.take(r"Epoch Arrival Time: (\d+\.\d+)")
    shift = _timestamp(lines, "Time shift for this packet")
    epoch = lines.take(rf"Epoch Time: {_TIME}")
    delta = _timestamp(lines, "Time delta from previous captured frame")
    displayed = _timestamp(lines, "Time delta from previous displayed frame")
    elapsed = _timestamp(lines, "Time since reference or first frame")
    lines.expect(f"Frame Number: {number}")
    lines.expect(rf"Frame Length: {size} bytes \({bits} bits\)")
    lines.expect(rf"Capture Length: {captured} bytes \({cap_bits} bits\)")
    frame = Frame(
        frame_length_bytes=int(size),
        frame_length_bits=int(bits),
        capture_length_bytes=int(captured),
        capture_length_bits=int(cap_bits),
        interface_id=index,
        interface_name=interface,
        encapsulation_type=encapsulation,
        arrival_time=arrival,
        time_shift_seconds=shift,
        time_delta_previous_captured_frame_seconds=delta,
        time_delta_previous_displayed_frame_seconds=displayed,
        time_since_reference_or_first_frame_seconds=elapsed,
        marked=lines.expect(r"\[Frame is marked: (True|False)\]")[1] == "True",
        ignored=lines.expect(r"\[Frame is ignored: (True|False)\]")[1] == "True",
        protocols=lines.expect(r"\[Protocols in frame: (\S+)\]")[1].split(":"),
    )
    if section:
        frame["section_number"] = int(section[1])
    if utc:
        frame["utc_arrival_time"] = utc[1]
    if epoch_arrival:
        frame["epoch_arrival_time"] = epoch_arrival[1]
    if epoch:
        frame["epoch_time_seconds"] = epoch[1]
    return frame


def _bits(lines: Lines, labels: tuple[str, ...]) -> dict[str, Bits]:
    fields: dict[str, Bits] = {}
    for label in labels:
        row = lines.expect(rf"{_BIT_PATTERN}{label}: (.+)")
        value = row[2]
        # These are explicit bit states, including the cleared ("Not set") state.
        fields[label] = Bits(
            pattern=row[1], value={"Not set": False, "Set": True}.get(value, value)
        )
    return fields


def _endpoint(lines: Lines, label: str, text: str) -> MacEndpoint:
    lines.expect(f"{label}: {re.escape(text)}")
    row = lines.expect("Address: " + _MAC)
    if row[0] != f"Address: {text}":
        raise ValueError(f"Inconsistent address: {row[0]}")
    return MacEndpoint(
        name=row[1], address=row[2], bits=_bits(lines, ("LG bit", "IG bit"))
    )


def _ethernet(lines: Lines) -> Ethernet:
    row = lines.expect(r"Ethernet II, Src: (.+), Dst: (.+)")
    destination = _endpoint(lines, "Destination", row[2])
    source = _endpoint(lines, "Source", row[1])
    return Ethernet(
        source=source, destination=destination, type=lines.expect(r"Type: (.+)")[1]
    )


def _metadata_tag(lines: Lines) -> CiscoMetadata:
    version = int(lines.expect(r"Version: (\d+)")[1])
    length = int(lines.expect(r"Length: (\d+)")[1])
    options = lines.expect(r"Options: (\S+)")[1]
    sgt = lines.number(rf"SGT: ({NUMBER})")
    metadata = CiscoMetadata(
        version=version,
        length=length,
        options=options,
        type=lines.expect(r"Type: (.+)")[1],
    )
    if sgt is not None:
        metadata["sgt"] = sgt
    return metadata


def _ipv4(lines: Lines) -> Ipv4:
    row = lines.expect(r"Internet Protocol Version (\d+), Src: (\S+), Dst: (\S+)")
    version, source, destination = row.groups()
    pattern = lines.expect(rf"{_BIT_PATTERN}Version: {version}")[1]
    length = lines.expect(rf"{_BIT_PATTERN}Header Length: (\d+) bytes \((\d+)\)")
    services = lines.expect(r"Differentiated Services Field: (.+)")[1]
    bits = _bits(
        lines, ("Differentiated Services Codepoint", "Explicit Congestion Notification")
    )
    bits["Version"] = Bits(pattern=pattern, value=version)
    bits["Header Length"] = Bits(pattern=length[1], value=length[3])
    total = lines.expect(r"Total Length: (\d+)")[1]
    identifier = lines.expect(r"Identification: (.+)")[1]
    flags = lines.expect(rf"(?:{_BIT_PATTERN})?Flags: (\S+)")
    if flags[1]:
        bits["Flags"] = Bits(pattern=flags[1], value=flags[2])
    bits.update(_bits(lines, ("Reserved bit", "Don't fragment", "More fragments")))
    offset = lines.expect(rf"(?i)(?:{_BIT_PATTERN})?Fragment offset: (\d+)")
    if offset[1]:
        bits["Fragment Offset"] = Bits(pattern=offset[1], value=offset[2])
    ttl = lines.number(rf"(?i)Time to live: ({NUMBER})")
    result = Ipv4(
        source=source,
        destination=destination,
        version=int(version),
        header_length_bytes=int(length[2]),
        header_length_words=int(length[3]),
        differentiated_services_field=services,
        total_length=int(total),
        identification=identifier,
        flags=flags[2],
        fragment_offset=int(offset[2]),
        bits=bits,
        protocol=lines.expect(r"Protocol: (.+)")[1],
        header_checksum=lines.expect(r"(?i)Header checksum: (.+)")[1],
    )
    if ttl is not None:
        result["time_to_live"] = ttl
    if status := lines.value(r"\[Header checksum status: (.+)\]"):
        result["header_checksum_status"] = status
    lines.expect(rf"Source(?: Address)?: {re.escape(source)}")
    lines.expect(rf"Destination(?: Address)?: {re.escape(destination)}")
    return result


def _udp(lines: Lines) -> Udp:
    row = lines.expect(r"User Datagram Protocol, Src Port: (\d+), Dst Port: (\d+)")
    lines.expect(f"Source Port: {row[1]}")
    lines.expect(f"Destination Port: {row[2]}")
    length = int(lines.expect(r"Length: (\d+)")[1])
    checksum = lines.expect(r"Checksum: (.+)")[1]
    udp = Udp(
        source_port=int(row[1]),
        destination_port=int(row[2]),
        length=length,
        checksum=checksum,
    )
    if status := lines.value(r"\[Checksum Status: (.+)\]"):
        udp["checksum_status"] = status
    if index := lines.value(rf"\[Stream index: ({NUMBER})\]"):
        udp["stream_index"] = index
    if lines.take(r"\[Timestamps\]"):
        udp["time_since_first_frame_seconds"] = _timestamp(
            lines, "Time since first frame"
        )
        udp["time_since_previous_frame_seconds"] = _timestamp(
            lines, "Time since previous frame"
        )
    return udp


def _attribute(lines: Lines) -> Attribute:
    row = lines.expect(r"AVP: t=(\S+)\((\d+)\) l=(\d+) (val|vnd)=(.+)")
    name, kind, length, mode, value = row.groups()
    lines.expect(f"Type: {kind}")
    lines.expect(f"Length: {length}")
    entry = Attribute(name=name, type=int(kind), length=int(length))
    if mode == "val":
        lines.expect(re.escape(f"{name}: {value}"))
        entry["value"] = value
    else:
        vendor = lines.expect(r"Vendor ID: (.+)")[1]
        if vendor.replace(" (", "(") != value:
            raise ValueError(f"Inconsistent vendor ID: {vendor}")
        entry["vendor_id"] = vendor
        vsa = lines.expect(r"VSA: t=(\S+)\((\d+)\) l=(\d+) val=(.+)")
        lines.expect(f"Type: {vsa[2]}")
        lines.expect(f"Length: {vsa[3]}")
        lines.expect(re.escape(f"{vsa[1]}: {vsa[4]}"))
        entry["vsa"] = VendorAttribute(
            name=vsa[1], type=int(vsa[2]), length=int(vsa[3]), value=vsa[4]
        )
    return entry


def _radius(lines: Lines) -> Radius:
    entry = Radius(
        code=lines.expect(r"Code: (.+)")[1],
        packet_identifier=lines.expect(r"Packet identifier: (.+)")[1],
        length=int(lines.expect(r"Length: (\d+)")[1]),
        authenticator=lines.expect(r"Authenticator: (\S+)")[1],
    )
    if lines.take("Attribute Value Pairs"):
        attributes = []
        while lines.next_line.startswith("AVP:"):
            attributes.append(_attribute(lines))
        entry["attribute_value_pairs"] = attributes
    return entry


def _icmp(lines: Lines) -> Icmp:
    kind = lines.expect(r"Type: (.+)")[1]
    code = int(lines.expect(r"Code: (\d+)")[1])
    checksum = lines.expect(r"Checksum: (.+)")[1]
    status = lines.value(r"\[Checksum Status: (.+)\]")
    icmp = Icmp(
        type=kind,
        code=code,
        checksum=checksum,
        identifier_be=lines.expect(r"Identifier \(BE\): (.+)")[1],
        identifier_le=lines.expect(r"Identifier \(LE\): (.+)")[1],
        sequence_number_be=lines.expect(r"Sequence Number \(BE\): (.+)")[1],
        sequence_number_le=lines.expect(r"Sequence Number \(LE\): (.+)")[1],
    )
    if status:
        icmp["checksum_status"] = status
    return icmp


def _payload(lines: Lines, length: str) -> Payload:
    dump: dict[str, DumpRow] = {}
    while row := lines.take(
        r"([\da-fA-F]{4})\s+((?:[\da-fA-F]{2} )*[\da-fA-F]{2})\s{2,}(.+)"
    ):
        add(dump, row[1], DumpRow(hex=row[2], ascii=row[3]), row[0])
    data = lines.expect(r"Data: (\S+)")[1]
    lines.expect(rf"\[Length: {length}\]")
    return Payload(length_bytes=int(length), dump=dump, data=data)


def _frame(lines: Lines, header: re.Match[str]) -> Frame:
    frame = _metadata(lines, header)
    if lines.next_line.startswith("Ethernet II,"):
        frame["ethernet"] = _ethernet(lines)
    if lines.take("Cisco MetaData"):
        frame["cisco_metadata"] = _metadata_tag(lines)
    if lines.next_line.startswith("Internet Protocol Version "):
        frame["ipv4"] = _ipv4(lines)
    if lines.next_line.startswith("User Datagram Protocol,"):
        frame["udp"] = _udp(lines)
    if lines.take("RADIUS Protocol"):
        frame["radius"] = _radius(lines)
    if lines.take("Internet Control Message Protocol"):
        frame["icmp"] = _icmp(lines)
    if data := lines.take(r"Data \((\d+) bytes\)"):
        frame["data"] = _payload(lines, data[1])
    return frame


@register(
    OS.CISCO_IOSXE,
    r"show monitor capture file (?P<path>[^\s|]+) "
    r"packet-number (?P<number>\d+) detailed",
    doc_template="show monitor capture file <path> packet-number <number> detailed",
)
@register(
    OS.CISCO_IOSXE,
    r"show monitor capture (?P<name>[^\s|]+) buffer "
    r'display-filter "(?P<criteria>[^"]+)" detailed',
    doc_template=(
        'show monitor capture <name> buffer display-filter "<criteria>" detailed'
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show monitor capture (?P<name>[^\s|]+) buffer detailed",
    doc_template="show monitor capture <name> buffer detailed",
)
class ShowMonitorCaptureBufferDetailedParser(
    BaseParser[
        ShowMonitorCaptureBufferDetailedResult,
        "ShowMonitorCaptureBufferDetailedResultWithNulls",
    ]
):
    """Parse detailed IOS-XE packet capture displays."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMonitorCaptureBufferDetailedResult:
        """Check repeated lengths and addresses against each layer's heading."""
        lines = Lines("\n".join(cli_lines(output)))
        lines.take(r"Starting the packet display \.+ Press Ctrl \+ Shift \+ 6 to exit")
        frames: dict[str, Frame] = {}
        while lines.rows:
            header = lines.expect(_FRAME)
            add(frames, header[1], _frame(lines, header), header[0])
        if not frames:
            raise ValueError("Missing capture frames")
        return ShowMonitorCaptureBufferDetailedResult(frames=frames)
