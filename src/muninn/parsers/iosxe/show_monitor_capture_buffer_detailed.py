"""Parse detailed IOS-XE packet capture displays."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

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
    trailer: NotRequired[str]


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
    payload_bytes: NotRequired[int]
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


OptionCode = Annotated[str, SchemaDoc("DHCP option number.")]
FlowSetNumber = Annotated[str, SchemaDoc("FlowSet number in the packet.")]
FlowNumber = Annotated[str, SchemaDoc("Flow number within the data FlowSet.")]
FieldNumber = Annotated[str, SchemaDoc("Field number within the template.")]
TlvType = Annotated[str, SchemaDoc("LLDP TLV type number.")]
TlvField = Annotated[str, SchemaDoc("LLDP field label within the TLV.")]


class DhcpOption(TypedDict):
    """Option heading, length, and decoded contents."""

    name: str
    length: NotRequired[int]
    value: NotRequired[str]
    seconds: NotRequired[int]
    option_end: NotRequired[int]


class Dhcp(TypedDict):
    """DHCP message and BOOTP fields."""

    message: str
    message_type: str
    hardware_type: str
    hardware_address_length: int
    hops: int
    transaction_id: str
    seconds_elapsed: int
    bootp_flags: str
    bits: dict[BitField, Bits]
    client_ip_address: str
    your_client_ip_address: str
    next_server_ip_address: str
    relay_agent_ip_address: str
    client_mac_address: str
    client_hardware_address_padding: str
    magic_cookie: str
    options: dict[OptionCode, DhcpOption]
    padding: NotRequired[str]


class TemplateField(TypedDict):
    """One field of a NetFlow template."""

    name: str
    type: int
    length: int


class FlowTemplate(TypedDict):
    """Template definition and its numbered fields."""

    template_id: str
    field_count: int
    fields: dict[FieldNumber, TemplateField]


class Flow(TypedDict):
    """One flow decoded using the displayed template."""

    src_addr: str
    dst_addr: str
    dst_port: int
    tcp_flags: str
    bits: dict[BitField, Bits]
    octets: int
    packets: int
    ip_version: int
    ip_tos: str
    protocol: str


class FlowSet(TypedDict):
    """Template or data FlowSet."""

    id: str
    flow_set_id: str
    flow_set_length: int
    template: NotRequired[FlowTemplate]
    flow_count: NotRequired[int]
    template_frame: NotRequired[str]
    flows: NotRequired[dict[FlowNumber, Flow]]
    padding: NotRequired[str]


class NetFlow(TypedDict):
    """Cisco NetFlow/IPFIX header and FlowSets."""

    version: int
    count: int
    sys_uptime_seconds: str
    timestamp: str
    current_secs: int
    flow_sequence: int
    source_id: str
    flow_sets: dict[FlowSetNumber, FlowSet]


class Capabilities(TypedDict):
    """Hexadecimal capability mask and decoded flags."""

    value: str
    bits: dict[BitField, Bits]


class LldpTlv(TypedDict):
    """An LLDP TLV, including the displayed bit patterns and decoded values."""

    heading: str
    bits: dict[BitField, Bits]
    length: int
    fields: NotRequired[dict[TlvField, str | int]]
    capabilities: NotRequired[Capabilities]
    enabled_capabilities: NotRequired[Capabilities]
    auto_negotiation_support_status: NotRequired[Capabilities]
    pmd_auto_negotiation_advertised_capability: NotRequired[Capabilities]
    inverse_bitorder: NotRequired[dict[BitField, Bits]]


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
    dhcp: NotRequired[Dhcp]
    netflow: NotRequired[NetFlow]
    lldp: NotRequired[dict[TlvType, LldpTlv]]
    icmp: NotRequired[Icmp]
    data: NotRequired[Payload]


class ShowMonitorCaptureBufferDetailedResult(TypedDict):
    """Decoded frames by packet number."""

    capture_point: NotRequired[str]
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
        row = lines.expect(rf"{_BIT_PATTERN}{re.escape(label)}: (.+)")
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
    ethernet = Ethernet(
        source=source, destination=destination, type=lines.expect(r"Type: (.+)")[1]
    )

    if trailer := lines.value(r"Trailer: (\S+)"):
        ethernet["trailer"] = trailer
    return ethernet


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
    if size := lines.take(r"UDP payload \((\d+) bytes\)"):
        udp["payload_bytes"] = int(size[1])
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


def _option(lines: Lines, row: re.Match[str]) -> DhcpOption:
    code, name, summary = row.groups()
    option = DhcpOption(name=name)
    if name == "End":
        option["option_end"] = int(lines.expect(rf"Option End: ({code})")[1])
        return option
    option["length"] = int(lines.expect(r"Length: (\d+)")[1])
    label = "DHCP" if name == "DHCP Message Type" else name
    value = lines.expect(rf"{re.escape(label)}: (.+)")[1]
    if summary and value != summary and not value.startswith(summary + " ("):
        raise ValueError(f"Inconsistent option: {row[0]}: {value}")
    if time := re.fullmatch(r"\((\d+)s\) (.+)", value):
        option["seconds"] = int(time[1])
        value = time[2]
    option["value"] = value
    return option


def _magic_cookie(lines: Lines) -> str:
    lines.take("Server host name not given")
    lines.take("Boot file name not given")
    return lines.expect("Magic cookie: (.+)")[1]


def _dhcp(lines: Lines, message: str) -> Dhcp:
    result = Dhcp(
        message=message,
        message_type=lines.expect(r"Message type: (.+)")[1],
        hardware_type=lines.expect(r"Hardware type: (.+)")[1],
        hardware_address_length=int(lines.expect(r"Hardware address length: (\d+)")[1]),
        hops=int(lines.expect(r"Hops: (\d+)")[1]),
        transaction_id=lines.expect(r"Transaction ID: (\S+)")[1],
        seconds_elapsed=int(lines.expect(r"Seconds elapsed: (\d+)")[1]),
        bootp_flags=lines.expect(r"Bootp flags: (.+)")[1],
        bits=_bits(lines, ("Broadcast flag", "Reserved flags")),
        client_ip_address=lines.expect(r"Client IP address: (\S+)")[1],
        your_client_ip_address=lines.expect(r"Your \(client\) IP address: (\S+)")[1],
        next_server_ip_address=lines.expect(r"Next server IP address: (\S+)")[1],
        relay_agent_ip_address=lines.expect(r"Relay agent IP address: (\S+)")[1],
        client_mac_address=lines.expect(r"Client MAC address: (.+)")[1],
        client_hardware_address_padding=lines.expect(
            r"Client hardware address padding: (\S+)"
        )[1],
        magic_cookie=_magic_cookie(lines),
        options={},
    )
    while row := lines.take(r"Option: \((\d+)\) (.+?)(?: \(([^()]+)\))?"):
        add(result["options"], row[1], _option(lines, row), row[0])
    if padding := lines.value(r"Padding: (\S+)"):
        result["padding"] = padding
    return result


def _flow_template(lines: Lines, template_id: str) -> FlowTemplate:
    count = lines.expect(rf"Template \(Id = {template_id}, Count = (\d+)\)")[1]
    lines.expect(f"Template Id: {template_id}")
    lines.expect(f"Field Count: {count}")
    fields: dict[str, TemplateField] = {}
    while row := lines.take(rf"Field \((\d+)/{count}\): (\S+)"):
        kind = lines.expect(rf"Type: {re.escape(row[2])} \((\d+)\)")[1]
        length = lines.expect(r"Length: (\d+)")[1]
        field = TemplateField(name=row[2], type=int(kind), length=int(length))
        add(fields, row[1], field, row[0])
    if len(fields) != int(count):
        raise ValueError(f"Incomplete template {template_id} before: {lines.next_line}")
    return FlowTemplate(template_id=template_id, field_count=int(count), fields=fields)


def _flow(lines: Lines) -> Flow:
    return Flow(
        src_addr=lines.expect(r"SrcAddr: (\S+)")[1],
        dst_addr=lines.expect(r"DstAddr: (\S+)")[1],
        dst_port=int(lines.expect(r"DstPort: (\d+)")[1]),
        tcp_flags=lines.expect(r"TCP Flags: (\S+)")[1],
        bits=_bits(lines, ("Reserved", "URG", "ACK", "PSH", "RST", "SYN", "FIN")),
        octets=int(lines.expect(r"Octets: (\d+)")[1]),
        packets=int(lines.expect(r"Packets: (\d+)")[1]),
        ip_version=int(lines.expect(r"IPVersion: (\d+)")[1]),
        ip_tos=lines.expect(r"IP ToS: (\S+)")[1],
        protocol=lines.expect(r"Protocol: (.+)")[1],
    )


def _flow_set(lines: Lines, row: re.Match[str]) -> FlowSet:
    entry = FlowSet(
        id=row[2],
        flow_set_id=lines.expect(rf"FlowSet Id: (.+ \({row[2]}\))")[1],
        flow_set_length=int(lines.expect(r"FlowSet Length: (\d+)")[1]),
    )
    if row[3]:
        entry["template"] = _flow_template(lines, row[3])
    else:
        entry["flow_count"] = int(row[4])
        entry["template_frame"] = lines.expect(r"\[Template Frame: (\d+)\]")[1]
        flows: dict[str, Flow] = {}
        while header := lines.take(r"Flow (\d+)"):
            add(flows, header[1], _flow(lines), header[0])
        if len(flows) != entry["flow_count"]:
            raise ValueError(f"Incomplete {row[0]} before: {lines.next_line}")
        entry["flows"] = flows
        if padding := lines.value(r"Padding: (\S+)"):
            entry["padding"] = padding
    return entry


def _netflow(lines: Lines) -> NetFlow:
    result = NetFlow(
        version=int(lines.expect(r"Version: (\d+)")[1]),
        count=int(lines.expect(r"Count: (\d+)")[1]),
        sys_uptime_seconds=lines.expect(rf"SysUptime: {_TIME}")[1],
        timestamp=lines.expect(r"Timestamp: (.+)")[1],
        current_secs=int(lines.expect(r"CurrentSecs: (\d+)")[1]),
        flow_sequence=int(lines.expect(r"FlowSequence: (\d+)")[1]),
        source_id=lines.expect(r"SourceId: (\d+)")[1],
        flow_sets={},
    )
    while row := lines.take(
        r"FlowSet (\d+) \[id=(\d+)\] (?:\(Data Template\): (\d+)|\((\d+) flows\))"
    ):
        add(result["flow_sets"], row[1], _flow_set(lines, row), row[0])
    return result


_SYSTEM_CAPABILITIES = (
    "Other",
    "Repeater",
    "Bridge",
    "WLAN access point",
    "Router",
    "Telephone",
    "DOCSIS cable device",
    "Station only",
)
_PMD_CAPABILITIES = (
    "1000BASE-T (full duplex mode)",
    "1000BASE-T (half duplex mode)",
    "1000BASE-X (-LX, -SX, -CX full duplex mode)",
    "1000BASE-X (-LX, -SX, -CX half duplex mode)",
    "Asymmetric and Symmetric PAUSE (for full-duplex links)",
    "Symmetric PAUSE (for full-duplex links)",
    "Asymmetric PAUSE (for full-duplex links)",
    "PAUSE (for full-duplex links)",
    "100BASE-T2 (full duplex mode)",
    "100BASE-T2 (half duplex mode)",
    "100BASE-TX (full duplex mode)",
    "100BASE-TX (half duplex mode)",
    "100BASE-T4",
    "10BASE-T (full duplex mode)",
    "10BASE-T (half duplex mode)",
    "Other or unknown",
)
_TLV_FIELDS = {
    "Chassis Id": ("Chassis Id Subtype", "Chassis Id"),
    "Port Id": ("Port Id Subtype", "Port Id"),
    "Time to Live": ("Seconds",),
    "System Name": ("System Name",),
    "System Description": ("System Description [truncated]",),
    "Port Description": ("Port Description",),
    "Management Address": (
        "Address String Length",
        "Address Subtype",
        "Management Address",
        "Interface Subtype",
        "Interface Number",
        "OID String Length",
    ),
    "Organization Specific": ("Organization Unique Code", "IEEE 802.3 Subtype"),
}
_TLV_HEADING = (
    r"(?:Chassis|Port) Subtype = .+, Id: .+|Time To Live = \d+ sec|"
    r"(?:System Name|\[truncated\]System Description|Port Description) = .+|"
    r"Capabilities|Management Address|Unknown - MAC/PHY Configuration/Status|"
    r"End of LLDPDU"
)


def _capabilities(lines: Lines, label: str, flags: tuple[str, ...]) -> Capabilities:
    return Capabilities(
        value=lines.expect(rf"{label}: (\S+)")[1], bits=_bits(lines, flags)
    )


def _mac_phy(lines: Lines, tlv: LldpTlv) -> None:
    status = lines.expect(r"Auto-Negotiation Support/Status: (\S+)")[1]
    # The CLI labels both bits Auto-Negotiation, in support/status order.
    flags = {}
    for label in ("Support", "Status"):
        row = lines.expect(rf"{_BIT_PATTERN}Auto-Negotiation: (.+)")
        flags[label] = Bits(pattern=row[1], value=row[2])
    tlv["auto_negotiation_support_status"] = Capabilities(value=status, bits=flags)
    tlv["pmd_auto_negotiation_advertised_capability"] = _capabilities(
        lines, "PMD Auto-Negotiation Advertised Capability", _PMD_CAPABILITIES
    )
    lines.expect(r"Same in inverse \(wrong\) bitorder")
    tlv["inverse_bitorder"] = _bits(lines, _PMD_CAPABILITIES)
    tlv["fields"]["Operational MAU Type"] = lines.expect("Operational MAU Type: (.+)")[
        1
    ]


def _tlv_details(lines: Lines, tlv: LldpTlv, name: str) -> None:
    if name == "System Capabilities":
        tlv["capabilities"] = _capabilities(lines, "Capabilities", _SYSTEM_CAPABILITIES)
        tlv["enabled_capabilities"] = _capabilities(
            lines, "Enabled Capabilities", _SYSTEM_CAPABILITIES
        )
        return
    if name == "End of LLDPDU":
        return
    if name not in _TLV_FIELDS:
        raise ValueError(f"Unknown TLV: {name}")
    fields: dict[str, str | int] = {}
    for label in _TLV_FIELDS[name]:
        value = lines.expect(rf"{re.escape(label)}: (.+)")[1]
        if label == "Port Id" and fields["Port Id Subtype"] == "Interface name (5)":
            value = canonical_interface_name(value, os=OS.CISCO_IOSXE)
        if label in {
            "Seconds",
            "Address String Length",
            "OID String Length",
            "Interface Number",
        }:
            if not value.isdecimal():
                raise ValueError(f"Invalid {label}: {value}")
            fields[label] = int(value)
        else:
            fields[label] = value
    tlv["fields"] = fields
    if name == "Organization Specific":
        _mac_phy(lines, tlv)


def _lldp(lines: Lines) -> dict[str, LldpTlv]:
    tlvs: dict[str, LldpTlv] = {}
    while heading := lines.take(_TLV_HEADING):
        bits = _bits(lines, ("TLV Type", "TLV Length"))
        kind = re.fullmatch(r"(.+) \((\d+)\)", str(bits["TLV Type"]["value"]))
        length = str(bits["TLV Length"]["value"])
        if not kind or not length.isdecimal():
            raise ValueError(f"Invalid TLV header: {bits}")
        tlv = LldpTlv(heading=heading[0], bits=bits, length=int(length))
        _tlv_details(lines, tlv, kind[1])
        add(tlvs, kind[2], tlv, heading[0])
        if kind[1] == "End of LLDPDU":
            return tlvs
    raise ValueError(f"Expected LLDP TLV, got: {lines.next_line}")


def _udp_payload(lines: Lines, frame: Frame) -> None:
    if lines.take("Cisco NetFlow/IPFIX"):
        frame["netflow"] = _netflow(lines)
    elif message := lines.take(r"Dynamic Host Configuration Protocol \((.+)\)"):
        frame["dhcp"] = _dhcp(lines, message[1])


def _frame(lines: Lines, header: re.Match[str]) -> Frame:
    frame = _metadata(lines, header)
    if lines.next_line.startswith("Ethernet II,"):
        frame["ethernet"] = _ethernet(lines)
    if lines.take("Link Layer Discovery Protocol"):
        frame["lldp"] = _lldp(lines)
    if lines.take("Cisco MetaData"):
        frame["cisco_metadata"] = _metadata_tag(lines)
    if lines.next_line.startswith("Internet Protocol Version "):
        frame["ipv4"] = _ipv4(lines)
    if lines.next_line.startswith("User Datagram Protocol,"):
        frame["udp"] = _udp(lines)
        _udp_payload(lines, frame)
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
        point = lines.value(r"Export completed for capture point (\S+)")
        if point:
            lines.take(
                r"(?i)(?:[\w.-]+[#>]\s*)?show monitor capture file "
                r"\S+ packet-number \d+ detailed"
            )
        lines.take(r"Starting the packet display \.+ Press Ctrl \+ Shift \+ 6 to exit")
        frames: dict[str, Frame] = {}
        while lines.rows:
            header = lines.expect(_FRAME)
            add(frames, header[1], _frame(lines, header), header[0])
        if not frames:
            raise ValueError("Missing capture frames")
        result = ShowMonitorCaptureBufferDetailedResult(frames=frames)
        if point:
            result["capture_point"] = point
        return result
