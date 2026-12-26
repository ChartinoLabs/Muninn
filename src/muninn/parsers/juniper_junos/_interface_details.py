"""Physical attributes and logical protocol blocks shared by Junos interface reports."""

import re
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    InterfaceStatus,
    blocks,
    counters,
    insert,
    interface_name,
    number,
)
from muninn.schema import AddressFamily, SchemaDoc

LocalAddress = Annotated[str, SchemaDoc("Local address on a logical interface.")]


class AddressEntry(TypedDict):
    """Local address and the attributes printed for that address."""

    local_address: str
    flags: NotRequired[str]
    destination_prefix: NotRequired[str]
    broadcast_address: NotRequired[str]
    generation: NotRequired[int]


class ProtocolEntry(TypedDict):
    """Protocol settings and addresses on one unit."""

    mtu: NotRequired[int | str]
    maximum_labels: NotRequired[int]
    generations: NotRequired[list[int]]
    route_table: NotRequired[str]
    max_nh_cache: NotRequired[int]
    new_hold_nh_limit: NotRequired[int]
    curr_nh_cnt: NotRequired[int]
    curr_new_hold_cnt: NotRequired[int]
    nh_drop_cnt: NotRequired[int]
    flags: NotRequired[str]
    input_policer: NotRequired[str]
    addresses: NotRequired[dict[LocalAddress, AddressEntry]]


class LogicalInterface(TypedDict):
    """Identity and protocol information shared across logical interface reports."""

    name: str
    index: NotRequired[int]
    snmp_ifindex: NotRequired[int]
    generation: NotRequired[int]
    description: NotRequired[str]
    flags: NotRequired[str]
    encapsulation: NotRequired[str]
    protocols: NotRequired[dict[AddressFamily, ProtocolEntry]]


class PhysicalInterface(InterfaceStatus):
    """Physical link attributes shared across interface reports."""

    interface_index: NotRequired[int]
    snmp_ifindex: NotRequired[int]
    generation: NotRequired[int]
    description: NotRequired[str]
    type: NotRequired[str]
    link_level_type: NotRequired[str]
    mtu: NotRequired[str]
    mru: NotRequired[int]
    link_mode: NotRequired[str]
    lan_phy_mode: NotRequired[bool]
    speed: NotRequired[str]
    bpdu_error: NotRequired[str]
    loop_detect_pdu_error: NotRequired[str]
    ethernet_switching_error: NotRequired[str]
    mac_rewrite_error: NotRequired[str]
    loopback: NotRequired[str]
    source_filtering: NotRequired[str]
    flow_control: NotRequired[str]
    auto_negotiation: NotRequired[str]
    remote_fault: NotRequired[str]
    pad_to_minimum_frame_size: NotRequired[str]
    minimum_links_needed: NotRequired[int]
    minimum_bandwidth_needed_bps: NotRequired[int]
    device_flags: NotRequired[str]
    interface_flags: NotRequired[str]
    internal_flags: NotRequired[str]
    link_flags: NotRequired[str]
    link_type: NotRequired[str]
    physical_info: NotRequired[int]
    queues_supported: NotRequired[int]
    maximum_usable_queues: NotRequired[int]
    schedulers: NotRequired[int]
    hold_time_up_ms: NotRequired[int]
    hold_time_down_ms: NotRequired[int]
    mac_address: NotRequired[str]
    hardware_address: NotRequired[str]
    last_flapped: NotRequired[str]
    statistics_last_cleared: NotRequired[str]
    active_alarms: NotRequired[str]
    active_defects: NotRequired[str]
    interface_transmit_statistics: NotRequired[str]


# Simple printed labels map to the corresponding schema fields. Descriptions
# and flag strings can themselves contain commas, so they are read whole.
_TEXT = {
    "Description": "description",
    "Device flags": "device_flags",
    "Link flags": "link_flags",
    "Link type": "link_type",
    "Last flapped": "last_flapped",
    "Statistics last cleared": "statistics_last_cleared",
    "Active alarms": "active_alarms",
    "Active defects": "active_defects",
    "Interface transmit statistics": "interface_transmit_statistics",
}
_ATTRIBUTES = {
    "Type": "type",
    "Link-level type": "link_level_type",
    "MTU": "mtu",
    "Link-mode": "link_mode",
    "Speed": "speed",
    "BPDU Error": "bpdu_error",
    "Loop Detect PDU Error": "loop_detect_pdu_error",
    "Ethernet-Switching Error": "ethernet_switching_error",
    "MAC-REWRITE Error": "mac_rewrite_error",
    "Loopback": "loopback",
    "Source filtering": "source_filtering",
    "Flow control": "flow_control",
    "Auto-negotiation": "auto_negotiation",
    "Remote fault": "remote_fault",
    "Pad to minimum frame size": "pad_to_minimum_frame_size",
    "Current address": "mac_address",
    "Hardware address": "hardware_address",
}
_NUMBERS = {
    "Interface index": "interface_index",
    "SNMP ifIndex": "snmp_ifindex",
    "Generation": "generation",
    "MRU": "mru",
    "Minimum links needed": "minimum_links_needed",
    "Schedulers": "schedulers",
    "Physical info": "physical_info",
}
_PAIRS = (
    (
        r"CoS queues\s*:\s+(\S+) supported, (\S+) maximum usable queues",
        ("queues_supported", "maximum_usable_queues"),
    ),
    (
        r"Hold-times\s*:\s+Up (\S+) ms, Down (\S+) ms",
        ("hold_time_up_ms", "hold_time_down_ms"),
    ),
)


def _attribute(fields: dict[str, object], part: str, line: str) -> None:
    if part == "LAN-PHY mode":
        insert(fields, "lan_phy_mode", True, line)
        return
    label, sep, value = part.partition(":")
    label = label.strip()
    value = value.strip()
    if not sep or not value:
        raise ValueError(f"Invalid attribute: {line}")
    if label in _ATTRIBUTES:
        if populated(value):
            insert(fields, _ATTRIBUTES[label], value, line)
        return
    if label == "Minimum bandwidth needed":
        key = "minimum_bandwidth_needed_bps"
        value = value.removesuffix("bps")
    elif label in _NUMBERS:
        key = _NUMBERS[label]
    else:
        raise ValueError(f"Unexpected attribute: {line}")
    if populated(value):
        if not value.isdecimal():
            raise ValueError(f"Invalid number: {line}")
        insert(fields, key, int(value), line)


def _flags(fields: dict[str, object], value: str, line: str) -> None:
    flags, _, internal = value.partition(" Internal: ")
    if populated(flags.strip()):
        insert(fields, "interface_flags", flags.strip(), line)
    if populated(internal):
        insert(fields, "internal_flags", internal, line)


def physical_field(fields: dict[str, object], line: str) -> bool:
    """Consume one attribute line, leaving section headers to the caller."""
    label, sep, value = line.partition(":")
    if not sep:
        return False
    label = label.strip()
    if label in _TEXT:
        if populated(value.strip()):
            insert(fields, _TEXT[label], value.strip(), line)
    elif label == "Interface flags":
        _flags(fields, value, line)
    elif label in _ATTRIBUTES or label in _NUMBERS:
        for part in line.rstrip(",").split(","):
            _attribute(fields, part.strip(), line)
    else:
        for pattern, keys in _PAIRS:
            if match := re.fullmatch(pattern, line):
                for key, count in counters(line, list(match.groups()), keys).items():
                    insert(fields, key, count, line)
                return True
        return False
    return True


_LOGICAL = re.compile(
    r"Logical interface (\S+) \(Index (\S+)\) \(SNMP ifIndex "
    r"(\S+)\)(?: \(Generation (\S+)\))?"
)
_ADDRESS = re.compile(
    r"(?:Destination: ([^, ]+), )?Local: ([^, ]+)(?:, Broadcast: "
    r"([^, ]+))?(?:, Generation: (\S+))?"
)
_NH = re.compile(
    r"Max nh cache: (\S+), New hold nh limit: (\S+), Curr nh cnt: "
    r"(\S+), Curr new hold cnt: (\S+), NH drop cnt: (\S+)"
)
_NH_FIELDS = (
    "max_nh_cache",
    "new_hold_nh_limit",
    "curr_nh_cnt",
    "curr_new_hold_cnt",
    "nh_drop_cnt",
)


def _address_row(line: str, flags: str | None) -> AddressEntry:
    if not (match := _ADDRESS.fullmatch(line)):
        raise ValueError(f"Invalid address: {line}")
    address = AddressEntry(local_address=match[2])
    if populated(flags):
        address["flags"] = flags
    if populated(match[1]):
        address["destination_prefix"] = match[1]
    if populated(match[3]):
        address["broadcast_address"] = match[3]
    if populated(match[4]):
        if not match[4].isdecimal():
            raise ValueError(f"Invalid address generation: {line}")
        address["generation"] = int(match[4])
    return address


def _address(lines: list[str], protocol: ProtocolEntry) -> None:
    heading = re.fullmatch(r"Addresses(?:, Flags: (.+))?", lines[0])
    if not heading or len(lines) < 2:
        raise ValueError(f"Invalid address heading: {lines[0]}")
    address = None
    flags = heading[1]
    for line in lines[1:]:
        if generation := re.fullmatch(r"Generation: (\S+)", line):
            if address is None or "generation" in address:
                raise ValueError(f"Unexpected address generation: {line}")
            if populated(generation[1]):
                address["generation"] = number(generation[1], line)
            continue
        address = _address_row(line, flags)
        flags = None
        insert(
            protocol.setdefault("addresses", {}),
            address["local_address"],
            address,
            line,
        )


_PROTOCOL = re.compile(
    r"Protocol ([^, ]+), MTU: ([^, ]+)(?:, Maximum labels: "
    r"(\S+))?(?:, Generation: (\S+))?(?:, Route table: (\S+))?"
)


def _protocol(lines: list[str], unit: LogicalInterface) -> None:
    match = _PROTOCOL.fullmatch(lines[0])
    if not match:
        raise ValueError(f"Invalid protocol: {lines[0]}")
    protocol = ProtocolEntry()
    insert(unit.setdefault("protocols", {}), match[1], protocol, lines[0])
    if populated(match[2]):
        protocol["mtu"] = int(match[2]) if match[2].isdecimal() else match[2]
    if populated(match[3]):
        protocol["maximum_labels"] = number(match[3], lines[0])
    _generation(protocol, match[4], lines[0])
    if populated(match[5]):
        protocol["route_table"] = match[5]
    sections = blocks(lines, "Addresses")
    for line in next(sections)[1:]:
        _protocol_field(protocol, line)
    for addresses in sections:
        _address(addresses, protocol)


def _generation(protocol: ProtocolEntry, value: str | None, line: str) -> None:
    if populated(value):
        protocol.setdefault("generations", []).append(number(value, line))


def _protocol_field(protocol: ProtocolEntry, line: str) -> None:
    fields = cast(dict[str, object], protocol)
    if match := _NH.fullmatch(line):
        for key, value in counters(line, list(match.groups()), _NH_FIELDS).items():
            insert(fields, key, value, line)
    elif match := re.fullmatch(r"Generation: (\S+), Route table: (\S+)", line):
        _generation(protocol, match[1], line)
        if populated(match[2]):
            insert(fields, "route_table", match[2], line)
    elif line.startswith("Flags: "):
        if populated(value := line.removeprefix("Flags: ")):
            insert(fields, "flags", value, line)
    elif line.startswith("Policer: Input: "):
        if populated(value := line.removeprefix("Policer: Input: ")):
            insert(fields, "input_policer", value, line)
    else:
        raise ValueError(f"Unexpected protocol field: {line}")


def _unwrap(lines: list[str]) -> list[str]:
    joined: list[str] = []
    for line in lines:
        if joined and (
            (
                joined[-1].startswith(("Max nh cache:", "Destination:", "Protocol "))
                and joined[-1].endswith(",")
            )
            or line.startswith("(Generation ")
        ):
            joined[-1] += " " + line
        else:
            joined.append(line)
    return joined


def logical_interface(block: list[str]) -> tuple[LogicalInterface, list[str]]:
    """Read unit identity, flags, and protocol blocks, returning the counter lines."""
    sections = blocks(_unwrap(block), "Protocol ")
    lines = next(sections)
    match = _LOGICAL.fullmatch(lines[0])
    if not match:
        raise ValueError(f"Invalid logical interface: {lines[0]}")
    unit = cast(
        LogicalInterface,
        counters(
            lines[0],
            list(match.groups("")[1:]),
            ("index", "snmp_ifindex", "generation"),
        ),
    )
    unit["name"] = interface_name(match[1])
    remaining = []
    fields = cast(dict[str, object], unit)
    for line in lines[1:]:
        if line.startswith("Description: "):
            if populated(value := line.removeprefix("Description: ")):
                insert(fields, "description", value, line)
        elif flags := re.fullmatch(r"Flags:\s*(.*?)\s*Encapsulation: (\S+)", line):
            if populated(flags[1]):
                insert(fields, "flags", flags[1], line)
            if populated(flags[2]):
                insert(fields, "encapsulation", flags[2], line)
        else:
            remaining.append(line)
    for protocol in sections:
        _protocol(protocol, unit)
    return unit, remaining
