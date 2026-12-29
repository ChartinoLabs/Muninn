"""Parse HP Comware 'display interface' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import (
    blocks,
    cells,
    insert,
    lines,
    number,
    port,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_interface import (
        DisplayInterfaceResultWithNulls,
    )


Interval = Annotated[str, SchemaDoc("Sampling interval as printed.")]
Counter = Annotated[str, SchemaDoc("Traffic counter label as printed.")]
QueueName = Annotated[str, SchemaDoc("Output queue type.")]


class Queue(TypedDict, total=False):
    """Queue occupancy, length, and discards."""

    size: int
    length: int
    discards: int


class Rate(TypedDict, total=False):
    """Rates and utilization in one interval."""

    interval_seconds: int
    bytes_per_second: int | float
    packets_per_second: int | float
    bits_per_second: int | float
    bandwidth_utilization_percent: float


class Counts(TypedDict, total=False):
    """Packet and byte totals and additional labeled counters."""

    packets: int
    bytes: int
    counters: dict[Counter, int]


class Traffic(Counts, total=False):
    """Separate total and normal traffic from rates and errors."""

    rates: dict[Interval, Rate]
    peak_bytes_per_second: int
    peak_record_time: str
    total: Counts
    normal: Counts


class Statistics(TypedDict, total=False):
    """Directional statistics for the interface or an IP version."""

    input: Traffic
    output: Traffic


class Interface(Statistics, total=False):
    """Comware interface state, configuration, and traffic."""

    current_state: str
    line_protocol: str
    description: str
    bandwidth_kbps: int
    mtu: int
    internet_address: str
    address_assignment: str
    internet_protocol_processing: str
    frame_format: str
    hardware_address: str
    ipv6_frame_format: str
    ipv6_hardware_address: str
    physical: str
    baudrate_bps: int
    baudrate_kbps: int
    phy_mru: int
    media_type: str
    port_hardware_type: str
    port_mode: str
    loopback: str
    promiscuous_mode: str
    speed_mbps: int
    speed_gbps: int
    speed: str
    duplex: str
    link_speed_type: str
    link_duplex_type: str
    negotiation: str
    flow_control: str
    input_flow_control: str
    output_flow_control: str
    maximum_frame_length: int
    jumbo_frames: str
    broadcast_max_ratio_percent: int
    multicast_max_ratio_percent: int
    unicast_max_ratio_percent: int
    known_unicast_max_ratio_percent: int
    unknown_multicast_max_ratio_percent: int
    pvid: int
    mdi: str
    link_delay_seconds: int
    port_up_mode: str
    link_type: str
    vlan_passing: list[str]
    vlan_permitted: list[str]
    tagged_vlans: list[str]
    untagged_vlans: list[str]
    encapsulation: str
    port_priority: int
    last_link_flapping: str
    last_clearing_of_counters: str
    current_system_time: str
    last_physical_up_time: str
    last_physical_down_time: str
    transfer_time: str
    dcd: str
    dtr: str
    dsr: str
    rts: str
    cts: str
    tunnel_source: str
    tunnel_destination: str
    tunnel_bandwidth_kbps: int
    keepalive: str
    tunnel_ttl: int
    tunnel_protocol_transport: str
    tunnel_key: str
    checksumming_of_packets: str
    service_loopback_group_id: str
    output_queues: dict[QueueName, Queue]
    ipv4: Statistics
    ipv6: Statistics


class DisplayInterfaceResult(TypedDict):
    """Interface details by long name."""

    interfaces: dict[InterfaceName, Interface]


_HEADER = re.compile(rf"({INTERFACE_NAME})(?: current state\s*:\s*(.+))?")
_QUEUE = re.compile(
    r"Output queue (?:- |: \()(.+?) queuing\s*:\s*Size/Length/Discards\)?"
    r"\s+(N/A|[^/]+)/(N/A|[^/]+)/(N/A|[^/]+)"
)
_VLANS = re.compile(
    r"(VLAN Passing|VLAN permitted|(?:Un)?Tagged\s+VLAN(?:s| ID)?)\s*:\s*(.+)", re.I
)
_VLAN_ITEM = re.compile(r"\d+(?:-\d+)?(?:\(default vlan\))?", re.I)
_VLAN_KEYS = {
    "vlan passing": "vlan_passing",
    "vlan permitted": "vlan_permitted",
    "tagged": "tagged_vlans",
    "untagged": "untagged_vlans",
}

_PROPERTIES = (
    r"Current state:\s*(?P<current_state>.+)",
    r"Line protocol (?:current )?state\s*:\s*(?P<line_protocol>.+)",
    r"Description:\s*(?P<description>.*)",
    r"Bandwidth:\s*(?P<bandwidth_kbps>\S+?)\s*kbps",
    r"(?:The )?Maximum (?:transmission|transmit) unit(?: is|:)\s*(?P<mtu>\S+)",
    r"Internet address(?: is|:)\s*(?P<internet_address>\S+)"
    r"\s+\(?(?P<address_assignment>[^()]+)\)?",
    r"Internet protocol processing\s*:\s*(?P<internet_protocol_processing>.+)",
    r"IP packet frame type:\s*(?P<frame_format>[^,]+),"
    r"\s*hardware address:\s*(?P<hardware_address>\S+)",
    r"IPv6 packet frame type:\s*(?P<ipv6_frame_format>[^,]+),"
    r"\s*hardware address:\s*(?P<ipv6_hardware_address>\S+)",
    r"Physical: (?P<physical>[^,]+)(?:, baudrate: (?P<baudrate_kbps>\S+) kbps)?",
    r"Physical layer: (?P<physical>[^,]+), Baudrate: (?P<baudrate_bps>\S+) bps",
    r"Phy-mru: (?P<phy_mru>\S+)",
    r"Media type(?: is|:)\s*(?P<media_type>[^,]+?)"
    r"(?:(?:,\s*)?port(?: hardware type)? is (?P<port_hardware_type>[^,]+))?"
    r"(?:, loopback:?\s*(?P<loopback>[^,]+))?"
    r"(?:, promiscuous mode:?\s*(?P<promiscuous_mode>.+))?",
    r"Loopback is (?P<loopback>.+)",
    r"Promiscuous mode is (?P<promiscuous_mode>.+)",
    r"Port hardware type is\s+(?P<port_hardware_type>.+)",
    r"(?P<port_hardware_type>No connector)",
    r"Ethernet port mode: (?P<port_mode>.+)",
    r"(?:(?P<speed_gbps>\S+)Gbps|(?P<speed_mbps>\S+)Mbps|(?P<speed>\S+))"
    r"-speed mode\s*,\s*(?P<duplex>.+)-duplex mode",
    r"(?P<speed_mbps>\S+)Mb/s, (?P<duplex>.+)-duplex, "
    r"link type: (?P<negotiation>[^,]+),?",
    r"(?P<speed>\S+), (?P<duplex>[^,]+), link type is (?P<negotiation>.+)",
    r"Link speed type is (?P<link_speed_type>[^,]+),"
    r"\s*link duplex type is (?P<link_duplex_type>.+)",
    r"Flow-control(?: is|:)\s*(?P<flow_control>.+)",
    r"Output flow-control is (?P<output_flow_control>[^,]+), "
    r"input flow-control is (?P<input_flow_control>.+)",
    r"(?:The )?Maximum frame length(?: is|:)\s*(?P<maximum_frame_length>\S+)",
    r"(?P<jumbo_frames>\S+) jumbo frames? to pass",
    r"Broadcast max-ratio: (?P<broadcast_max_ratio_percent>\S+)%",
    r"Multicast max-ratio: (?P<multicast_max_ratio_percent>\S+)%",
    r"Unicast max-ratio: (?P<unicast_max_ratio_percent>\S+)%",
    r"Known-unicast max-ratio: (?P<known_unicast_max_ratio_percent>\S+)%",
    r"Unknown-multicast max-ratio: (?P<unknown_multicast_max_ratio_percent>\S+)%",
    r"PVID: (?P<pvid>\S+)",
    r"MDI type: (?P<mdi>.+)",
    r"Link delay is (?P<link_delay_seconds>\S+)\(sec\)",
    r"Port up-mode is (?P<port_up_mode>.+)",
    r"Port link-type: (?P<link_type>.+)",
    r"Trunk port encapsulation: (?P<encapsulation>.+)",
    r"Port priority: (?P<port_priority>\S+)",
    r"Last link flapping: (?P<last_link_flapping>.+)",
    r"Last clearing of counters:\s*(?P<last_clearing_of_counters>.+)",
    r"Current system time:\s*(?P<current_system_time>.+)",
    r"Last time when physical state changed to up:\s*(?P<last_physical_up_time>.+)",
    r"Last time when physical state changed to down:\s*(?P<last_physical_down_time>.+)",
    r"Transfer time: (?P<transfer_time>.+)",
    r"DCD: (?P<dcd>\S+), DTR: (?P<dtr>\S+), "
    r"DSR: (?P<dsr>\S+), RTS: (?P<rts>\S+), CTS: (?P<cts>\S+)",
    r"Encapsulation is (?P<encapsulation>[^,]+), "
    r"service-loopback-group ID (?P<service_loopback_group_id>.+)\.",
    r"Tunnel source (?P<tunnel_source>\S+), destination (?P<tunnel_destination>\S+)",
    r"Tunnel bandwidth (?P<tunnel_bandwidth_kbps>\S+) \(kbps\)",
    r"Tunnel keepalive (?P<keepalive>.+)",
    r"Tunnel TTL (?P<tunnel_ttl>\S+)",
    r"Tunnel protocol/transport (?P<tunnel_protocol_transport>.+)",
    r"GRE key (?P<tunnel_key>.+)",
    r"Checksumming of GRE packets (?P<checksumming_of_packets>.+)",
)
_PATTERNS = tuple(re.compile(pattern, re.I) for pattern in _PROPERTIES)


def _property(entry: dict, row: str) -> None:
    if match := _QUEUE.fullmatch(row):
        keys = ("size", "length", "discards")
        queue = cells(row, keys, match.groups()[1:], numbers=keys)
        insert(entry.setdefault("output_queues", {}), match[1], queue, row)
        return
    for pattern in _PATTERNS:
        if match := pattern.fullmatch(row):
            for key, value in match.groupdict().items():
                if populated(value) and not (
                    key == "media_type" and value.lower() == "not sure"
                ):
                    value = value.strip()
                    insert(
                        entry,
                        key,
                        number(value, row)
                        if Interface.__annotations__[key] is int
                        else value,
                        row,
                    )
            return
    raise ValueError(f"Invalid interface field: {row}")


def _vlans(entry: dict, match: re.Match[str], rows: list[str]) -> None:
    label = match[1].lower()
    key = _VLAN_KEYS[label if label.startswith("vlan") else label.split()[0]]
    if not populated(match[2]) and match[2].lower() != "none":
        return
    values: list[str] = []
    insert(entry, key, values, match[0])
    if not populated(match[2]):
        return
    value = match[2]
    while True:
        for item in value.split(","):
            if not _VLAN_ITEM.fullmatch(item.strip()):
                raise ValueError(f"Invalid VLAN list: {value}")
            values.append(item.strip())
        if not rows or not re.match(r"\d+(?:-|,|$)", rows[0]):
            return
        value = rows.pop(0)


_RATE = re.compile(r"(Last (\d+) seconds?) (input|output)(?: rate)?:?\s+(.+)")
_RATE_ITEM = re.compile(r"(\S+) (bytes|packets|bits)/sec(?:\s+(\S+)%)?")
_PEAK = re.compile(
    r"Peak (?:value of )?(input|output)(?: rate)?:\s*(\S+) bytes/sec, at (.+)"
)
_COUNTS = re.compile(r"(Input|Output)(?: \((total|normal)\))?:\s*(.*)", re.I)
_REVERSED = re.compile(r"(\S+) packets (input|output),\s*(.+)")
_COUNTER = re.compile(r"(\S+) ([A-Za-z]+(?: [A-Za-z]+)*)")


def _measurement(value: str, row: str) -> float | int:
    if not re.fullmatch(r"\d+(?:\.\d+)?", value):
        raise ValueError(f"Invalid measurement: {row}")
    return float(value) if "." in value else int(value)


def _rate(stats: dict, match: re.Match[str]) -> None:
    rates = stats.setdefault(match[3], {}).setdefault("rates", {})
    rate: dict = {"interval_seconds": int(match[2])}
    insert(rates, match[1], rate, match[0])
    for part in re.split(r",\s*|(?<=/sec)\s+(?=\S+ \w+/sec)", match[4]):
        item = _RATE_ITEM.fullmatch(part)
        if not item:
            raise ValueError(f"Invalid traffic rate: {match[0]}")
        if populated(item[1]):
            value = _measurement(item[1], match[0])
            insert(rate, item[2] + "_per_second", value, match[0])
        if populated(item[3]):
            insert(
                rate,
                "bandwidth_utilization_percent",
                float(_measurement(item[3], match[0])),
                match[0],
            )


def _peak(stats: dict, match: re.Match[str]) -> None:
    traffic = stats.setdefault(match[1], {})
    if populated(match[2]):
        insert(traffic, "peak_bytes_per_second", number(match[2], match[0]), match[0])
    if populated(match[3]):
        insert(traffic, "peak_record_time", match[3], match[0])


def _counters(target: dict, data: str, row: str) -> None:
    for part in data.split(","):
        match = _COUNTER.fullmatch(part.strip())
        if not match:
            raise ValueError(f"Invalid interface counter: {row}")
        if populated(match[1]):
            key = match[2]
            section = (
                target
                if key in ("packets", "bytes")
                else target.setdefault("counters", {})
            )
            insert(section, key, number(match[1], row), row)


def _totals(stats: dict, match: re.Match[str]) -> dict:
    direction, kind, data = match.groups()
    section = stats.setdefault(direction.lower(), {})
    if kind:
        group: dict = {}
        insert(section, kind.lower(), group, match[0])
        section = group
    if data:
        _counters(section, data, match[0])
    return section


def _statistics(stats: dict, row: str, current: dict | None) -> dict | None:
    if rate := _RATE.fullmatch(row):
        _rate(stats, rate)
    elif peak := _PEAK.fullmatch(row):
        _peak(stats, peak)
    elif match := _COUNTS.fullmatch(row):
        return _totals(stats, match)
    elif reverse := _REVERSED.fullmatch(row):
        section = stats.setdefault(reverse[2], {})
        _counters(section, f"{reverse[1]} packets, {reverse[3]}", row)
        return section
    elif current is not None:
        _counters(current, row, row)
        return current
    else:
        raise ValueError(f"Invalid traffic statistics: {row}")
    return None


def _interface(header: re.Match[str], rows: list[str]) -> Interface:
    entry: dict = {}
    if header[2]:
        if populated(header[2]):
            entry["current_state"] = header[2]
    elif not rows or not rows[0].startswith("Current state:"):
        raise ValueError(f"Missing interface state: {header[0]} {rows[:1]}")
    stats = entry
    current = None
    while rows:
        row = rows.pop(0)
        if family := re.fullmatch(r"(IPv[46]) traffic statistics:", row):
            stats = {}
            insert(entry, family[1].lower(), stats, row)
            current = None
        elif vlans := _VLANS.fullmatch(row):
            _vlans(entry, vlans, rows)
            current = None
        elif re.match(
            r"(?i)(?:input|output)(?: \(|:)|Peak |Last \d+ seconds? |\d+ ",
            row,
        ) or not populated(row.split()[0]):
            current = _statistics(stats, row, current)
        else:
            _property(entry, row)
            current = None
    return cast(Interface, entry)


@register(OS.HP_COMWARE, "display interface")
class DisplayInterfaceParser(
    BaseParser[DisplayInterfaceResult, "DisplayInterfaceResultWithNulls"]
):
    """Parse 'display interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> DisplayInterfaceResult:
        """Parse the output of 'display interface'."""
        interfaces: dict[str, Interface] = {}
        for header, rows in blocks(lines(output), _HEADER):
            insert(
                interfaces,
                port(header[1], header[0]),
                _interface(header, rows),
                header[0],
            )
        return {"interfaces": interfaces}
