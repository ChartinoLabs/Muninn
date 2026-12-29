"""Parse Aruba AOS-CX 'show interface' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    insert,
    interface,
    lines,
    number,
    split_at,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_interface import ShowInterfaceResultWithNulls


TrafficType = Annotated[str, SchemaDoc("Traffic type subject to a rate limit.")]


class RateLimit(TypedDict, total=False):
    """Configured and actual limits on one traffic type."""

    configured_kbps: int
    actual_kbps: int


class Rates(TypedDict, total=False):
    """Rates in a single column of the Rate table."""

    mbits_per_second: float
    kpackets_per_second: float
    unicast: float
    multicast: float
    broadcast: float
    utilization_percent: float


class RateTable(TypedDict, total=False):
    """Reception, transmission, and combined rates."""

    rx: Rates
    tx: Rates
    total: Rates


class Counters(TypedDict, total=False):
    """Counters for a direction or a printed total."""

    packets: int
    bytes: int
    unicast: int
    multicast: int
    broadcast: int
    jumbos: int
    dropped: int
    filtered: int
    pause_frames: int
    errors: int
    crc_fcs: int
    collision: int
    runts: int
    giants: int
    l3_packets: int
    l3_bytes: int


class Statistics(TypedDict, total=False):
    """Interface statistics in either columnar or separate Rx and Tx sections."""

    rx: Counters
    tx: Counters
    total: Counters


class Interface(TypedDict, total=False):
    """State, addressing, aggregation, VLANs, and traffic for one interface."""

    kind: Required[str]
    state: str
    state_reason: str
    admin_state: str
    state_information: str
    link_state: str
    link_state_duration: str
    link_state_since: str
    link_transitions: int
    description: str
    persona: str
    hardware: str
    mac_address: str
    hardware_port: str
    subinterface_count: int
    ipv4_address: str
    secondary_ipv4_addresses: list[str]
    active_gateway_l3_source_mac: str
    active_gateway_ip_mac: str
    active_gateway_ip: str
    mtu: int
    type: str
    duplex: str
    qos_trust: str
    rate_limits: dict[TrafficType, RateLimit]
    speed_mbps: int
    auto_negotiation: str
    energy_efficient_ethernet: str
    flow_control: str
    error_control: str
    mdi_mode: str
    leader_follower_mode: str
    vlan_mode: str
    access_vlan: int
    native_vlan: int
    allowed_vlan_list: str
    l3_counters_rx: str
    l3_counters_tx: str
    aggregated_interfaces: list[str]
    aggregation_key: str
    aggregate_mode: str
    rate_collection_interval_seconds: int
    rates: RateTable
    statistics: Statistics


class ShowInterfaceResult(TypedDict, total=False):
    """Interfaces grouped by VRF only when the CLI identifies it."""

    interfaces: dict[InterfaceName, Interface]
    vrfs: dict[VrfName, dict[InterfaceName, Interface]]


_HEADER = re.compile(r"(Interface|Aggregate) (\S+) is (.+?)(?: \((.+)\))?")
_TRAFFIC = re.compile(
    r"Rx|Tx|Rate\s+RX\s+TX\s+Total \(RX\+TX\)|Statistic\s+RX\s+TX\s+Total"
)
_LIMIT = re.compile(r"rate-limit (\S+) (\S+) kbps \((\S+)(?: kbps)? actual\)")
_SECONDARY = re.compile(rf"IPv4 address ({IPV4_PREFIX}) secondary")
_LABELS = {
    "State information": "state_information",
    "Link transitions": "link_transitions",
    "Description": "description",
    "Persona": "persona",
    "Hardware port": "hardware_port",
    "Subinterface count": "subinterface_count",
    "Flow-control": "flow_control",
    "Error-control": "error_control",
    "MDI mode": "mdi_mode",
    "Leader-follower mode": "leader_follower_mode",
    "VLAN Mode": "vlan_mode",
    "Access VLAN": "access_vlan",
    "Native VLAN": "native_vlan",
    "Allowed VLAN List": "allowed_vlan_list",
    "MAC Address": "mac_address",
    "Aggregated-interfaces": "aggregated_interfaces",
    "Aggregation-key": "aggregation_key",
    "Aggregate mode": "aggregate_mode",
}
_PATTERNS = [
    re.compile(r"Admin state is (?P<admin_state>.+)"),
    re.compile(r"VRF name is (?P<vrf>\S+)"),
    re.compile(
        r"Link state: (?P<link_state>.+?)(?: for (?P<link_state_duration>.+) "
        r"\(since (?P<link_state_since>.+)\))?"
    ),
    re.compile(r"Hardware: (?P<hardware>.+), MAC Address: (?P<mac_address>\S+)"),
    re.compile(r"IPv4 address (?P<ipv4_address>\S+)"),
    re.compile(r"active-gateway L3 source mac (?P<active_gateway_l3_source_mac>\S+)"),
    re.compile(r"active-gateway ip mac (?P<active_gateway_ip_mac>\S+)"),
    re.compile(r"active-gateway ip (?P<active_gateway_ip>\S+)"),
    re.compile(r"MTU (?P<mtu>\S+)"),
    re.compile(r"Type (?P<type>.+)"),
    re.compile(r"(?P<duplex>\S+-duplex)"),
    re.compile(r"qos trust (?P<qos_trust>\S+)"),
    re.compile(r"Speed\s*:?\s+(?P<speed_mbps>\S+) Mb/s"),
    re.compile(r"Auto-negotiation is (?P<auto_negotiation>.+)"),
    re.compile(r"Energy-Efficient Ethernet is (?P<energy_efficient_ethernet>.+)"),
    re.compile(r"L3 Counters: Rx (?P<l3_counters_rx>.+), Tx (?P<l3_counters_tx>.+)"),
    re.compile(
        r"Rate collection interval: (?P<rate_collection_interval_seconds>\S+) seconds"
    ),
]
_NUMBERS = {
    "link_transitions",
    "subinterface_count",
    "mtu",
    "speed_mbps",
    "native_vlan",
    "access_vlan",
    "rate_collection_interval_seconds",
}

_RATE_FIELDS = {
    "Mbits / sec": "mbits_per_second",
    "KPkts / sec": "kpackets_per_second",
    "Unicast": "unicast",
    "Multicast": "multicast",
    "Broadcast": "broadcast",
    "Utilization": "utilization_percent",
    "Utilization %": "utilization_percent",
}
_STAT_FIELDS = {
    "Packets": "packets",
    "Bytes": "bytes",
    "Unicast": "unicast",
    "Multicast": "multicast",
    "Broadcast": "broadcast",
    "Jumbos": "jumbos",
    "Dropped": "dropped",
    "Filtered": "filtered",
    "Pause Frames": "pause_frames",
    "Errors": "errors",
    "CRC/FCS": "crc_fcs",
    "Collision": "collision",
    "Runts": "runts",
    "Giants": "giants",
    "L3 Packets": "l3_packets",
    "L3 Bytes": "l3_bytes",
}
_LEGACY = [
    re.compile(r"(?P<packets>\S+) total packets\s+(?P<bytes>\S+) total bytes"),
    re.compile(r"(?P<unicast>\S+)\s+unicast packets"),
    re.compile(r"(?P<multicast>\S+)\s+multicast packets"),
    re.compile(r"(?P<broadcast>\S+)\s+broadcast packets"),
    re.compile(r"(?P<errors>\S+) errors\s+(?P<dropped>\S+) dropped"),
    re.compile(r"(?P<crc_fcs>\S+) CRC/FCS"),
    re.compile(r"(?P<collision>\S+) collision"),
]
_L3 = re.compile(r"(?P<l3_packets>\S+) packets, (?P<l3_bytes>\S+) bytes")


def _match(row: str, patterns: list[re.Pattern[str]]) -> dict[str, str]:
    for pattern in patterns:
        if match := pattern.fullmatch(row):
            return match.groupdict()
    raise ValueError(f"Invalid interface row: {row}")


def _legacy(rows: list[str]) -> Counters:
    counters: dict[str, int] = {}
    patterns = _LEGACY
    if rows[:1] == ["L3:"]:
        patterns = [_L3]
        rows = rows[1:]
    if not rows:
        raise ValueError("Missing interface counters")
    for row in rows:
        for key, value in _match(row, patterns).items():
            if populated(value):
                insert(counters, key, number(value, row), row)
    return cast(Counters, counters)


def _metric(value: str, row: str, *, rates: bool) -> float | int:
    if not rates:
        return number(value, row)
    if not re.fullmatch(r"\d+(?:\.\d+)?", value):
        raise ValueError(f"Invalid interface rate: {row}")
    return float(value)


def _table(
    heading: str, rows: list[str], *, rates: bool
) -> dict[str, dict[str, float | int]]:
    labels = _RATE_FIELDS if rates else _STAT_FIELDS
    result: dict[str, dict[str, float | int]] = {}
    rx = heading.index("RX") + 2
    tx = heading.index("TX") + 2
    for row in rows:
        parts = row.rsplit(None, 3)
        if len(parts) != 4 or parts[0] not in labels or parts[1] == "%":
            # Blank cells only have a position in the right-aligned layout.
            label = row.partition("  ")[0]
            if label not in labels or len(row) < rx - 2:
                raise ValueError(f"Invalid interface table row: {row}")
            parts = [
                label,
                row[len(label) : rx].strip(),
                row[rx:tx].strip(),
                row[tx:].strip(),
            ]
        for direction, value in zip(("rx", "tx", "total"), parts[1:], strict=True):
            if populated(value):
                insert(
                    result.setdefault(direction, {}),
                    labels[parts[0]],
                    _metric(value, row, rates=rates),
                    row,
                )
    return result


def _traffic(rows: list[str], data: dict[str, object]) -> None:
    counters: dict[str, Counters] = {}
    for heading, group in blocks(rows, _TRAFFIC):
        name = heading[0].split()[0]
        if not group:
            raise ValueError(f"Missing rows for {heading[0]}")
        if name == "Rate":
            insert(data, "rates", _table(heading[0], group, rates=True), heading[0])
        elif name == "Statistic":
            insert(
                data, "statistics", _table(heading[0], group, rates=False), heading[0]
            )
        else:
            insert(counters, name.lower(), _legacy(group), heading[0])
    if counters:
        insert(data, "statistics", counters, rows[0])


def _attributes(row: str, data: dict[str, object]) -> None:
    label, sep, value = row.partition(":")
    if sep and label.rstrip() in _LABELS:
        attributes = {_LABELS[label.rstrip()]: value.strip()}
    else:
        attributes = _match(row, _PATTERNS)
    for key, raw in attributes.items():
        if not populated(raw):
            continue
        if key == "aggregated_interfaces":
            insert(data, key, [interface(name) for name in raw.split()], row)
        elif key in _NUMBERS:
            insert(data, key, number(raw, row), row)
        else:
            insert(data, key, raw, row)


def _details(rows: list[str], data: dict[str, object]) -> None:
    secondary: list[str] = []
    limits: dict[str, RateLimit] = {}
    for row in rows:
        if address := _SECONDARY.fullmatch(row):
            if address[1] in secondary:
                raise ValueError(f"Duplicate address: {row}")
            secondary.append(address[1])
        elif limit := _LIMIT.fullmatch(row):
            entry = RateLimit()
            if populated(limit[2]):
                entry["configured_kbps"] = number(limit[2], row)
            if populated(limit[3]):
                entry["actual_kbps"] = number(limit[3], row)
            insert(limits, limit[1], entry, row)
        else:
            _attributes(row, data)
    if secondary:
        data["secondary_ipv4_addresses"] = secondary
    if limits:
        data["rate_limits"] = limits


@register(OS.ARUBA_AOSCX, "show interface")
class ShowInterfaceParser(
    BaseParser[ShowInterfaceResult, "ShowInterfaceResultWithNulls"]
):
    """Parse 'show interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceResult:
        """Read interface and aggregate blocks with either statistics layout."""
        result = ShowInterfaceResult()
        for heading, group in blocks(lines(output, cls.command), _HEADER):
            data: dict[str, object] = {"kind": heading[1]}
            if populated(heading[3]):
                data["state"] = heading[3]
            if populated(heading[4]):
                data["state_reason"] = heading[4]
            details, traffic = split_at(group, _TRAFFIC)
            _details(details, data)
            if traffic:
                _traffic(traffic, data)
            if "vrf" in data:
                entries = result.setdefault("vrfs", {}).setdefault(
                    str(data.pop("vrf")), {}
                )
            else:
                entries = result.setdefault("interfaces", {})
            insert(entries, interface(heading[2]), cast(Interface, data), heading[0])
        return result
