"""Parse OneAccess OneOS 'show interfaces' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    PAIR,
    blocks,
    insert,
    lines,
    port,
    present,
    read_fields,
)
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_interfaces import (
        ShowInterfacesResultWithNulls,
    )


class Counters(TypedDict):
    """Traffic and error counters."""

    packets: NotRequired[int]
    bytes: NotRequired[int]
    queue_drops: NotRequired[int]
    broadcasts: NotRequired[int]
    multicasts: NotRequired[int]
    errors: NotRequired[int]
    discards: NotRequired[int]
    mac_acl_discards: NotRequired[int]
    collisions: NotRequired[int]
    unknown_protocols: NotRequired[int]
    bad_checksum: NotRequired[int]
    bad_key_id: NotRequired[int]
    bad_sequence: NotRequired[int]


class Interface(TypedDict):
    """Link and protocol information."""

    status: str
    line_protocol: str
    flags_hex: NotRequired[str]
    flags: NotRequired[list[str]]
    interface_index: NotRequired[int]
    description: NotRequired[str]
    promiscuous_mode: NotRequired[str]
    encapsulation: NotRequired[str]
    vlan_id: NotRequired[int]
    mtu_bytes: NotRequired[int]
    ipv4_mtu_bytes: NotRequired[int]
    ipv6_mtu_bytes: NotRequired[int]
    up_time: NotRequired[str]
    down_time: NotRequired[str]
    status_change_count: NotRequired[int]
    hardware_address: NotRequired[str]
    arp_timeout_seconds: NotRequired[int]
    negotiation: NotRequired[str]
    duplex: NotRequired[str]
    flow_control: NotRequired[str]
    media_type: NotRequired[str]
    line_speed_kbps: NotRequired[int]
    bandwidth_limit_kbps: NotRequired[int]
    mean_input_bps: NotRequired[int]
    mean_output_bps: NotRequired[int]
    mean_input_pps: NotRequired[int]
    mean_output_pps: NotRequired[int]
    rate_interval_seconds: NotRequired[int]
    mean_input_load_percent: NotRequired[float]
    mean_output_load_percent: NotRequired[float]
    load_interval_seconds: NotRequired[int]
    dropped_rx: NotRequired[int]
    dropped_cpu: NotRequired[int]
    dropped_total: NotRequired[int]
    bridge_group: NotRequired[int]
    output_queuing_strategy: NotRequired[str]
    output_queue_length: NotRequired[int]
    output_queue_depth: NotRequired[int]
    reliability: NotRequired[str]
    packets_dequeued: NotRequired[int]
    burst_current: NotRequired[int]
    burst_max: NotRequired[int]
    internet_address: NotRequired[str]
    destination_address: NotRequired[str]
    broadcast_address: NotRequired[str]
    ipv6_addresses: NotRequired[list[str]]
    secondary_addresses: NotRequired[list[str]]
    firewall_zone: NotRequired[str]
    tunnel_source: NotRequired[str]
    tunnel_destination: NotRequired[str]
    tunnel_protocol: NotRequired[str]
    tunnel_transport: NotRequired[str]
    tunnel_protection: NotRequired[str]
    tunnel_profile: NotRequired[str]
    unnumbered_interface: NotRequired[str]
    unnumbered_address: NotRequired[str]
    keepalive: NotRequired[str]
    input: NotRequired[Counters]
    output: NotRequired[Counters]


class ShowInterfacesResult(TypedDict):
    """Interface state, addressing, rates, and directional counters."""

    interfaces: NotRequired[dict[InterfaceName, Interface]]
    vrfs: NotRequired[dict[VrfName, dict[InterfaceName, Interface]]]
    tunnel_vrfs: NotRequired[dict[VrfName, dict[InterfaceName, Interface]]]


_MTU = r"(?:Encapsulation: (.+?), (?:VLAN ID (\S+), )?)?"
_LINK = {
    r"Flags: \((\S+)\) (.+), interface index is (\S+)": (
        "flags_hex",
        "flags",
        "interface_index",
    ),
    r"Description: (.+)": ("description",),
    r"Promiscuous mode (.+)": ("promiscuous_mode",),
    _MTU + r"MTU (\S+) bytes": ("encapsulation", "vlan_id", "mtu_bytes"),
    _MTU + r"IPv4 MTU (\S+) bytes, IPv6 MTU (\S+) bytes": (
        "encapsulation",
        "vlan_id",
        "ipv4_mtu_bytes",
        "ipv6_mtu_bytes",
    ),
    r"Up-time (\S+), status change count (\S+)": ("up_time", "status_change_count"),
    r"Down-time (\S+), status change count (\S+)": ("down_time", "status_change_count"),
    r"Hardware address is (\S+), ARP timeout (\S+) sec": (
        "hardware_address",
        "arp_timeout_seconds",
    ),
    r"(.+?negotiation|negotiation \S+), ([^,]+)(?:, flowcontrol (.+))?": (
        "negotiation",
        "duplex",
        "flow_control",
    ),
    r"[Mm]edia-type (.+)": ("media_type",),
    r"Line speed (\S+)(?: kbps)?(?:, bandwidth limit (\S+) kbps)?": (
        "line_speed_kbps",
        "bandwidth_limit_kbps",
    ),
    rf"Mean input/output rate {PAIR} bits/s, {PAIR} packets/s "
    r"\(over the last (\S+) seconds\)": (
        "mean_input_bps",
        "mean_output_bps",
        "mean_input_pps",
        "mean_output_pps",
        "rate_interval_seconds",
    ),
    rf"Mean input/output load percentage {PAIR} "
    r"percent \(over the last (\S+) seconds\)": (
        "mean_input_load_percent",
        "mean_output_load_percent",
        "load_interval_seconds",
    ),
    r"Congestion Management Dropped packets: RX:(\S+), CPU:(\S+), Total:(\S+)": (
        "dropped_rx",
        "dropped_cpu",
        "dropped_total",
    ),
    r"Bridged to group (\S+)": ("bridge_group",),
    rf"Output queuing strategy: (\S+?)(?:, output queue length/depth {PAIR})?": (
        "output_queuing_strategy",
        "output_queue_length",
        "output_queue_depth",
    ),
    r"Reliability: (\S+)": ("reliability",),
    rf"Shaper: packets dequeued (\S+), burst\(current/max\) {PAIR}": (
        "packets_dequeued",
        "burst_current",
        "burst_max",
    ),
    r"Internet address is (\S+?)(?:, destination address is (\S+))?"
    r"(?:, broadcast address is (\S+))?": (
        "internet_address",
        "destination_address",
        "broadcast_address",
    ),
    r"Firewall zone: (.+)": ("firewall_zone",),
    r"Tunnel source (\S+), destination (\S+)": ("tunnel_source", "tunnel_destination"),
    rf"Tunnel protocol/transport {PAIR}": ("tunnel_protocol", "tunnel_transport"),
    r'Tunnel protection via (\S+) \(profile "(.+)"\)': (
        "tunnel_protection",
        "tunnel_profile",
    ),
    r"This interface is associated to VRF (\S+)": ("vrf",),
    r"This interface is associated to Tunnel VRF (\S+)": ("tunnel_vrf",),
    r"Interface is unnumbered, use address of (.+?)\s*\((\S+)\)": (
        "unnumbered_interface",
        "unnumbered_address",
    ),
    r"Keepalive (.+)": ("keepalive",),
}
_CONVERT = {
    "flags": str.split,
    "unnumbered_interface": port,
    "mean_input_load_percent": float,
    "mean_output_load_percent": float,
    **dict.fromkeys(
        (
            "interface_index",
            "vlan_id",
            "mtu_bytes",
            "ipv4_mtu_bytes",
            "ipv6_mtu_bytes",
            "status_change_count",
            "arp_timeout_seconds",
            "line_speed_kbps",
            "bandwidth_limit_kbps",
            "mean_input_bps",
            "mean_output_bps",
            "mean_input_pps",
            "mean_output_pps",
            "rate_interval_seconds",
            "load_interval_seconds",
            "dropped_rx",
            "dropped_cpu",
            "dropped_total",
            "bridge_group",
            "output_queue_length",
            "output_queue_depth",
            "packets_dequeued",
            "burst_current",
            "burst_max",
        ),
        int,
    ),
}
_COUNTERS = {
    r"(?:IN|OUT):\s+(\S+) packets, (\S+) bytes, (\S+) queue drops": (
        "packets",
        "bytes",
        "queue_drops",
    ),
    r"(\S+) broadcasts, (\S+) multicasts, (\S+) errors, (\S+) discards"
    r"(?:, (\S+) mac acl discards)?(?:, (\S+) collisions)?": (
        "broadcasts",
        "multicasts",
        "errors",
        "discards",
        "mac_acl_discards",
        "collisions",
    ),
    r"(\S+) unknown protocols": ("unknown_protocols",),
    r"(\S+) bad checksum, (\S+) bad key id, (\S+) bad sequence": (
        "bad_checksum",
        "bad_key_id",
        "bad_sequence",
    ),
}
_INTS = {key: int for keys in _COUNTERS.values() for key in keys}


def _interface(head: re.Match[str], rows: list[str]) -> dict:
    entry: dict = {"status": head[2], "line_protocol": head[3]}
    counters: dict | None = None
    for row in rows:
        if row.startswith(("IN:", "OUT:")):
            counters = {}
            insert(entry, "input" if row.startswith("IN:") else "output", counters, row)
        if counters is not None:
            read_fields(counters, row, _COUNTERS, _INTS)
        elif m := re.fullmatch(r"(IPv6|Secondary) address is (\S+)", row):
            key = "ipv6_addresses" if m[1] == "IPv6" else "secondary_addresses"
            if present(m[2]):
                entry.setdefault(key, []).append(m[2])
        elif row not in (
            "Unknown negotiation, duplex-unknown",
            "negotiation unknown, duplex unknown",
        ):
            read_fields(entry, row, _LINK, _CONVERT)
    return entry


@register(OS.ONEACCESS_ONEOS, "show interfaces")
class ShowInterfacesParser(
    BaseParser[ShowInterfacesResult, "ShowInterfacesResultWithNulls"]
):
    """Parse 'show interfaces'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesResult:
        """Read interface state, addressing, rates, and directional counters."""
        result: dict = {}
        for head, rows in blocks(
            lines(output, cls.command),
            r"(\S+ \d[\d/.]*) is (.+), line protocol is (.+)",
        ):
            entry = _interface(head, rows)
            if vrf := entry.pop("vrf", None):
                interfaces = result.setdefault("vrfs", {}).setdefault(vrf, {})
            elif vrf := entry.pop("tunnel_vrf", None):
                interfaces = result.setdefault("tunnel_vrfs", {}).setdefault(vrf, {})
            else:
                interfaces = result.setdefault("interfaces", {})
            insert(interfaces, port(head[1]), entry, head[0])
        return cast(ShowInterfacesResult, result)
