"""Parse IOS-XE 'show l2vpn evpn summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add, lines, present, quantity, read_field
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_summary import (
        ShowL2vpnEvpnSummaryResultWithNulls,
    )


class InstanceCounts(TypedDict):
    """EVPN instances excluding point-to-point."""

    total: NotRequired[int]
    vlan_aware: NotRequired[int]
    vlan_based: NotRequired[int]
    vlan_bundle: NotRequired[int]


class Bgp(TypedDict):
    """BGP autonomous system and address family configuration."""

    asn: NotRequired[str]
    address_families: NotRequired[dict[AddressFamily, str]]


class Duplication(TypedDict):
    """Duplication detection interval and move limit."""

    seconds: NotRequired[int]
    limit: NotRequired[int]


class AddressCounts(TypedDict):
    """Reported address counts."""

    total: NotRequired[int]
    local: NotRequired[int]
    remote: NotRequired[int]
    duplicate: NotRequired[int]


class DelayTimer(TypedDict):
    """Multihoming delay timer length and state."""

    seconds: int
    state: str


class BringupRate(TypedDict):
    """Number of interfaces brought up in each interval."""

    interfaces: int
    seconds: int


class LearningTimers(TypedDict):
    """IP local learning timers."""

    down_minutes: NotRequired[int]
    poll_minutes: NotRequired[int]
    reachable_minutes: NotRequired[int]
    stale_minutes: NotRequired[int]


class ShowL2vpnEvpnSummaryResult(TypedDict):
    """Global EVPN settings, instance counts, and address statistics."""

    evpn_instances: NotRequired[InstanceCounts]
    vlans: NotRequired[int]
    bridge_domains: NotRequired[int]
    bgp: NotRequired[Bgp]
    router_id: NotRequired[str]
    label_allocation_mode: NotRequired[str]
    global_replication_type: NotRequired[str]
    arp_nd_flooding_suppression: NotRequired[str]
    dhcp_relay_flooding_suppression: NotRequired[str]
    connectivity_to_core: NotRequired[str]
    bgp_core_status: NotRequired[str]
    core_link_status: NotRequired[str]
    nve_status: NotRequired[str]
    mac_duplication: NotRequired[Duplication]
    mac_addresses: NotRequired[AddressCounts]
    ip_duplication: NotRequired[Duplication]
    ip_addresses: NotRequired[AddressCounts]
    advertise_default_gateway: NotRequired[str]
    default_gateway_addresses: NotRequired[AddressCounts]
    max_route_targets_per_ead_es_route: NotRequired[int]
    multi_home_aliasing: NotRequired[str]
    multi_home_send_proxy_mac_ip: NotRequired[str]
    multi_home_device_id: NotRequired[str]
    multi_home_peering_adjacent: NotRequired[str]
    multihoming_irb_delay_timer: NotRequired[DelayTimer]
    multihoming_irb_bringup_rate: NotRequired[BringupRate]
    multihoming_l2_access_delay_timer: NotRequired[DelayTimer]
    multihoming_l2_access_bringup_rate: NotRequired[BringupRate]
    ip_local_learning_tracking: NotRequired[str]
    global_ip_local_learn: NotRequired[str]
    global_subnet_slicing: NotRequired[str]
    ip_local_learning_limits_per_mac: NotRequired[dict[AddressFamily, int]]
    ip_local_learning_timers: NotRequired[LearningTimers]
    auto_route_target: NotRequired[str]
    advertise_multicast: NotRequired[str]
    global_anycast_gateway_mac: NotRequired[str]
    mac_only_advertisement: NotRequired[str]


def _bgp(value: str) -> Bgp:
    match = re.fullmatch(r"ASN (\S+), address-family (\S+ \S+) (.+)", value)
    if not match:
        raise ValueError("Invalid BGP summary")
    bgp = Bgp()
    if present(match[1]):
        bgp["asn"] = match[1]
    if present(match[3]):
        bgp["address_families"] = {match[2]: match[3]}
    return bgp


def _duplication(value: str) -> Duplication:
    match = re.fullmatch(r"seconds (\S+) limit (\S+)", value)
    if not match:
        raise ValueError("Invalid duplication settings")
    settings = Duplication()
    if present(match[1]):
        settings["seconds"] = int(match[1])
    if present(match[2]):
        settings["limit"] = int(match[2])
    return settings


def _bringup_rate(value: str) -> BringupRate:
    match = re.fullmatch(r"(\d+) interfaces? every (\d+) seconds?", value)
    if not match:
        raise ValueError("Invalid bringup rate")
    return BringupRate(interfaces=int(match[1]), seconds=int(match[2]))


_DELAY_TIMER = re.compile(
    r"Multihoming (IRB|L2 access) interface delay timer \((\d+) seconds\) (.+)"
)
_FIELDS: Fields = {
    "Vlans": ("vlans", int),
    "Bridge Domains": ("bridge_domains", int),
    "BGP": ("bgp", _bgp),
    "Router ID": ("router_id", str),
    "Label Allocation Mode": ("label_allocation_mode", str),
    "Global Replication Type": ("global_replication_type", str),
    "ARP/ND Flooding Suppression": ("arp_nd_flooding_suppression", str),
    "DHCP Relay Flooding Suppression": ("dhcp_relay_flooding_suppression", str),
    "Connectivity to Core": ("connectivity_to_core", str),
    "BGP core status": ("bgp_core_status", str),
    "Core link status": ("core_link_status", str),
    "NVE status": ("nve_status", str),
    "MAC Duplication": ("mac_duplication", _duplication),
    "IP Duplication": ("ip_duplication", _duplication),
    "Advertise Default Gateway": ("advertise_default_gateway", str),
    "Maximum number of Route Targets per EAD-ES route": (
        "max_route_targets_per_ead_es_route",
        int,
    ),
    "Multi-home aliasing": ("multi_home_aliasing", str),
    "Multi-home send proxy MAC/IP": ("multi_home_send_proxy_mac_ip", str),
    "Multi-home device ID": ("multi_home_device_id", str),
    "Multi-home peering adjacent": ("multi_home_peering_adjacent", str),
    "Multihoming IRB interface bringup rate": (
        "multihoming_irb_bringup_rate",
        _bringup_rate,
    ),
    "Multihoming L2 access interface bringup rate": (
        "multihoming_l2_access_bringup_rate",
        _bringup_rate,
    ),
    "IP local learning tracking": ("ip_local_learning_tracking", str),
    "Global IP Local Learn": ("global_ip_local_learn", str),
    "Global Subnet Slicing": ("global_subnet_slicing", str),
    "Auto route-target": ("auto_route_target", str),
    "Advertise Multicast": ("advertise_multicast", str),
    "Global Anycast Gateway MAC": ("global_anycast_gateway_mac", str),
    "MAC Only Advertisement": ("mac_only_advertisement", str),
}


_minutes = quantity("minutes")
_limit = quantity("addresses per-MAC")
_COUNTS: Fields = {
    "Local": ("local", int),
    "Remote": ("remote", int),
    "Duplicate": ("duplicate", int),
}
_SECTIONS: dict[str, tuple[str, Fields]] = {
    "EVPN Instances (excluding point-to-point)": (
        "evpn_instances",
        {
            "VLAN Based": ("vlan_based", int),
            "VLAN Aware": ("vlan_aware", int),
            "VLAN Bundle": ("vlan_bundle", int),
        },
    ),
    "MAC Addresses": ("mac_addresses", _COUNTS),
    "IP Addresses": ("ip_addresses", _COUNTS),
    "Default Gateway Addresses": ("default_gateway_addresses", _COUNTS),
    "IP local learning limits": (
        "ip_local_learning_limits_per_mac",
        {
            "IPv4": ("IPv4", _limit),
            "IPv6": ("IPv6", _limit),
        },
    ),
    "IP local learning timers": (
        "ip_local_learning_timers",
        {
            "Down": ("down_minutes", _minutes),
            "Poll": ("poll_minutes", _minutes),
            "Reachable": ("reachable_minutes", _minutes),
            "Stale": ("stale_minutes", _minutes),
        },
    ),
}


@register(OS.CISCO_IOSXE, "show l2vpn evpn summary")
class ShowL2vpnEvpnSummaryParser(
    BaseParser[ShowL2vpnEvpnSummaryResult, "ShowL2vpnEvpnSummaryResultWithNulls"]
):
    """Parse global EVPN settings and counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnSummaryResult:
        """Associate address counts with their respective groups."""
        rows = lines(output)
        if next(rows, None) != "L2VPN EVPN":
            raise ValueError("Missing L2VPN EVPN summary header")
        result: dict[str, object] = {}
        section: dict[str, object] = {}
        fields: Fields = {}
        for line in rows:
            label, sep, _ = line.partition(":")
            if label in _SECTIONS:
                key, fields = _SECTIONS[label]
                section = {}
                if sep != ("" if label.startswith("IP local learning") else ":"):
                    raise ValueError(f"Invalid EVPN section: {line}")
                if sep:
                    read_field(section, {label: ("total", int)}, line)
                add(result, key, section, line)
            elif match := _DELAY_TIMER.fullmatch(line):
                key = match[1].lower().replace(" ", "_")
                timer = DelayTimer(seconds=int(match[2]), state=match[3])
                add(result, f"multihoming_{key}_delay_timer", timer, line)
            elif label in fields:
                read_field(section, fields, line)
            else:
                fields = {}
                read_field(result, _FIELDS, line)
        if not result:
            raise ValueError("Missing EVPN summary fields")
        return cast(ShowL2vpnEvpnSummaryResult, result)
