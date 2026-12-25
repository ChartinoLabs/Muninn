"""Parse detailed IPv6 interfaces on NX-OS."""

import re
from typing import TYPE_CHECKING, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.parsers.nxos._ip_interface import common_detail, parse_interfaces, policy
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_interface_vrf_all import (
        ShowIpv6InterfaceVrfAllResultWithNulls,
    )


class LinkLocal(TypedDict):
    """Link-local address, origin, and bracketed flags."""

    address: str
    origin: str
    flags: NotRequired[list[str]]


class Counters(TypedDict, total=False):
    """IPv6 RP traffic counters."""

    forwarded: int
    originated: int
    consumed: int


class RpTraffic(TypedDict, total=False):
    """Packet and byte counts by traffic class."""

    unicast_packets: Counters
    unicast_bytes: Counters
    multicast_packets: Counters
    multicast_bytes: Counters


class Ipv6Interface(TypedDict):
    """IPv6 interface status and reported address lists and settings."""

    protocol_status: str
    link_status: str
    admin_status: str
    iod: NotRequired[int]
    ipv6_addresses: NotRequired[dict[Prefix, str]]
    subnet: NotRequired[str]
    anycast_addresses: NotRequired[dict[Prefix, str]]
    link_local: NotRequired[LinkLocal]
    virtual_addresses: NotRequired[list[str]]
    multicast_routing: NotRequired[str]
    report_link_local: NotRequired[str]
    forwarding: NotRequired[str]
    multicast_groups: NotRequired[list[str]]
    multicast_sg_entries: NotRequired[list[str]]
    ipv6_mtu: NotRequired[int]
    mtu_source: NotRequired[str]
    unicast_reverse_path_forwarding: NotRequired[str]
    load_sharing: NotRequired[str]
    statistics_last_reset: NotRequired[str]
    rp_traffic: NotRequired[RpTraffic]


class VrfEntry(TypedDict):
    """Interfaces under an IPv6 VRF heading."""

    interfaces: dict[InterfaceName, Ipv6Interface]


class ShowIpv6InterfaceVrfAllResult(TypedDict):
    """IPv6 interfaces with or without printed VRF headings."""

    vrfs: NotRequired[dict[VrfName, VrfEntry]]
    interfaces: NotRequired[dict[InterfaceName, Ipv6Interface]]


_LABELS = {
    "ipv6 subnet": "subnet",
    "ipv6 report link local": "report_link_local",
    "ipv6 forwarding feature": "forwarding",
}
_LINK = re.compile(r"IPv6 link-local address: (\S+) \(([^)]+)\)((?: \[[^\]]+\])+)")
_ADDRESS = re.compile(r"([a-fA-F0-9:]+/\d+) \[([^\]]+)\]")


def _detail(entry: dict[str, Any], line: str) -> None:
    if common_detail(entry, line, "IPv6") or policy(entry, line, _LABELS):
        return
    if line in ("IPv6 address:", "IPv6 address: none"):
        insert(entry, "ipv6_addresses", {}, line)
    elif line == "Anycast configured addresses:":
        insert(entry, "anycast_addresses", {}, line)
    elif match := _ADDRESS.fullmatch(line):
        key = "anycast_addresses" if "anycast_addresses" in entry else "ipv6_addresses"
        if key not in entry:
            raise ValueError(f"Missing address heading: {line}")
        insert(entry[key], match[1], match[2], line)
    elif match := _LINK.fullmatch(line):
        link = LinkLocal(address=match[1], origin=match[2])
        flags = re.findall(r"\[([^\]]+)\]", match[3])
        if values := [flag for flag in flags if not placeholder(flag)]:
            link["flags"] = values
        insert(entry, "link_local", link, line)
    elif line == "IPv6 virtual addresses configured: none":
        insert(entry, "virtual_addresses", [], line)
    elif line == "IPv6 multicast (S,G) entries joined: none":
        insert(entry, "multicast_sg_entries", [], line)
    else:
        raise ValueError(f"Invalid IPv6 interface detail: {line}")


@register(
    OS.CISCO_NXOS,
    rf"show ipv6 interface (?P<interface>{INTERFACE_ARGUMENT}) vrf (?P<vrf>[^\s|]+)",
    doc_template="show ipv6 interface <interface> vrf <vrf>",
)
@register(
    OS.CISCO_NXOS,
    r"show ipv6 interface vrf (?P<vrf>[^\s|]+)",
    doc_template="show ipv6 interface vrf <vrf>",
)
@register(OS.CISCO_NXOS, "show ipv6 interface vrf all")
class ShowIpv6InterfaceVrfAllParser(
    BaseParser[ShowIpv6InterfaceVrfAllResult, "ShowIpv6InterfaceVrfAllResultWithNulls"]
):
    """Parse NX-OS IPv6 interface blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6InterfaceVrfAllResult:
        """Group IPv6 interfaces by printed VRF."""
        return cast(
            ShowIpv6InterfaceVrfAllResult, parse_interfaces(output, "IPv6", _detail)
        )
