"""Parse detailed IPv4 interfaces on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert
from muninn.parsers.nxos._ip_interface import (
    common_detail,
    interface,
    parse_interfaces,
    policy,
)
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    IPV4_ADDRESS,
    IPV4_PREFIX,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_interface import ShowIpInterfaceResultWithNulls

IpAddress = Annotated[str, SchemaDoc("IPv4 address assigned to the interface.")]


class Address(TypedDict):
    """Subnet and attributes printed on the address line."""

    subnet: str
    secondary: NotRequired[bool]
    route_preference: NotRequired[int]
    tag: NotRequired[int]


class Counters(TypedDict, total=False):
    """Software traffic counters in the order of the heading."""

    sent: int
    received: int
    forwarded: int
    originated: int
    consumed: int


class SoftwareStats(TypedDict, total=False):
    """Packet and byte counts by traffic class."""

    unicast_packets: Counters
    unicast_bytes: Counters
    multicast_packets: Counters
    multicast_bytes: Counters
    broadcast_packets: Counters
    broadcast_bytes: Counters
    labeled_packets: Counters
    labeled_bytes: Counters


class IpInterface(TypedDict):
    """IPv4 status, addresses, and optional policy and traffic information."""

    protocol_status: str
    link_status: str
    admin_status: str
    iod: NotRequired[int]
    mode: NotRequired[str]
    ip_addresses: NotRequired[dict[IpAddress, Address]]
    broadcast_address: NotRequired[str]
    multicast_groups: NotRequired[list[str]]
    ip_mtu_bytes: NotRequired[int]
    mtu_source: NotRequired[str]
    primary_address_route_preference: NotRequired[int]
    primary_address_tag: NotRequired[int]
    unnumbered_source: NotRequired[str]
    first_iod: NotRequired[int]
    unnumbered_interfaces: NotRequired[list[str]]
    proxy_arp: NotRequired[str]
    local_proxy_arp: NotRequired[str]
    multicast_routing: NotRequired[str]
    icmp_redirects: NotRequired[str]
    directed_broadcast: NotRequired[str]
    forwarding: NotRequired[str]
    icmp_unreachables: NotRequired[str]
    icmp_port_unreachable: NotRequired[str]
    unicast_reverse_path_forwarding: NotRequired[str]
    outbound_access_list: NotRequired[str]
    load_sharing: NotRequired[str]
    statistics_last_reset: NotRequired[str]
    software_stats: NotRequired[SoftwareStats]
    wccp_redirect_outbound: NotRequired[str]
    wccp_redirect_inbound: NotRequired[str]
    wccp_redirect_exclude: NotRequired[str]


class VrfEntry(TypedDict):
    """Interfaces under a VRF heading."""

    interfaces: dict[InterfaceName, IpInterface]


class ShowIpInterfaceResult(TypedDict):
    """IPv4 interfaces with or without printed VRF headings."""

    vrfs: NotRequired[dict[VrfName, VrfEntry]]
    interfaces: NotRequired[dict[InterfaceName, IpInterface]]


_LABELS = {
    "ip broadcast address": "broadcast_address",
    "ip proxy arp": "proxy_arp",
    "ip local proxy arp": "local_proxy_arp",
    "ip icmp redirects": "icmp_redirects",
    "ip directed-broadcast": "directed_broadcast",
    "ip forwarding": "forwarding",
    "ip icmp unreachables (except port)": "icmp_unreachables",
    "ip icmp port-unreachable": "icmp_port_unreachable",
    "ip outbound access list": "outbound_access_list",
    "wccp redirect outbound": "wccp_redirect_outbound",
    "wccp redirect inbound": "wccp_redirect_inbound",
    "wccp redirect exclude": "wccp_redirect_exclude",
}
_ADDRESS = re.compile(
    rf"IP address: ({IPV4_ADDRESS}), IP subnet: ({IPV4_PREFIX})( secondary)?"
    r"(?: route-preference: (\S+), tag: (\S+))?"
)


def _address(entry: dict[str, Any], line: str) -> bool:
    if line == "IP address: none":
        insert(entry, "ip_addresses", {}, line)
    elif match := _ADDRESS.fullmatch(line):
        address: dict[str, Any] = {"subnet": match[2]}
        if match[3]:
            address["secondary"] = True
        if match[4]:
            address.update(
                counts(("route_preference", "tag"), [match[4], match[5]], line)
            )
        insert(entry.setdefault("ip_addresses", {}), match[1], address, line)
    elif match := re.fullmatch(
        r"IP primary address route-preference: (\S+), tag: (\S+)", line
    ):
        for key, value in counts(
            ("primary_address_route_preference", "primary_address_tag"),
            [match[1], match[2]],
            line,
        ).items():
            insert(entry, key, value, line)
    else:
        return False
    return True


def _detail(entry: dict[str, Any], line: str) -> None:
    if (
        common_detail(entry, line, "IP")
        or policy(entry, line, _LABELS)
        or _address(entry, line)
    ):
        return
    if source := re.fullmatch(rf"IP unnumbered interface \(({INTERFACE_NAME})\)", line):
        insert(entry, "unnumbered_source", interface(source[1]), line)
    elif header := re.fullmatch(
        rf"Unnumbered interfaces of {INTERFACE_NAME}: first iod (\S+)", line
    ):
        insert(entry, "unnumbered_interfaces", [], line)
        entry.update(counts(("first_iod",), [header[1]], line))
    elif "unnumbered_interfaces" in entry and re.fullmatch(
        rf"(?:{INTERFACE_NAME}:\s*)+", line
    ):
        for port in re.findall(rf"({INTERFACE_NAME}):", line):
            name = interface(port)
            if name in entry["unnumbered_interfaces"]:
                raise ValueError(f"Duplicate unnumbered interface: {line}")
            entry["unnumbered_interfaces"].append(name)
    else:
        raise ValueError(f"Invalid IPv4 interface detail: {line}")


@register(
    OS.CISCO_NXOS,
    rf"show ip interface (?P<interface>{INTERFACE_ARGUMENT}) vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip interface <interface> vrf <vrf>",
)
@register(
    OS.CISCO_NXOS,
    r"show ip interface vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip interface vrf <vrf>",
)
@register(OS.CISCO_NXOS, "show ip interface vrf all")
@register(OS.CISCO_NXOS, "show ip interface")
class ShowIpInterfaceParser(
    BaseParser[ShowIpInterfaceResult, "ShowIpInterfaceResultWithNulls"]
):
    """Parse NX-OS IPv4 interface blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceResult:
        """Group IPv4 interfaces by printed VRF."""
        return cast(ShowIpInterfaceResult, parse_interfaces(output, "IP", _detail))
