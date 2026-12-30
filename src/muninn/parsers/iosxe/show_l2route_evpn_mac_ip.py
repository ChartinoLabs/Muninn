"""Parse IOS-XE EVPN MAC/IP and default gateway tables."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add
from muninn.parsers.iosxe._l2route import (
    ESI,
    HOST_IP,
    MAC_FILTER,
    NEXT_HOP,
    PRODUCER,
    TOPOLOGY,
    EthernetTag,
    HostIp,
    MacAddress,
    Producer,
    mac_rows,
    producer_routes,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_mac_ip import (
        ShowL2routeEvpnMacIpResultWithNulls,
    )


class MacIpRoute(TypedDict):
    """Forwarding information for one host binding."""

    next_hops: NotRequired[list[str]]


class ShowL2routeEvpnMacIpResult(TypedDict):
    """MAC and IP bindings by EVI, tag, producer, MAC, and host."""

    evis: dict[
        Evi,
        dict[EthernetTag, dict[Producer, dict[MacAddress, dict[HostIp, MacIpRoute]]]],
    ]


@register(
    OS.CISCO_IOSXE,
    r"show l2route evpn default-gateway"
    # The host + topology + MAC + ESI form takes a bare MAC below.
    rf"(?! host-ip \S+ topology \S+ mac-address \S+ esi )(?: {HOST_IP})?"
    rf"(?: {TOPOLOGY})?(?: {PRODUCER})?(?: {NEXT_HOP})?(?: {MAC_FILTER})?(?: {ESI})?",
    doc_template=(
        "show l2route evpn default-gateway [host-ip <host-ip>] [topology"
        " <topology>] [producer <producer>] [next-hop <next-hop>] [mac-address"
        " <mac-address>] [esi <esi>]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn default-gateway {HOST_IP} {TOPOLOGY}"
    rf" (?P<mac_address>{MAC_ADDRESS}) {ESI}",
    doc_template=(
        "show l2route evpn default-gateway host-ip <host-ip> topology"
        " <topology> <mac-address> esi <esi>"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn default-gateway")
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip(?: {HOST_IP})? {ESI}",
    doc_template="show l2route evpn mac ip [host-ip <host-ip>] esi <esi>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {HOST_IP}",
    doc_template="show l2route evpn mac ip host-ip <host-ip>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {MAC_FILTER}(?: {ESI})?",
    doc_template="show l2route evpn mac ip mac-address <mac-address> [esi <esi>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {HOST_IP} {MAC_FILTER} {ESI}",
    doc_template=(
        "show l2route evpn mac ip host-ip <host-ip> mac-address <mac-address> esi <esi>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {HOST_IP} {NEXT_HOP} {MAC_FILTER} {ESI}",
    doc_template=(
        "show l2route evpn mac ip host-ip <host-ip> next-hop <next-hop>"
        " mac-address <mac-address> esi <esi>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {HOST_IP}"
    rf"(?: {TOPOLOGY})? {PRODUCER} {NEXT_HOP} {MAC_FILTER} {ESI}",
    doc_template=(
        "show l2route evpn mac ip host-ip <host-ip> [topology <topology>]"
        " producer <producer> next-hop <next-hop> mac-address <mac-address>"
        " esi <esi>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {NEXT_HOP}(?: {MAC_FILTER}(?: {ESI})?)?",
    doc_template=(
        "show l2route evpn mac ip next-hop <next-hop> [mac-address"
        " <mac-address> [esi <esi>]]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {PRODUCER}(?: {NEXT_HOP}"
    rf"(?: {MAC_FILTER}(?: {ESI})?)?)?",
    doc_template=(
        "show l2route evpn mac ip producer <producer> [next-hop <next-hop>"
        " [mac-address <mac-address> [esi <esi>]]]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {TOPOLOGY}(?: {PRODUCER}"
    rf"(?: {NEXT_HOP}(?: {MAC_FILTER}(?: {ESI})?)?)?)?",
    doc_template=(
        "show l2route evpn mac ip topology <topology> [producer <producer>"
        " [next-hop <next-hop> [mac-address <mac-address> [esi <esi>]]]]"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn mac ip")
class ShowL2routeEvpnMacIpParser(
    BaseParser[ShowL2routeEvpnMacIpResult, "ShowL2routeEvpnMacIpResultWithNulls"]
):
    """Parse MAC and IP bindings by EVI, tag, producer, MAC, and host."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnMacIpResult:
        """Read the route table."""
        result = ShowL2routeEvpnMacIpResult(evis={})
        for keys, hops in mac_rows(output, cls.command, with_ip=True):
            evi, tag, producer, mac, host = keys
            entry = MacIpRoute()
            if hops:
                entry["next_hops"] = hops
            routes = producer_routes(result["evis"], evi, tag, producer)
            add(routes.setdefault(mac, {}), host, entry, " ".join(keys))
        return result
