"""Parse IOS-XE 'show l2route evpn mac ip detail' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add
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
    details,
    producer_routes,
)
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_mac_ip_detail import (
        ShowL2routeEvpnMacIpDetailResultWithNulls,
    )


class MacIpRouteDetail(TypedDict):
    """Details of a single host binding."""

    sequence_number: NotRequired[int]
    esi: NotRequired[str]
    next_hops: NotRequired[list[str]]
    label2: NotRequired[int]
    mac_route_flags: NotRequired[str]


class ShowL2routeEvpnMacIpDetailResult(TypedDict):
    """MAC and IP bindings by EVI, tag, producer, MAC, and host."""

    evis: dict[
        Evi,
        dict[
            EthernetTag,
            dict[Producer, dict[MacAddress, dict[HostIp, MacIpRouteDetail]]],
        ],
    ]


_FIELDS: Fields = {
    "Sequence Number": ("sequence_number", int),
    "ESI": ("esi", str),
    "Label 2": ("label2", int),
    "MAC Route Flags": ("mac_route_flags", str),
}


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn default-gateway {HOST_IP}(?: {TOPOLOGY}"
    rf"(?: {PRODUCER}(?: {NEXT_HOP}(?: {MAC_FILTER})?(?: {ESI})?)?)?)? detail",
    doc_template=(
        "show l2route evpn default-gateway host-ip <host-ip> [topology <topology>"
        " [producer <producer> [next-hop <next-hop> [mac-address <mac-address>]"
        " [esi <esi>]]]] detail"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn default-gateway detail")
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {HOST_IP}(?: {TOPOLOGY})?"
    rf"(?: {NEXT_HOP})?(?: {MAC_FILTER})?(?: {ESI})? detail",
    doc_template=(
        "show l2route evpn mac ip host-ip <host-ip> [topology <topology>]"
        " [next-hop <next-hop>] [mac-address <mac-address>] [esi <esi>] detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac ip {HOST_IP}"
    rf"(?: {TOPOLOGY})? {PRODUCER} {MAC_FILTER}(?: {ESI})? detail",
    doc_template=(
        "show l2route evpn mac ip host-ip <host-ip> [topology <topology>]"
        " producer <producer> mac-address <mac-address> [esi <esi>] detail"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn mac ip detail")
class ShowL2routeEvpnMacIpDetailParser(
    BaseParser[
        ShowL2routeEvpnMacIpDetailResult, "ShowL2routeEvpnMacIpDetailResultWithNulls"
    ]
):
    """Parse MAC and IP bindings by EVI, tag, producer, MAC, and host."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnMacIpDetailResult:
        """Read the labeled route records."""
        result = ShowL2routeEvpnMacIpDetailResult(evis={})
        for keys, fields in details(output, ("MAC Address", "Host IP"), _FIELDS):
            evi, tag, producer, mac, host = keys
            entry = cast(MacIpRouteDetail, fields)
            routes = producer_routes(result["evis"], evi, tag, producer)
            add(routes.setdefault(mac, {}), host, entry, " ".join(keys))
        return result
