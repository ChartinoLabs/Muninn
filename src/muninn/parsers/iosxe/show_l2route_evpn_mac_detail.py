"""Parse IOS-XE 'show l2route evpn mac detail' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add
from muninn.parsers.iosxe._l2route import (
    ESI,
    MAC_FILTER,
    NEXT_HOP,
    PRODUCER,
    TOPOLOGY,
    EthernetTag,
    MacAddress,
    Producer,
    details,
    producer_routes,
)
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_mac_detail import (
        ShowL2routeEvpnMacDetailResultWithNulls,
    )


class MacRouteDetail(TypedDict):
    """Details of a single MAC route."""

    sequence_number: NotRequired[int]
    esi: NotRequired[str]
    next_hops: NotRequired[list[str]]
    flags: NotRequired[str]
    mac_ip_routes: NotRequired[int]
    default_gateways: NotRequired[int]


class ShowL2routeEvpnMacDetailResult(TypedDict):
    """MAC routes by EVI, Ethernet tag, producer, and MAC address."""

    evis: dict[Evi, dict[EthernetTag, dict[Producer, dict[MacAddress, MacRouteDetail]]]]


_FIELDS: Fields = {
    "Sequence Number": ("sequence_number", int),
    "ESI": ("esi", str),
    "Flags": ("flags", str),
    "Num of MAC IP Route(s)": ("mac_ip_routes", int),
    "Num of Default Gateways": ("default_gateways", int),
}


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac(?: {TOPOLOGY})?"
    rf"(?: {NEXT_HOP})?(?: {MAC_FILTER})?(?: {ESI})? detail",
    doc_template=(
        "show l2route evpn mac [topology <topology>]"
        " [next-hop <next-hop>] [mac-address <mac-address>] [esi <esi>] detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac {PRODUCER}"
    rf"(?: {NEXT_HOP})?(?: {MAC_FILTER})?(?: {ESI})? detail",
    doc_template=(
        "show l2route evpn mac producer <producer>"
        " [next-hop <next-hop>] [mac-address <mac-address>] [esi <esi>] detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac {TOPOLOGY} {PRODUCER} {MAC_FILTER}(?: {ESI})? detail",
    doc_template=(
        "show l2route evpn mac topology <topology> producer <producer>"
        " mac-address <mac-address> [esi <esi>] detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac {TOPOLOGY} {PRODUCER} {NEXT_HOP}"
    rf" {MAC_FILTER} {ESI} detail",
    doc_template=(
        "show l2route evpn mac topology <topology> producer <producer>"
        " next-hop <next-hop> mac-address <mac-address> esi <esi> detail"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn mac detail")
class ShowL2routeEvpnMacDetailParser(
    BaseParser[
        ShowL2routeEvpnMacDetailResult, "ShowL2routeEvpnMacDetailResultWithNulls"
    ]
):
    """Parse MAC routes by EVI, Ethernet tag, producer, and MAC address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnMacDetailResult:
        """Read the labeled route records."""
        result = ShowL2routeEvpnMacDetailResult(evis={})
        for keys, fields in details(output, ("MAC Address",), _FIELDS):
            evi, tag, producer, mac = keys
            entry = cast(MacRouteDetail, fields)
            routes = producer_routes(result["evis"], evi, tag, producer)
            add(routes, mac, entry, " ".join(keys))
        return result
