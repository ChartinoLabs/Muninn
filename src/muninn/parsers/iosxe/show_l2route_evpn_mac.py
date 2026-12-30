"""Parse IOS-XE 'show l2route evpn mac' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, present
from muninn.parsers.iosxe._l2route import (
    ESI,
    MAC_FILTER,
    NEXT_HOP,
    PRODUCER,
    TOPOLOGY,
    EthernetTag,
    MacAddress,
    Producer,
    mac_rows,
    producer_routes,
)
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_mac import (
        ShowL2routeEvpnMacResultWithNulls,
    )


class MacRoute(TypedDict):
    """Forwarding information for one MAC address."""

    sequence_number: NotRequired[int]
    next_hops: NotRequired[list[str]]


class ShowL2routeEvpnMacResult(TypedDict):
    """MAC routes by EVI, Ethernet tag, producer, and MAC address."""

    evis: dict[Evi, dict[EthernetTag, dict[Producer, dict[MacAddress, MacRoute]]]]


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac(?: {TOPOLOGY})?"
    rf"(?: {NEXT_HOP})?(?: {MAC_FILTER})?(?: {ESI})?",
    doc_template=(
        "show l2route evpn mac [topology <topology>]"
        " [next-hop <next-hop>] [mac-address <mac-address>] [esi <esi>]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac {PRODUCER}"
    rf"(?: {NEXT_HOP})?(?: {MAC_FILTER})?(?: {ESI})?",
    doc_template=(
        "show l2route evpn mac producer <producer>"
        " [next-hop <next-hop>] [mac-address <mac-address>] [esi <esi>]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac {TOPOLOGY} {PRODUCER} {MAC_FILTER}(?: {ESI})?",
    doc_template=(
        "show l2route evpn mac topology <topology> producer <producer>"
        " mac-address <mac-address> [esi <esi>]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn mac {TOPOLOGY} {PRODUCER} {NEXT_HOP} {MAC_FILTER} {ESI}",
    doc_template=(
        "show l2route evpn mac topology <topology> producer <producer>"
        " next-hop <next-hop> mac-address <mac-address> esi <esi>"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn mac")
class ShowL2routeEvpnMacParser(
    BaseParser[ShowL2routeEvpnMacResult, "ShowL2routeEvpnMacResultWithNulls"]
):
    """Parse MAC routes by EVI, Ethernet tag, producer, and MAC address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MAC})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnMacResult:
        """Read the route table."""
        result = ShowL2routeEvpnMacResult(evis={})
        for keys, hops in mac_rows(output, cls.command, with_ip=False):
            evi, tag, producer, mac, sequence = keys
            entry = MacRoute()
            if present(sequence):
                entry["sequence_number"] = int(sequence)
            if hops:
                entry["next_hops"] = hops
            routes = producer_routes(result["evis"], evi, tag, producer)
            add(routes, mac, entry, " ".join(keys))
        return result
