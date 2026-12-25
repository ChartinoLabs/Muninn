"""Parse IOS-XE 'show l2route evpn imet detail' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add
from muninn.parsers.iosxe._l2route import (
    ORIGIN_RTR,
    PRODUCER,
    TOPOLOGY,
    EthernetTag,
    Producer,
    RouterIp,
    details,
    producer_routes,
)
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_imet_detail import (
        ShowL2routeEvpnImetDetailResultWithNulls,
    )


class ImetRouteDetail(TypedDict):
    """Tunnel attributes and forwarding information for an IMET route."""

    route_ethernet_tag: NotRequired[int]
    tunnel_flags: NotRequired[int]
    tunnel_type: NotRequired[str]
    tunnel_labels: NotRequired[int]
    tunnel_id: NotRequired[str]
    multicast_proxy: NotRequired[str]
    next_hops: NotRequired[list[str]]


class ShowL2routeEvpnImetDetailResult(TypedDict):
    """IMET routes by EVI, Ethernet tag, producer, and router."""

    evis: dict[Evi, dict[EthernetTag, dict[Producer, dict[RouterIp, ImetRouteDetail]]]]


_FIELDS: Fields = {
    "Route Ethernet Tag": ("route_ethernet_tag", int),
    "Tunnel Flags": ("tunnel_flags", int),
    "Tunnel Type": ("tunnel_type", str),
    "Tunnel Labels": ("tunnel_labels", int),
    "Tunnel ID": ("tunnel_id", str),
    "Multicast Proxy": ("multicast_proxy", str),
}


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn imet(?: {TOPOLOGY})?(?: {PRODUCER})?"
    rf"(?: {ORIGIN_RTR})? detail",
    doc_template=(
        "show l2route evpn imet [topology <topology>] [producer <producer>]"
        " [origin-rtr <origin-rtr>] detail"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn imet detail")
class ShowL2routeEvpnImetDetailParser(
    BaseParser[
        ShowL2routeEvpnImetDetailResult, "ShowL2routeEvpnImetDetailResultWithNulls"
    ]
):
    """Parse IMET routes by EVI, Ethernet tag, producer, and router."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnImetDetailResult:
        """Read the labeled route records."""
        result = ShowL2routeEvpnImetDetailResult(evis={})
        for keys, fields in details(output, ("Router IP Addr",), _FIELDS):
            evi, tag, producer, router = keys
            entry = cast(ImetRouteDetail, fields)
            routers = producer_routes(result["evis"], evi, tag, producer)
            add(routers, router, entry, " ".join(keys))
        return result
