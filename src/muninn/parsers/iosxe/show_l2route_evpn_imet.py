"""Parse IOS-XE 'show l2route evpn imet' output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, present
from muninn.parsers.iosxe._l2route import (
    ORIGIN_RTR,
    PRODUCER,
    TOPOLOGY,
    EthernetTag,
    Producer,
    RouterIp,
    producer_routes,
    route_cells,
    table,
)
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_imet import (
        ShowL2routeEvpnImetResultWithNulls,
    )


class ImetRoute(TypedDict):
    """Tunnel information from an inclusive multicast route."""

    type: NotRequired[int | str]
    label: NotRequired[int]
    tunnel_id: NotRequired[str]
    multicast_proxy: NotRequired[str]


class ShowL2routeEvpnImetResult(TypedDict):
    """IMET routes by EVI, Ethernet tag, producer, and router."""

    evis: dict[Evi, dict[EthernetTag, dict[Producer, dict[RouterIp, ImetRoute]]]]


_HEADER = "EVI ETAG Prod Router IP Addr Type Label Tunnel ID Multicast Proxy"


def _route(line: str, starts: list[int]) -> tuple[str, str, str, str, ImetRoute]:
    try:
        evi, tag, producer, router, kind, label, tunnel, proxy = route_cells(
            line, starts
        )
        if not (evi.isdecimal() and tag.isdecimal() and present(producer)):
            raise ValueError
        ip_address(router)
        entry = ImetRoute()
        if present(kind):
            entry["type"] = int(kind) if kind.isdecimal() else kind
        if present(label):
            entry["label"] = int(label)
        if present(tunnel):
            entry["tunnel_id"] = tunnel
        if present(proxy):
            entry["multicast_proxy"] = proxy
    except ValueError as exc:
        raise ValueError(f"Invalid IMET route: {line}") from exc
    return evi, tag, producer, router, entry


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn imet {TOPOLOGY}(?: {PRODUCER}(?: {ORIGIN_RTR})?)?",
    doc_template=(
        "show l2route evpn imet topology <topology> [producer <producer>"
        " [origin-rtr <origin-rtr>]]"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn imet")
class ShowL2routeEvpnImetParser(
    BaseParser[ShowL2routeEvpnImetResult, "ShowL2routeEvpnImetResultWithNulls"]
):
    """Parse IMET routes by EVI, Ethernet tag, producer, and router."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnImetResult:
        """Read the route table."""
        result = ShowL2routeEvpnImetResult(evis={})
        for line, starts in table(output, _HEADER, cls.command):
            evi, tag, producer, router, entry = _route(line, starts)
            routers = producer_routes(result["evis"], evi, tag, producer)
            add(routers, router, entry, line)
        return result
