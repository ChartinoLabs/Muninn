"""Parse IOS-XE 'show l2route evpn peers' output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, present
from muninn.parsers.iosxe._l2route import TOPOLOGY, EthernetTag, route_cells, table
from muninn.registry import register
from muninn.schema import Evi, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_peers import (
        ShowL2routeEvpnPeersResultWithNulls,
    )


Topology = Annotated[str, SchemaDoc("Topology name.")]


class Peer(TypedDict):
    """Encapsulation, route count, and uptime of an EVPN peer."""

    encapsulation: NotRequired[str]
    num_routes: NotRequired[int]
    uptime: NotRequired[str]


class ShowL2routeEvpnPeersResult(TypedDict):
    """EVPN peers by EVI, Ethernet tag, topology, and peer IP."""

    evis: dict[Evi, dict[EthernetTag, dict[Topology, dict[NeighborAddress, Peer]]]]


_HEADER = "Topo Name EVI ETAG Peer-IP Encap Num Routes Up Time"


def _peer(line: str, starts: list[int]) -> tuple[str, str, str, str, Peer]:
    try:
        name, evi, tag, peer, encap, routes, uptime = route_cells(line, starts)
        if not (present(name) and evi.isdecimal() and tag.isdecimal()):
            raise ValueError
        ip_address(peer)
        entry = Peer()
        if present(encap):
            entry["encapsulation"] = encap
        if present(routes):
            entry["num_routes"] = int(routes)
        if present(uptime):
            entry["uptime"] = uptime
    except ValueError as exc:
        raise ValueError(f"Invalid EVPN peer: {line}") from exc
    return evi, tag, name, peer, entry


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn peers(?: {TOPOLOGY})?(?: peer-ip (?P<peer_ip>[a-f0-9:.]+))?",
    doc_template="show l2route evpn peers [topology <topology>] [peer-ip <peer-ip>]",
)
@register(OS.CISCO_IOSXE, "show l2route evpn peers")
class ShowL2routeEvpnPeersParser(
    BaseParser[ShowL2routeEvpnPeersResult, "ShowL2routeEvpnPeersResultWithNulls"]
):
    """Parse EVPN peers by EVI, Ethernet tag, topology, and peer IP."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnPeersResult:
        """Read the route table."""
        result = ShowL2routeEvpnPeersResult(evis={})
        for line, starts in table(output, _HEADER, cls.command):
            evi, tag, name, peer, entry = _peer(line, starts)
            peers = (
                result["evis"]
                .setdefault(evi, {})
                .setdefault(tag, {})
                .setdefault(name, {})
            )
            add(peers, peer, entry, line)
        return result
