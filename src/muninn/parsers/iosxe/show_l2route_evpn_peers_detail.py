"""Parse IOS-XE 'show l2route evpn peers detail' output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._evpn import (
    Fields,
    RouteType,
    add,
    identifier,
    peer_fields,
    records,
)
from muninn.parsers.iosxe._l2route import TOPOLOGY, EthernetTag
from muninn.parsers.iosxe.show_l2route_evpn_peers import Topology
from muninn.registry import register
from muninn.schema import Evi, NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_peers_detail import (
        ShowL2routeEvpnPeersDetailResultWithNulls,
    )


class PeerDetail(TypedDict):
    """Topology ID, encapsulation, uptime, and route counts for one peer."""

    topology_id: NotRequired[str]
    encapsulation: NotRequired[str]
    uptime: NotRequired[str]
    num_routes: NotRequired[dict[RouteType, int]]


class ShowL2routeEvpnPeersDetailResult(TypedDict):
    """Peers by EVI, Ethernet tag, topology name, and peer IP."""

    evis: dict[
        Evi, dict[EthernetTag, dict[Topology, dict[NeighborAddress, PeerDetail]]]
    ]


_FIELDS: Fields = {
    "EVPN Instance": ("evi", str),
    "Ethernet Tag": ("tag", str),
    "Topology": ("topology", str),
    "Topology ID": ("topology_id", str),
    "Peer IP": ("peer", str),
    "Encapsulation": ("encapsulation", str),
    "Up Time": ("uptime", str),
}


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn peers(?: {TOPOLOGY})?"
    r"(?: peer-ip (?P<peer_ip>[a-f0-9:.]+))? detail",
    doc_template=(
        "show l2route evpn peers [topology <topology>] [peer-ip <peer-ip>] detail"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn peers detail")
class ShowL2routeEvpnPeersDetailParser(
    BaseParser[
        ShowL2routeEvpnPeersDetailResult, "ShowL2routeEvpnPeersDetailResultWithNulls"
    ]
):
    """Parse EVPN peer details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnPeersDetailResult:
        """Read EVPN peer details."""
        result = ShowL2routeEvpnPeersDetailResult(evis={})
        output = command_body(output, r"sh(?:ow)? l2route evpn peers .*")
        for header, body in records(output, "EVPN Instance:"):
            rows = [header, *body]
            values = peer_fields(rows, _FIELDS)
            evi = identifier(values, "evi", rows)
            tag = identifier(values, "tag", rows)
            topology = identifier(values, "topology", rows)
            peer = identifier(values, "peer", rows)
            try:
                ip_address(peer)
            except ValueError as exc:
                raise ValueError(f"Invalid peer address: {rows}") from exc
            if not evi.isdecimal() or not tag.isdecimal():
                raise ValueError(f"Invalid EVPN instance or tag: {rows}")
            peers = (
                result["evis"]
                .setdefault(evi, {})
                .setdefault(tag, {})
                .setdefault(topology, {})
            )
            add(peers, peer, cast(PeerDetail, values), str(rows))
        return result
