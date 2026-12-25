"""Parse IOS-XE 'show l2vpn evpn peers vxlan detail' output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    Fields,
    RouteType,
    add,
    identifier,
    interface,
    peer_fields,
    records,
)
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_peers_vxlan_detail import (
        ShowL2vpnEvpnPeersVxlanDetailResultWithNulls,
    )


Vni = Annotated[str, SchemaDoc("Local VXLAN network identifier.")]


class VxlanPeer(TypedDict):
    """Peer VNI, uptime, and route counts."""

    peer_vni: NotRequired[int]
    uptime: NotRequired[str]
    num_routes: NotRequired[dict[RouteType, int]]


class ShowL2vpnEvpnPeersVxlanDetailResult(TypedDict):
    """VXLAN peers by interface, local VNI, and peer address."""

    interfaces: dict[InterfaceName, dict[Vni, dict[NeighborAddress, VxlanPeer]]]


_FIELDS: Fields = {
    "Interface": ("interface", interface),
    "Local VNI": ("vni", str),
    "Peer VNI": ("peer_vni", int),
    "Peer IP Address": ("peer", str),
    "UP time": ("uptime", str),
}


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn peers vxlan(?: global| vni (?P<vni>\d+)"
    rf"| interface (?P<interface>{INTERFACE_ARGUMENT}))?"
    r"(?: address (?P<peer_address>[a-f0-9:.]+))? detail",
    doc_template=(
        "show l2vpn evpn peers vxlan [global | vni <vni> | interface <interface>]"
        " [address <peer-address>] detail"
    ),
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn peers vxlan detail")
class ShowL2vpnEvpnPeersVxlanDetailParser(
    BaseParser[
        ShowL2vpnEvpnPeersVxlanDetailResult,
        "ShowL2vpnEvpnPeersVxlanDetailResultWithNulls",
    ]
):
    """Parse VXLAN peer details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.VXLAN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnPeersVxlanDetailResult:
        """Read VXLAN peer details."""
        result = ShowL2vpnEvpnPeersVxlanDetailResult(interfaces={})
        for header, body in records(output, "Interface:"):
            rows = [header, *body]
            values = peer_fields(rows, _FIELDS)
            name = identifier(values, "interface", rows)
            vni = identifier(values, "vni", rows)
            peer = identifier(values, "peer", rows)
            try:
                ip_address(peer)
            except ValueError as exc:
                raise ValueError(f"Invalid peer address: {rows}") from exc
            if not vni.isdecimal():
                raise ValueError(f"Invalid local VNI: {rows}")
            peers = result["interfaces"].setdefault(name, {}).setdefault(vni, {})
            add(peers, peer, cast(VxlanPeer, values), str(rows))
        return result
