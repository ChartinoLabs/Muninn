"""VPNv6 unicast summary for a single IOS-XE VRF."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_bgp_summary import NeighborEntry
from muninn.parsers.iosxe.show_bgp_all_summary import ShowBgpAllSummaryParser
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_vpnv6_unicast_vrf_summary import (
        VpnSummaryWithNulls,
    )


class Peer(NeighborEntry):
    """Prefix reception is known only for established sessions."""

    receives_prefixes: NotRequired[bool]


class VpnSummary(TypedDict):
    """One VPNv6 family, keyed by peer address within the VRF."""

    router_id: str
    local_as: str
    neighbors: dict[NeighborAddress, Peer]


@register(OS.CISCO_IOSXE, r"show bgp vpnv6 unicast vrf (?P<vrf>[^\s*]+) summary")
class ShowBgpVpnv6UnicastVrfSummaryParser(
    BaseParser[VpnSummary, "VpnSummaryWithNulls"]
):
    """Read the unlabelled VPNv6 section using the shared summary parser."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> VpnSummary:
        """Separate sessions carrying routes from established but empty sessions."""
        section = ShowBgpAllSummaryParser.parse(
            f"For address family: VPNv6 Unicast\n{output}"
        )
        family = section["address_families"]["VPNv6 Unicast"]
        peers: dict[str, Peer] = {}
        for address, neighbor in family["neighbors"].items():
            peer: Peer = {**neighbor}
            received = neighbor["state_pfxrcd"]
            if received.isdecimal():
                peer["receives_prefixes"] = int(received) > 0
            peers[address] = peer
        return {
            "router_id": family["router_id"],
            "local_as": family["local_as"],
            "neighbors": peers,
        }
