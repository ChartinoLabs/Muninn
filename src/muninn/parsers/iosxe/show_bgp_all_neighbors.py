"""Parser for BGP neighbors in all VRFs on IOS and IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_ip_bgp_neighbors import (
    NeighborSession,
    _parse_neighbor_block,
    _split_neighbor_blocks,
)
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfNameOrDefault
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_all_neighbors import (
        ShowBgpAllNeighborsResultWithNulls,
    )


class VrfEntry(TypedDict):
    """Schema for the neighbors in one VRF."""

    neighbors: dict[NeighborAddress, NeighborSession]


class ShowBgpAllNeighborsResult(TypedDict):
    """Schema for 'show bgp all neighbors' parsed output."""

    vrfs: dict[VrfNameOrDefault, VrfEntry]


@register(OS.CISCO_IOSXE, r"show bgp all neighbors (?P<neighbor>[\dA-Fa-f:.]+)")
@register(OS.CISCO_IOSXE, "show bgp all neighbors")
@register(OS.CISCO_IOSXE, "show ip bgp all neighbors")
@register(OS.CISCO_IOSXE, "show ip bgp vpnv4 all neighbors")
@register(OS.CISCO_IOS, "show ip bgp vpnv4 all neighbors")
class ShowBgpAllNeighborsParser(
    BaseParser["ShowBgpAllNeighborsResult", "ShowBgpAllNeighborsResultWithNulls"]
):
    """Parser for BGP neighbors grouped by VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllNeighborsResult:
        """Parse BGP neighbors in all VRFs."""
        vrfs: dict[str, VrfEntry] = {}
        for address, lines in _split_neighbor_blocks(output):
            entry = _parse_neighbor_block(lines)
            vrf = entry.pop("vrf", "default")
            neighbors = vrfs.setdefault(vrf, {"neighbors": {}})["neighbors"]
            session = cast(NeighborSession, entry)
            # A session is printed again under each address family it carries.
            families = {
                **neighbors.get(address, {}).get("address_families", {}),
                **session.get("address_families", {}),
            }
            if families:
                session["address_families"] = families
            neighbors[address] = session
        return {"vrfs": vrfs}
