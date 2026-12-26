"""Parse IOS-XE show ip bgp mdt vrf output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from .show_bgp_all import RouteDistinguisher
from .show_bgp_all_neighbors_routes import NeighborTable, RdEntry, _table

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_mdt_vrf import ShowIpBgpMdtVrfResultWithNulls


class ShowIpBgpMdtVrfResult(TypedDict):
    """MDT table with routes grouped by route distinguisher."""

    table_version: int
    router_id: str
    route_distinguishers: dict[RouteDistinguisher, RdEntry]


@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>[\w-]+) mdt vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip bgp <address-family> mdt vrf <vrf>",
)
class ShowIpBgpMdtVrfParser(
    BaseParser[ShowIpBgpMdtVrfResult, "ShowIpBgpMdtVrfResultWithNulls"]
):
    """Read the BGP table without requiring an address family heading."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.MULTICAST, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpMdtVrfResult:
        """Parse show ip bgp mdt vrf output."""
        section = NeighborTable()
        _table(cli_lines(output), section)
        if section.get("routes"):
            network = next(iter(section["routes"]))
            raise ValueError(f"MDT route without a route distinguisher: {network}")
        if "total_prefixes" in section:
            raise ValueError(
                f"Unexpected MDT prefix total: {section['total_prefixes']}"
            )
        if "table_version" not in section or "route_distinguishers" not in section:
            raise ValueError("Missing MDT table or route distinguisher")
        return ShowIpBgpMdtVrfResult(
            table_version=section["table_version"],
            router_id=section["router_id"],
            route_distinguishers=section["route_distinguishers"],
        )
