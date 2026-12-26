"""Parse 'show ip mroute vrf all' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._mroute import RouteTable, route_tables
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_mroute_vrf_all import (
        ShowIpMrouteVrfAllResultWithNulls,
    )


class ShowIpMrouteVrfAllResult(TypedDict):
    """IP multicast routing tables by VRF."""

    vrfs: dict[VrfName, RouteTable]


@register(OS.CISCO_NXOS, "show ip mroute shared-tree vrf all")
@register(OS.CISCO_NXOS, "show ip mroutes vrf all")
@register(OS.CISCO_NXOS, "show ip mroute vrf all")
class ShowIpMrouteVrfAllParser(
    BaseParser[ShowIpMrouteVrfAllResult, "ShowIpMrouteVrfAllResultWithNulls"]
):
    """Parse 'show ip mroute vrf all' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteVrfAllResult:
        """Parse 'show ip mroute vrf all' output."""
        return {"vrfs": route_tables(output, "IP")}
