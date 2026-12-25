"""Parse 'show ipv6 mroute' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._mroute import RouteTable, route_tables
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_mroute import ShowIpv6MrouteResultWithNulls


class ShowIpv6MrouteResult(TypedDict):
    """IPv6 multicast routing tables by VRF."""

    vrfs: dict[VrfName, RouteTable]


@register(OS.CISCO_NXOS, "show ipv6 mroute vrf all")
@register(OS.CISCO_NXOS, "show ipv6 mroute")
class ShowIpv6MrouteParser(
    BaseParser[ShowIpv6MrouteResult, "ShowIpv6MrouteResultWithNulls"]
):
    """Parse 'show ipv6 mroute' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MrouteResult:
        """Parse 'show ipv6 mroute' output."""
        return {"vrfs": route_tables(output, "IPv6")}
