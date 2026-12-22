"""Parse IOS-XR 'show l2route evpn mac-ip all'."""

from typing import TYPE_CHECKING, Annotated, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from .show_l2route_evpn_mac_all import (
    MacAddress,
    Producers,
    TopologyId,
    add_route,
    route_lines,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2route_evpn_mac_ip_all import (
        ShowL2routeEvpnMacIpAllResultWithNulls,
    )

BindingAddress = Annotated[
    str, SchemaDoc("IP address associated with the MAC address.")
]

Routes = dict[TopologyId, dict[MacAddress, dict[BindingAddress, Producers]]]


@register(OS.CISCO_IOSXR, "show l2route evpn mac-ip all")
class ShowL2routeEvpnMacIpAllParser(
    BaseParser[Routes, "ShowL2routeEvpnMacIpAllResultWithNulls"]
):
    """Parse l2route evpn mac-ip all output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Routes:
        """Extract l2route evpn mac-ip all data."""
        rows: Routes = {}
        for fields, hops in route_lines(output):
            topology, mac, address, producer = fields
            bindings = rows.setdefault(topology, {}).setdefault(mac, {})
            add_route(bindings.setdefault(address, {}), producer, hops)
        if not rows and "Topo ID" not in output:
            raise ValueError("Missing route table")
        return rows
