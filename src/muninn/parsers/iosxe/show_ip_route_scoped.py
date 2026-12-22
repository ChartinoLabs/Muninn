"""IOS-XE VRF and IS-IS views of the IPv4 routing table."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_route import (
    GatewayOfLastResortEntry,
    NextHopEntry,
    ShowIpRouteParser,
)
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_route_scoped import ScopedRoutesWithNulls

GatewayKey = Annotated[
    str, SchemaDoc("Next-hop address or `direct` for a directly connected route.")
]
EgressKey = Annotated[
    str, SchemaDoc("Outgoing interface name or `recursive` when no interface is shown.")
]


class Route(TypedDict):
    """Installed paths grouped by resolution VRF, gateway and egress."""

    protocol: str
    type: NotRequired[str]
    next_hops: dict[VrfName, dict[GatewayKey, dict[EgressKey, NextHopEntry]]]


class ScopedRoutes(TypedDict):
    """One selected table."""

    vrf: str
    routes: dict[Prefix, Route]
    gateway_of_last_resort: NotRequired[GatewayOfLastResortEntry]


@register(OS.CISCO_IOSXE, r"show ip route vrf (?P<vrf>[^\s*]+)")
@register(OS.CISCO_IOSXE, "show ip route isis")
class ShowIpRouteScopedParser(BaseParser[ScopedRoutes, "ScopedRoutesWithNulls"]):
    """Reuse the IOS route grammar and index paths without relying on ECMP order."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ScopedRoutes:
        """Group recursive and directly connected paths in the same tree."""
        table = ShowIpRouteParser.parse(output)
        result: ScopedRoutes = {"vrf": table["vrf"], "routes": {}}
        if "gateway_of_last_resort" in table:
            result["gateway_of_last_resort"] = table["gateway_of_last_resort"]
        for prefix, row in table["routes"].items():
            route: Route = {"protocol": row["protocol"], "next_hops": {}}
            if "type" in row:
                route["type"] = row["type"]
            for hop in row["next_hops"]:
                if not hop:
                    msg = f"Unrecognized forwarding path for {prefix}"
                    raise ValueError(msg)
                vrf = hop.get("vrf_leak", table["vrf"])
                gateway = hop.get("next_hop", "direct")
                interface = hop.get("outgoing_interface", "recursive")
                paths = route["next_hops"].setdefault(vrf, {}).setdefault(gateway, {})
                if interface in paths:
                    msg = f"Duplicate path {prefix} via {gateway} on {interface}"
                    raise ValueError(msg)
                paths[interface] = hop
            result["routes"][prefix] = route
        return result
