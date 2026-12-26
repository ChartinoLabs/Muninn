"""Parse NX-OS 'show ip static-route' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._tables import blocks, fields, insert, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_static_route import ShowIpStaticRouteResultWithNulls


class StaticNextHop(TypedDict):
    """Configured next hop and routing table status."""

    next_hop: str
    next_hop_vrf: NotRequired[str]
    interface: NotRequired[str]
    status: NotRequired[str]
    real_next_hop_status: NotRequired[str]


class StaticRoute(TypedDict):
    """A prefix can repeat its next hop with and without an interface."""

    next_hops: list[StaticNextHop]


class StaticVrf(TypedDict):
    """Static routes configured in one VRF."""

    vrf_id: int
    address_families: dict[AddressFamily, dict[Prefix, StaticRoute]]


class ShowIpStaticRouteResult(TypedDict):
    """IPv4 static routes grouped by VRF."""

    vrfs: dict[VrfName, StaticVrf]


def _routes(rows: list[str]) -> dict[str, StaticRoute]:
    routes: dict[str, StaticRoute] = {}
    pattern = (
        rf"({IPV4_PREFIX}), configured nh: ({IPV4_PREFIX})(?:%(\S+))?"
        rf"(?: ({INTERFACE_NAME}|--?|N/A))?"
    )
    if not rows:
        return routes
    for match, details in blocks(rows, pattern):
        hops = routes.setdefault(match[1], {"next_hops": []})["next_hops"]
        hop = StaticNextHop(next_hop=match[2])
        if present(match[3]):
            hop["next_hop_vrf"] = match[3]
        if present(match[4]):
            hop["interface"] = canonical_interface_name(match[4], os=OS.CISCO_NXOS)
        if any(
            h["next_hop"] == match[2]
            and h.get("next_hop_vrf") == hop.get("next_hop_vrf")
            and h.get("interface") == hop.get("interface")
            for h in hops
        ):
            raise ValueError(f"Duplicate route: {match[0]}")
        for line in details:
            if not fields(
                line,
                (r"\((?P<status>.+)\)", r"rnh\((?P<real_next_hop_status>.+)\)"),
                hop,
                set(),
            ):
                raise ValueError(f"Invalid route status: {line}")
        hops.append(hop)
    return routes


@register(OS.CISCO_NXOS, "show ip static-route multicast vrf all")
@register(
    OS.CISCO_NXOS,
    r"show ip static-route(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip static-route [vrf <vrf>]",
)
class ShowIpStaticRouteParser(
    BaseParser[ShowIpStaticRouteResult, "ShowIpStaticRouteResultWithNulls"]
):
    """Parse show ip static-route on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpStaticRouteResult:
        """Parse the CLI output."""
        vrfs: dict[str, StaticVrf] = {}
        for header, rows in blocks(
            lines(output), r'(?:Static|Mstatic)-route for VRF "([^"]+)"\((\d+)\)'
        ):
            vrf = StaticVrf(vrf_id=int(header[2]), address_families={})
            for family, table in blocks(rows, r"(.+) M?Static Routes:"):
                insert(vrf["address_families"], family[1], _routes(table))
            insert(vrfs, header[1], vrf)
        return {"vrfs": vrfs}
