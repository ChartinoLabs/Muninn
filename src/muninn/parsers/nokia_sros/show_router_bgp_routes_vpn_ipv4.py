"""Parser for 'show router bgp routes vpn-ipv4' on Nokia SR OS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._bgp import router_header
from muninn.parsers.nokia_sros._router_table import (
    data_lines,
    is_placeholder,
    match_row,
    read_number,
    read_table,
    records,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_bgp_routes_vpn_ipv4 import (
        ShowRouterBgpRoutesVpnIpv4ResultWithNulls,
    )


RouteDistinguisher = Annotated[str, SchemaDoc("VPN route distinguisher.")]


class VpnPath(TypedDict):
    """One path to a VPN prefix, including the printed flag string."""

    flags: str
    local_preference: NotRequired[int]
    med: NotRequired[int]
    next_hop: str
    path_id: NotRequired[int]
    label: NotRequired[int]
    as_path: NotRequired[list[str]]


class VpnRoutes(TypedDict):
    """Paths grouped by route distinguisher and network prefix."""

    route_distinguishers: dict[RouteDistinguisher, dict[Prefix, list[VpnPath]]]
    total_routes: int


class ShowRouterBgpRoutesVpnIpv4Result(TypedDict):
    """BGP router information and VPN routes by address family."""

    router_id: str
    autonomous_system: str
    local_as: str
    address_families: dict[AddressFamily, VpnRoutes]


def _path(line: str, details: list[str]) -> tuple[str, str, VpnPath]:
    route = match_row(
        rf"(\S+)\s+(\S+:\d+):({IPV4_PREFIX})\s+(\S+)\s+(\S+)",
        line,
    )
    if not details:
        raise ValueError(f"Missing next hop for {line}")
    if len(details) > 2:
        raise ValueError(f"Unexpected path row: {details[2]}")
    hop = match_row(rf"({IPV4_ADDRESS})\s+(\S+)\s+(\S+)", details[0])
    path = VpnPath(flags=route[1], next_hop=hop[1])
    if not is_placeholder(route[4]):
        path["local_preference"] = read_number(route[4], route.string)
    if not is_placeholder(route[5]):
        path["med"] = read_number(route[5], route.string)
    if not is_placeholder(hop[2]):
        path["path_id"] = read_number(hop[2], hop.string)
    if not is_placeholder(hop[3]):
        path["label"] = read_number(hop[3], hop.string)
    if len(details) == 2 and not is_placeholder(details[1].strip()):
        as_path = details[1].strip()
        if as_path == "No As-Path":
            path["as_path"] = []
        else:
            match_row(r"\d+(?:\.\d+)?(?:\s+\d+(?:\.\d+)?)*", as_path)
            path["as_path"] = as_path.split()
    return route[2], route[3], path


@register(OS.NOKIA_SROS, "show router bgp routes vpn-ipv4")
class ShowRouterBgpRoutesVpnIpv4Parser(
    BaseParser[
        ShowRouterBgpRoutesVpnIpv4Result, "ShowRouterBgpRoutesVpnIpv4ResultWithNulls"
    ]
):
    """Parse 'show router bgp routes vpn-ipv4' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterBgpRoutesVpnIpv4Result:
        """Read the router header and preserve path order for each VPN prefix."""
        lines = data_lines(output)
        header = router_header(lines)
        title, rows, totals = read_table(
            lines[5:],
            r"BGP (VPN-IPv4) Routes",
            ("Flag Network LocalPref MED", "Nexthop (Router) Path-Id Label", "As-Path"),
            r"Routes\s*:\s*(\d+)",
        )
        match_row("Legend -", lines[1])
        match_row(r"Status codes\s*:\s*.+", lines[2])
        match_row(r"l - .+", lines[3])
        match_row(r"Origin codes\s*:\s*.+", lines[4])
        routes = VpnRoutes(route_distinguishers={}, total_routes=int(totals[1]))
        for line, details in records(rows):
            rd, prefix, path = _path(line, details)
            prefixes = routes["route_distinguishers"].setdefault(rd, {})
            paths = prefixes.setdefault(prefix, [])
            if path in paths:
                raise ValueError(f"Duplicate BGP path: {line}")
            paths.append(path)
        return {
            "router_id": header[1],
            "autonomous_system": header[2],
            "local_as": header[3],
            "address_families": {title[1]: routes},
        }
