"""Parser for 'show ip bgp neighbors advertised-routes' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_ip_bgp_neighbors_advertised_routes import (
        ShowIpBgpNeighborsAdvertisedRoutesResultWithNulls,
    )

NextHopAddress = Annotated[str, SchemaDoc("Next-hop IPv4 address.")]
Network = Annotated[
    str, SchemaDoc("Advertised IPv4 network with or without a prefix length.")
]


class RoutePath(TypedDict):
    """Schema for a single advertised BGP route."""

    status_codes: str
    next_hop: str
    metric: NotRequired[int]
    local_pref: NotRequired[int]
    weight: int
    path: NotRequired[str]
    origin: NotRequired[str]


class RouteEntry(RoutePath):
    """First advertisement and further paths keyed by next hop."""

    additional_paths: NotRequired[dict[NextHopAddress, RoutePath]]


class ShowIpBgpNeighborsAdvertisedRoutesResult(TypedDict):
    """Schema for 'show ip bgp neighbors advertised-routes' parsed output."""

    local_router_id: str
    table_version: int
    routes: NotRequired[dict[Network, RouteEntry]]
    total_prefixes: NotRequired[int]
    route_distinguisher: NotRequired[str]
    vrf: NotRequired[str]
    vrf_router_id: NotRequired[str]


# --- Header patterns ---
_TABLE_VERSION_RE = re.compile(
    r"^BGP table version is (\d+),\s*local router ID is (\S+)\s*$"
)

# --- Column header detection ---
_COLUMN_HEADER_RE = re.compile(
    r"^\s*Network\s+Next\s*Hop\s+Metric\s+LocPrf\s+Weight\s+Path"
)

# --- Total prefixes ---
_TOTAL_PREFIXES_RE = re.compile(r"^Total number of prefixes (\d+)\s*$")

_RD_RE = re.compile(
    r"Route Distinguisher: (\S+) \(default for vrf (\S+)\)"
    rf" VRF Router ID ({IPV4_ADDRESS})"
)
_PREFIX_RE = re.compile(rf"({IPV4_ADDRESS}(?:/\d+)?)")


def _parse_path(status: str, line: str, header: str) -> RoutePath:
    # The numeric columns are right-aligned, even on continuation lines.
    metric = header.index("Metric")
    pref = header.index("LocPrf")
    weight = header.index("Weight")
    path = header.index("Path")
    hop = line[header.index("Next") : metric].strip()
    tail = line[path:].strip()
    if not re.fullmatch(IPV4_ADDRESS, hop):
        msg = f"Invalid advertised route: {line}"
        raise ValueError(msg)
    origin = tail[-1:] if tail.endswith(("i", "e", "?")) else ""
    entry = RoutePath(
        status_codes=status,
        next_hop=hop,
        weight=int(line[weight:path]),
    )
    if origin:
        entry["origin"] = origin
    if value := line[metric:pref].strip():
        entry["metric"] = int(value)
    if value := line[pref:weight].strip():
        entry["local_pref"] = int(value)
    if value := tail.removesuffix(origin).strip():
        entry["path"] = value
    return entry


def _store_path(routes: dict[str, RouteEntry], network: str, path: RoutePath) -> None:
    if network not in routes:
        routes[network] = RouteEntry(**path)
        return
    route = routes[network]
    hop = path["next_hop"]
    if hop == route["next_hop"]:
        # Repeated advertisements for the same hop replace the previous value.
        routes[network] = RouteEntry(**path)
        if "additional_paths" in route:
            routes[network]["additional_paths"] = route["additional_paths"]
        return
    route.setdefault("additional_paths", {})[hop] = path


def _parse_table(
    header: str, lines: list[str], result: ShowIpBgpNeighborsAdvertisedRoutesResult
) -> None:
    network_col = header.index("Network")
    hop_col = header.index("Next")
    pending: tuple[str, str] | None = None
    for raw in lines:
        line = raw.strip()
        if match := _TOTAL_PREFIXES_RE.fullmatch(line):
            result["total_prefixes"] = int(match[1])
            break
        if rd := _RD_RE.fullmatch(line):
            if result["routes"] or pending or "vrf" in result:
                msg = "Multiple route distinguishers in advertised routes"
                raise ValueError(msg)
            result.update(route_distinguisher=rd[1], vrf=rd[2], vrf_router_id=rd[3])
            continue
        prefix = _PREFIX_RE.fullmatch(
            raw[network_col:].strip()
        ) or _PREFIX_RE.fullmatch(raw[network_col:hop_col].strip())
        if prefix:
            if pending:
                msg = "Missing next hop for wrapped prefix"
                raise ValueError(msg)
            status, network = raw[:network_col].strip(), prefix[1]
            if raw[network_col:].strip() == network:
                pending = status, network
                continue
        elif pending and not raw[:hop_col].strip() and re.match(IPV4_ADDRESS, line):
            status, network = pending
            pending = None
        else:
            continue
        _store_path(result["routes"], network, _parse_path(status, raw, header))
    if pending:
        msg = "Incomplete advertised routes table"
        raise ValueError(msg)


@register(
    OS.CISCO_IOSXE,
    r"show ip bgp(?: (?P<address_family>ipv4(?: unicast)?|vpnv4(?: vrf \S+)?))?"
    rf" neighbors (?P<neighbor>{IPV4_ADDRESS}) advertised-routes",
    doc_template=(
        "show ip bgp [<address-family>] neighbors <neighbor> advertised-routes"
    ),
)
@register(OS.CISCO_IOS, "show ip bgp neighbors advertised-routes")
class ShowIpBgpNeighborsAdvertisedRoutesParser(
    BaseParser[
        "ShowIpBgpNeighborsAdvertisedRoutesResult",
        "ShowIpBgpNeighborsAdvertisedRoutesResultWithNulls",
    ],
):
    """Parser for 'show ip bgp neighbors advertised-routes' on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpNeighborsAdvertisedRoutesResult:
        """Parse 'show ip bgp neighbors advertised-routes' output."""
        lines = output.splitlines()
        result = None
        for index, line in enumerate(lines):
            if match := _TABLE_VERSION_RE.match(line.strip()):
                result = ShowIpBgpNeighborsAdvertisedRoutesResult(
                    table_version=int(match[1]), local_router_id=match[2]
                )
            elif result and _COLUMN_HEADER_RE.match(line):
                result["routes"] = {}
                _parse_table(line, lines[index + 1 :], result)
                break
            elif result and (total := _TOTAL_PREFIXES_RE.fullmatch(line.strip())):
                result["total_prefixes"] = int(total[1])
                if result["total_prefixes"] == 0:
                    result["routes"] = {}
        if result is None:
            msg = "Missing advertised routes header"
            raise ValueError(msg)
        return result
