"""Parser for 'show ip bgp neighbors advertised-routes' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import RD
from muninn.parsers.iosxe._mpls import has_value
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_ip_bgp_neighbors_advertised_routes import (
        ShowIpBgpNeighborsAdvertisedRoutesResultWithNulls,
    )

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


class ShowIpBgpNeighborsAdvertisedRoutesResult(TypedDict):
    """Schema for 'show ip bgp neighbors advertised-routes' parsed output."""

    local_router_id: str
    table_version: int
    routes: NotRequired[dict[Network, list[RoutePath]]]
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
    rf" VRF Router ID ({IPV4_ADDRESS}|[A-Z][A-Z_-]+)"
)
_PREFIX_RE = re.compile(rf"\s*({IPV4_ADDRESS}(?:/\d+)?)(?=\s|$)")


def _match_prefix(line: str, network_col: int) -> re.Match[str] | None:
    """Read the first network token, distinguishing broken rows from CLI noise."""
    prefix = _PREFIX_RE.match(line, network_col)
    if not prefix and re.fullmatch(
        r"[*>sdhirSmbfxactLVIN ]+", line[:network_col].strip()
    ):
        msg = f"Invalid advertised route: {line}"
        raise ValueError(msg)
    return prefix


def _parse_path(status: str, line: str, header: str, hop_start: int) -> RoutePath:
    # The numeric columns are right-aligned, even on continuation lines.
    metric = header.index("Metric")
    pref = header.index("LocPrf")
    weight = header.index("Weight")
    # Wide metrics extend left of the Metric heading into the next-hop column.
    hop = line[hop_start:metric].strip()
    if len(parts := hop.split()) == 2:
        hop = parts[0]
        metric = line.rindex(parts[1], hop_start, metric)
    # The AS path can start before the Path heading.
    fields = line[weight:].split(maxsplit=1)
    tail = fields[1] if len(fields) == 2 else ""
    if not fields or not re.fullmatch(rf"{IPV4_ADDRESS}|[A-Z][A-Z_-]+", hop):
        msg = f"Invalid advertised route: {line}"
        raise ValueError(msg)
    origin = tail[-1:] if tail.endswith(("i", "e", "?")) else ""
    entry = RoutePath(
        status_codes=status,
        next_hop=hop,
        weight=int(fields[0]),
    )
    if origin:
        entry["origin"] = origin
    if has_value(value := line[metric:pref].strip()):
        entry["metric"] = int(value)
    if has_value(value := line[pref:weight].strip()):
        entry["local_pref"] = int(value)
    if value := tail.removesuffix(origin).strip():
        entry["path"] = value
    return entry


def _parse_table(
    header: str, lines: list[str], result: ShowIpBgpNeighborsAdvertisedRoutesResult
) -> None:
    network_col = header.index("Network")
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
        status = raw[:network_col].strip()
        if pending and not status and re.match(IPV4_ADDRESS, line):
            status, network = pending
            pending = None
            hop_start = network_col
        elif prefix := _match_prefix(raw, network_col):
            if pending:
                msg = "Missing next hop for wrapped prefix"
                raise ValueError(msg)
            network = prefix[1]
            hop_start = prefix.end()
            if not raw[hop_start:].strip():
                pending = status, network
                continue
        else:
            continue
        path = _parse_path(status, raw, header, hop_start)
        result["routes"].setdefault(network, []).append(path)
    if pending:
        msg = "Incomplete advertised routes table"
        raise ValueError(msg)


@register(
    OS.CISCO_IOS,
    rf"show ip bgp vpnv4 rd (?P<rd>{RD}) neighbors "
    rf"(?P<neighbor>{IPV4_ADDRESS}) advertised-routes",
    doc_template="show ip bgp vpnv4 rd <rd> neighbors <neighbor> advertised-routes",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip bgp vpnv4 rd (?P<rd>{RD}) neighbors "
    rf"(?P<neighbor>{IPV4_ADDRESS}) advertised-routes",
    doc_template="show ip bgp vpnv4 rd <rd> neighbors <neighbor> advertised-routes",
)
@register(
    OS.CISCO_IOSXE,
    r"show bgp(?: (?P<address_family>ipv4(?: unicast)?|vpnv4 unicast vrf [^\s|]+))?"
    rf" neighbors (?P<neighbor>{IPV4_ADDRESS}) advertised-routes",
    doc_template="show bgp [<address-family>] neighbors <neighbor> advertised-routes",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp(?: (?P<address_family>ipv4(?: unicast)?|vpnv4(?: vrf \S+)?))?"
    rf" neighbors (?P<neighbor>{IPV4_ADDRESS}) advertised-routes",
    doc_template=(
        "show ip bgp [<address-family>] neighbors <neighbor> advertised-routes"
    ),
)
@register(
    OS.CISCO_IOS,
    rf"show ip bgp neighbors (?P<neighbor>{IPV4_ADDRESS}) advertised-routes",
    doc_template="show ip bgp neighbors <neighbor> advertised-routes",
)
@register(OS.CISCO_IOS, "show ip bgp neighbors advertised-routes")
@register(OS.CISCO_IOSXE, "show ip bgp neighbors advertised-routes")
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
