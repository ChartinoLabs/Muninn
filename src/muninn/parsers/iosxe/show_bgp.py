"""Parse IOS-XE 'show bgp <address-family>' output."""

import re
from collections import deque
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

from ._bgp import IP, RD, present
from ._fields import ReportHeader, add, blocks, cli_lines, report_header
from .show_bgp_all import (
    _AF_HEADER_RE,
    _COLUMN_HEADER_RE,
    _RD_RE,
    RouteDistinguisher,
    VpnRoute,
    _is_status_legend,
)
from .show_bgp_all_neighbors_routes import (
    _HOP,
    _NETWORK,
    _TOTAL,
    _VERSION,
    _Columns,
    _path,
    _row,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp import ShowBgpResultWithNulls


class Path(TypedDict):
    """One path in the order printed for the network."""

    status_codes: NotRequired[str]
    path_type: NotRequired[str]
    next_hop: str
    metric: NotRequired[int]
    locprf: NotRequired[int]
    weight: NotRequired[int]
    as_path: NotRequired[str]
    origin: NotRequired[str]


class Route(TypedDict):
    """Paths to an IP, EVPN, or link-state network."""

    paths: list[Path]


class Distinguisher(TypedDict):
    """Route table and optional default VRF for an RD."""

    default_vrf: NotRequired[str]
    vrf_router_id: NotRequired[str]
    routes: dict[VpnRoute, Route]


class Table(TypedDict, total=False):
    """A table may be preceded by a family heading or stand alone."""

    table_version: int
    router_id: str
    route_distinguishers: dict[RouteDistinguisher, Distinguisher]
    routes: dict[VpnRoute, Route]
    total_prefixes: int


class ShowBgpResult(Table, ReportHeader):
    """BGP table or collection of tables with printed family names."""

    address_families: NotRequired[dict[AddressFamily, Table]]


def _route(line: str, rows: Iterator[str], columns: _Columns) -> tuple[str, Path]:
    """Use the neighbor reader except for paths that omit status codes."""
    first, _, rest = line.partition(" ")
    if not _NETWORK.fullmatch(first):
        network, entry = _row(line, rows, columns)
        return network, cast(Path, entry)

    # Link-state alternate paths start with the next hop. The compacted
    # VPN transcript instead prints network, hop, metric, weight and path.
    hop, _, tail = rest.lstrip().partition(" ")
    if _HOP.fullmatch(hop):
        network = first
        if "  " not in tail:
            metric, _, remaining = tail.partition(" ")
            tail = metric + " " * (2 * columns.weight_width - 1) + remaining
    elif _HOP.fullmatch(first):
        network, hop, tail = "", first, rest
    else:
        raise ValueError(f"Invalid BGP route: {line}")
    path = cast(Path, _path("", "", hop, tail.strip(), columns))
    del path["status_codes"]
    return network, path


def _rd(table: Table, row: re.Match[str]) -> dict[str, Route]:
    entry = Distinguisher(routes={})
    if present(row[2]):
        entry["default_vrf"] = row[2]
    if present(row[3]):
        entry["vrf_router_id"] = row[3]
    add(table.setdefault("route_distinguishers", {}), row[1], entry, row[0])
    return entry["routes"]


def _headings(lines: deque[str]) -> tuple[Table, _Columns]:
    header = lines.popleft()
    version = _VERSION.fullmatch(header)
    if not version:
        raise ValueError(f"Invalid BGP table version: {header}")
    table = Table()
    if version[1].isdigit():
        table["table_version"] = int(version[1])
    if present(version[2]):
        table["router_id"] = version[2]
    while lines and not _COLUMN_HEADER_RE.fullmatch(lines[0]):
        legend = lines.popleft()
        if not _is_status_legend(legend) and not legend.startswith(
            ("Status:", "Path type:")
        ):
            raise ValueError(f"Unexpected BGP heading: {legend}")

    if not lines:
        raise ValueError("Missing BGP columns")
    columns = lines.popleft()
    width = columns.index("Weight") - columns.index("LocPrf")
    return table, _Columns(separate_type=width == 11, weight_width=width)


def _table(lines: deque[str]) -> Table:
    table, columns = _headings(lines)
    if lines and (total := _TOTAL.fullmatch(lines[-1])):
        lines.pop()
        if total[1].isdigit():
            table["total_prefixes"] = int(total[1])
    routes: dict[str, Route] = {}
    if not lines or not _RD_RE.fullmatch(lines[0]):
        table["routes"] = routes
    current = ""
    rows = iter(lines)
    for line in rows:
        if rd := _RD_RE.fullmatch(line):
            routes = _rd(table, rd)
            current = ""
        else:
            network, path = _route(line, rows, columns)
            current = network or current
            if not current:
                raise ValueError(f"Missing BGP network: {line}")
            routes.setdefault(current, {"paths": []})["paths"].append(path)
    return table


@register(OS.CISCO_IOSXE, "show ip bgp l2vpn evpn all")
@register(OS.CISCO_IOSXE, "show ip bgp l2vpn vpls all")
@register(
    OS.CISCO_IOSXE,
    rf"show ip bgp vpnv4 rd (?P<rd>{RD})",
    doc_template="show ip bgp vpnv4 rd <rd>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip bgp vpnv4 all neighbors (?P<neighbor>{IP}) received-routes",
    doc_template="show ip bgp vpnv4 all neighbors <neighbor> received-routes",
)
@register(
    OS.CISCO_IOSXE,
    r"show bgp l2vpn evpn evi (?P<evi>\d+)",
    doc_template="show bgp l2vpn evpn evi <evi>",
)
@register(
    OS.CISCO_IOSXE,
    r"show bgp(?: (?P<address_family>vpnv4 unicast))? all neighbors "
    r"(?P<neighbor>[\da-f:.]+) advertised-routes",
    doc_template=(
        "show bgp [<address-family>] all neighbors <neighbor> advertised-routes"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show bgp vpnv4 unicast vrf (?P<vrf>[^\s|]+) neighbors "
    r"(?P<neighbor>[\da-f:.]+) received-routes",
    doc_template=(
        "show bgp vpnv4 unicast vrf <vrf> neighbors <neighbor> received-routes"
    ),
)
class ShowBgpParser(BaseParser[ShowBgpResult, "ShowBgpResultWithNulls"]):
    """Read BGP routes, including advertised and received paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpResult:
        """Read BGP routes, including advertised and received paths."""
        lines = cli_lines(output)
        metadata = report_header(lines)
        if lines and _VERSION.fullmatch(lines[0]):
            return {**metadata, **_table(deque(lines))}
        families: dict[str, Table] = {}
        for header, body in blocks(lines, _AF_HEADER_RE.pattern):
            add(
                families, header[1], _table(deque(body)) if body else Table(), header[0]
            )
        if not any(families.values()):
            raise ValueError("Missing BGP tables")
        return ShowBgpResult(**metadata, address_families=families)
