"""Parse IOS-XE routes and received routes for a BGP neighbor."""

import re
from collections.abc import Iterator
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NamedTuple,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import IP, NUMBER, RD, bgp_lines, present
from muninn.parsers.iosxe.show_bgp_all import (
    _AF_HEADER_RE,
    _COLUMN_HEADER_RE,
    _RD_RE,
    RouteDistinguisher,
    _is_status_legend,
    _parse_origin_and_path,
)
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_all_neighbors_routes import (
        ShowBgpAllNeighborsRoutesResultWithNulls,
    )

Network = Annotated[str, SchemaDoc("IP network or bracketed link-state route.")]


class PathEntry(TypedDict):
    """Neighbor path with optional numeric columns."""

    status_codes: str
    path_type: NotRequired[str]
    next_hop: str
    metric: NotRequired[int]
    locprf: NotRequired[int]
    weight: NotRequired[int]
    as_path: NotRequired[str]
    origin: NotRequired[str]


class RouteEntry(TypedDict):
    """Paths to one printed network."""

    paths: list[PathEntry]


class RdEntry(TypedDict):
    """One route distinguisher and its neighbor routes."""

    rd: str
    default_vrf: NotRequired[str]
    vrf_router_id: NotRequired[str]
    routes: dict[Network, RouteEntry]


class NeighborTable(TypedDict, total=False):
    """One neighbor route table, optionally divided by route distinguisher."""

    table_version: int
    router_id: str
    route_distinguishers: dict[RouteDistinguisher, RdEntry]
    routes: dict[Network, RouteEntry]
    total_prefixes: int


class ShowBgpAllNeighborsRoutesResult(NeighborTable):
    """Tables by family, or one table when no family heading is printed."""

    address_families: NotRequired[dict[AddressFamily, NeighborTable]]


_VERSION = re.compile(
    rf"BGP table version is ({NUMBER}), local router ID is (\S+)", re.I
)
_TOTAL = re.compile(rf"Total number of prefixes ({NUMBER})")
_NETWORK = re.compile(rf"(?:{IP}(?:/\d+)?|\[\S+\]/\d+|{RD}:VEID-\d+:Blk-\d+/\d+)")
_HOP = re.compile(IP)
# Numeric columns are right aligned. Edited prefixes shift the entire tail,
# but the single space before the AS path survives.
_OPTIONAL_NUMBER = rf"(?:({NUMBER})(?:\s{{2,}}| (?=\d{{6,}}\s{{2,}})))?"
_FIELDS = re.compile(_OPTIONAL_NUMBER * 2 + rf"({NUMBER})(?: (.+))?")
_AS_PATH = re.compile(r"[\d.,{}() ]+")


class _Columns(NamedTuple):
    separate_type: bool
    weight_width: int


def _path(status: str, kind: str, hop: str, tail: str, columns: _Columns) -> PathEntry:
    # An empty Weight leaves its entire column plus the Path separator.
    width = columns.weight_width
    for gap in (width + 1, 2 * width + 1):
        tail = re.sub(rf"(?<=\S) {{{gap}}}(?=\S)", " " * (gap - 2) + "- ", tail)
    match = _FIELDS.fullmatch(tail)
    if not match:
        raise ValueError(f"Invalid BGP path for {hop}: {tail}")
    metric, pref, weight, path = match.groups("")
    # A blank LocPrf leaves a wider gap before Weight than a blank Metric.
    if metric and not pref and match.end(3) - match.end(1) <= columns.weight_width:
        metric, pref = "", metric
    entry = PathEntry(status_codes=status, next_hop=hop)
    if kind:
        entry["path_type"] = kind
    if metric.isdigit():
        entry["metric"] = int(metric)
    if pref.isdigit():
        entry["locprf"] = int(pref)
    if weight.isdigit():
        entry["weight"] = int(weight)
    _set_as_path(path, entry)
    return entry


def _set_as_path(path: str, entry: PathEntry) -> None:
    as_path, origin = _parse_origin_and_path(path)
    if _AS_PATH.fullmatch(origin):
        as_path, origin = path, ""
    if as_path:
        if not _AS_PATH.fullmatch(as_path):
            raise ValueError(f"Invalid AS path: {path}")
        entry["as_path"] = as_path
    if present(origin):
        entry["origin"] = origin


def _row(line: str, rows: Iterator[str], columns: _Columns) -> tuple[str, PathEntry]:
    # The compact table dedicates its third character to path type, with
    # no space before Network. Other tables separate status and network.
    # VPNv4 RD tables also attach the internal path marker to the network,
    # but keep the narrower LocPrf and Weight columns.
    if columns.separate_type or re.match(r"[A-Za-z*][A-Za-z >]i(?=\d)", line):
        status, kind, data = line[:2].strip(), line[2:3].strip(), line[3:].strip()
    else:
        codes, _, data = line.partition(" ")
        if data.startswith("i "):
            codes += "i"
            data = data[1:]
        status = codes.removesuffix("i")
        kind = codes[len(status) :]
    if not status or len(status) > 4 or not data.strip():
        raise ValueError(f"Invalid BGP route: {line}")
    first, _, rest = data.strip().partition(" ")
    if not rest.strip() or _HOP.fullmatch(rest.split()[0]):
        network = first
        if not _NETWORK.fullmatch(network):
            raise ValueError(f"Invalid BGP network: {line}")
        data = rest.strip() or next(rows, "")
    else:
        network = ""
        data = data.strip()
    hop, _, tail = data.partition(" ")
    if not _HOP.fullmatch(hop):
        raise ValueError(f"Invalid BGP next hop: {line} {data}")
    tail = tail.strip() or next(rows, "")
    try:
        return network, _path(status, kind, hop, tail, columns)
    except ValueError as error:
        raise ValueError(f"Invalid BGP route: {line} {tail}") from error


def _rd_routes(table: NeighborTable, match: re.Match[str]) -> dict[str, RouteEntry]:
    rd = match["rd"]
    entries = table.setdefault("route_distinguishers", {})
    if rd in entries:
        raise ValueError(f"Duplicate route distinguisher: {match[0]}")
    entry = RdEntry(rd=rd, routes={})
    if match["vrf"]:
        entry["default_vrf"] = match["vrf"]
    if match["vrf_rid"]:
        entry["vrf_router_id"] = match["vrf_rid"]
    entries[rd] = entry
    return entry["routes"]


def _read_routes(rows: Iterator[str], table: NeighborTable, columns: _Columns) -> None:
    network = ""
    routes: dict[str, RouteEntry] | None = None
    for line in rows:
        if match := _TOTAL.fullmatch(line):
            if "total_prefixes" in table:
                raise ValueError(f"Duplicate prefix count: {line}")
            if match[1].isdigit():
                table["total_prefixes"] = int(match[1])
        elif match := _RD_RE.fullmatch(line):
            routes = _rd_routes(table, match)
            network = ""
        else:
            prefix, path = _row(line, rows, columns)
            network = prefix or network
            if not network:
                raise ValueError(f"Missing network for BGP path: {line}")
            if routes is None:
                routes = table.setdefault("routes", {})
            routes.setdefault(network, {"paths": []})["paths"].append(path)
    if routes is None:
        table["routes"] = {}


def _table(lines: list[str], table: NeighborTable) -> None:
    rows = iter(lines)
    for line in rows:
        if match := _VERSION.fullmatch(line):
            if "router_id" in table:
                raise ValueError(f"Duplicate BGP table version: {line}")
            if match[1].isdigit():
                table["table_version"] = int(match[1])
            table["router_id"] = match[2]
        elif _COLUMN_HEADER_RE.fullmatch(line):
            # Compact tables have wider numeric columns even without a legend.
            width = line.index("Weight") - line.index("LocPrf")
            columns = _Columns(
                separate_type=width == 11
                or any(row.startswith("Path type:") for row in lines),
                weight_width=width,
            )
            _read_routes(rows, table, columns)
            return
        elif _is_status_legend(line) or line.startswith(("Status:", "Path type:")):
            continue
        elif (match := _TOTAL.fullmatch(line)) and len(lines) == 1:
            if match[1].isdigit():
                table["total_prefixes"] = int(match[1])
            if table.get("total_prefixes") == 0:
                table["routes"] = {}
        else:
            raise ValueError(f"Invalid BGP table header: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show ip bgp(?: (?P<address_family>[\w-]+(?: [\w-]+)?))?"
    r" all neighbors (?P<neighbor>[\dA-Fa-f:.]+) routes",
    doc_template="show ip bgp [<address-family>] all neighbors <neighbor> routes",
)
@register(
    OS.CISCO_IOSXE,
    r"show bgp(?: (?P<address_family>[\w-]+(?: [\w-]+)?))?"
    r" all neighbors (?P<neighbor>[\dA-Fa-f:.]+) routes",
    doc_template="show bgp [<address-family>] all neighbors <neighbor> routes",
)
@register(
    OS.CISCO_IOSXE,
    r"show bgp all neighbors (?P<neighbor>[\dA-Fa-f:.]+) received-routes",
    doc_template="show bgp all neighbors <neighbor> received-routes",
)
class ShowBgpAllNeighborsRoutesParser(
    BaseParser[
        ShowBgpAllNeighborsRoutesResult, "ShowBgpAllNeighborsRoutesResultWithNulls"
    ]
):
    """Parse accepted and received neighbor route tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllNeighborsRoutesResult:
        """Read tables with and without address-family headings."""
        result: ShowBgpAllNeighborsRoutesResult = {}
        table: NeighborTable = result
        lines: list[str] = []
        for line in map(str.strip, bgp_lines(output)):
            if match := _AF_HEADER_RE.fullmatch(line):
                _table(lines, table)
                lines.clear()
                families = result.setdefault("address_families", {})
                if match[1] in families:
                    raise ValueError(f"Duplicate address family: {line}")
                table = families[match[1]] = {}
            elif (
                lines
                or table is not result
                or line.startswith(("BGP table version", "Total number"))
                or _COLUMN_HEADER_RE.fullmatch(line)
                or line.startswith("Path type:")
            ):
                lines.append(line)
        _table(lines, table)
        if not result:
            raise ValueError("No BGP neighbor route tables found")
        return result
