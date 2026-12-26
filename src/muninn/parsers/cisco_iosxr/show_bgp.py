"""IOS-XR BGP routing tables, with optional instance and family headings."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix
from muninn.tags import ParserTag

from ._bgp_instance import INSTANCE, INSTANCE_DOC, families, fields, instances, totals
from ._cli_lines import Lines, placeholder, without_prompt
from ._mpls import IP_ADDRESS, IP_PREFIX
from .show_bgp_instance_all_summary import InstanceName
from .show_bgp_tables import NextHopAddress

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp import ResultWithNulls


class Path(TypedDict):
    """Path attributes from the Metric through Path columns."""

    status_codes: str
    metric: NotRequired[int]
    local_preference: NotRequired[int]
    weight: NotRequired[int]
    as_path: NotRequired[str]
    origin: str


Routes = dict[Prefix, dict[NextHopAddress, list[Path]]]


class TableHeader(TypedDict):
    """BGP table header and reported totals."""

    router_id: str
    local_as: str
    generic_scan_interval_seconds: NotRequired[int]
    non_stop_routing: NotRequired[str]
    table_state: NotRequired[str]
    table_id: NotRequired[str]
    rd_version: NotRequired[int]
    main_routing_table_version: NotRequired[int]
    nsr_initial_initsync_version: NotRequired[str]
    nsr_issu_sync_group_versions: NotRequired[str]
    dampening: NotRequired[str]
    scan_interval_seconds: NotRequired[int]
    total_prefixes: NotRequired[int]
    total_paths: NotRequired[int]


class Table(TableHeader):
    """Unicast routes with a table header."""

    routes: Routes


class Instance(TypedDict):
    """Address families in one BGP instance."""

    instance_id: int
    address_families: dict[AddressFamily, Table]


class Result(TypedDict, total=False):
    """Use only the levels of grouping printed in the output."""

    table: Table
    routes: Routes
    instances: dict[InstanceName, Instance]


_HEADER = (
    r"BGP generic scan interval (?P<n_generic_scan_interval_seconds>\S+) secs",
    r"Non-stop routing is (?P<non_stop_routing>.+)",
    r"BGP table state: (?P<table_state>.+)",
    r"Table ID: (?P<table_id>\S+)(?:\s+RD version: (?P<n_rd_version>\S+))?",
    r"BGP main routing table version (?P<n_main_routing_table_version>\S+)",
    r"BGP NSR Initial initsync version (?P<nsr_initial_initsync_version>.+)",
    r"BGP NSR/ISSU Sync-Group versions (?P<nsr_issu_sync_group_versions>.+)",
    r"Dampening (?P<dampening>.+)",
    r"BGP scan interval (?P<n_scan_interval_seconds>\S+) secs",
)


def route_columns(lines: Lines) -> int:
    """Read the legend and locate the next-hop column."""
    lines.require(r"Status codes: .+")
    lines.require(r"i - internal, .+")
    lines.require(r"Origin codes: .+")
    indent = lines.indent
    header = lines.require(r"Network\s+(Next Hop|Next-hop)\s+Metric LocPrf Weight Path")
    return indent + header.start(1)


def _attributes(status: str, text: str, offset: int) -> Path:
    # A placeholder can extend past the right edge of Metric. The
    # preference column starts later, even for a ten-digit preference.
    tokens = list(re.finditer(r"\S+", text))
    metric = preference = None
    if tokens and tokens[0].start() + offset < 26:
        metric = tokens.pop(0)[0]
    if tokens and tokens[0].end() + offset <= 37:
        preference = tokens.pop(0)[0]
    if len(tokens) < 2 or len(tokens[-1][0]) != 1 or tokens[-1][0].isdigit():
        raise ValueError(text)
    path = Path(status_codes=status, origin=tokens[-1][0])
    if not placeholder(tokens[0][0]):
        path["weight"] = int(tokens[0][0])
    if metric and not placeholder(metric):
        path["metric"] = int(metric)
    if preference and not placeholder(preference):
        path["local_preference"] = int(preference)
    if len(tokens) > 2:
        path["as_path"] = " ".join(token[0] for token in tokens[1:-1])
    return path


def _route(lines: Lines, network: str, routes: Routes, hop_column: int) -> str:
    row = lines.require(rf"([*a-zA-Z][ >*\w]{{2}})({IP_PREFIX})?(?:\s+(.+))?")
    network = row[2] or network
    if not network:
        raise ValueError(row[0])
    data = row[3] or lines.require(rf"{IP_ADDRESS}(?:\s+.+)?")[0]
    hop = re.fullmatch(rf"({IP_ADDRESS})(\s+.+)?", data)
    if not hop:
        raise ValueError(data)
    if hop[2]:
        text, offset = hop[2], len(hop[1])
    else:
        # A wrapped next hop leaves the numeric columns at their original offsets.
        offset = lines.indent - hop_column
        text = lines.require(r"\S+\s+.+")[0]
    try:
        path = _attributes(row[1].strip(), text, offset)
    except ValueError as exc:
        raise ValueError(f"Invalid BGP path {row[0]} {text.strip()}") from exc
    paths = routes.setdefault(network, {}).setdefault(hop[1], [])
    if path in paths:
        raise ValueError(f"Duplicate BGP path {row[0]}")
    paths.append(path)
    return network


def table_header(lines: Lines) -> TableHeader:
    """Read common table metadata before the status codes."""
    router = lines.require(r"BGP router identifier (\S+), local AS number (\S+)")
    table = TableHeader(router_id=router[1], local_as=router[2])
    while fields(table, lines.line, _HEADER):
        lines.require(r".+")
    return table


def read_routes(
    lines: Lines, hop_column: int, *, allow_blank_weight: bool = True
) -> Routes:
    """Read one route table or route distinguisher section."""
    routes: Routes = {}
    network = ""
    while lines.line and not lines.line.startswith(
        (
            "Processed ",
            "Address Family:",
            "BGP instance ",
            "BGP VRF ",
            "Route Distinguisher:",
        )
    ):
        if allow_blank_weight:
            # A blank Weight cell leaves the AS path starting in the Path column.
            # Supply the same missing-value token as an explicit dash.
            weight = hop_column + 34 - lines.indent
            # A wide placeholder may push a real weight into Path.
            if weight >= 8 and re.match(r" .{6} {8}\S", lines.line[weight - 8 :]):
                lines.line = lines.line[:weight] + "     - " + lines.line[weight + 7 :]
        network = _route(lines, network, routes, hop_column)
    if not network:
        raise ValueError(lines.line or "Missing BGP routes")
    return routes


def _table(lines: Lines) -> Table:
    header = table_header(lines)
    table = Table(
        **header,
        routes=read_routes(lines, route_columns(lines), allow_blank_weight=False),
    )
    totals(lines, table)
    return table


@register(
    OS.CISCO_IOSXR,
    r"show bgp (?P<address_family>(?:vpnv|ipv)[46](?: [\w-]+)?) "
    r"(?P<prefix>[\da-fA-F.:]+(?:/\d+)?) brief",
    doc_template="show bgp <address-family> <prefix> brief",
)
@register(OS.CISCO_IOSXR, INSTANCE, doc_template=INSTANCE_DOC)
@register(
    OS.CISCO_IOSXR,
    r"show bgp (?P<address_family>ipv[46] unicast)",
    doc_template="show bgp <address-family>",
)
@register(OS.CISCO_IOSXR, "show bgp")
class ShowBgpParser(BaseParser[Result, "ResultWithNulls"]):
    """Read IPv4 and IPv6 BGP tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Retain paths by prefix and next hop within each printed scope."""
        lines = Lines(without_prompt(output))
        if lines.line.startswith("BGP instance "):
            entries: dict[str, Instance] = {}
            for name, number in instances(lines):
                entries[name] = Instance(
                    instance_id=number,
                    address_families={
                        family: _table(lines) for family in families(lines)
                    },
                )
            return {"instances": entries}
        if lines.line.startswith("Status codes:"):
            result = Result(routes=read_routes(lines, route_columns(lines)))
        else:
            result = Result(table=_table(lines))
        if lines.line:
            raise ValueError(lines.line)
        return result
