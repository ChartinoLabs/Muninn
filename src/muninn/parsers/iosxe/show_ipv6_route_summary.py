"""Parse IOS-XE 'show ipv6 route summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_route_summary import RouteSummaryWithNulls


RouteType = Annotated[
    str, SchemaDoc("Route type in lowercase with words separated by underscores.")
]
RouteSource = Annotated[str, SchemaDoc("Route source, such as `connected` or `ND`.")]
RoutingProtocol = Annotated[str, SchemaDoc("Routing protocol name.")]
RoutingProcess = Annotated[
    str, SchemaDoc("Routing process ID or autonomous system number.")
]
PrefixLength = Annotated[str, SchemaDoc("Prefix length including the leading slash.")]
TableName = Annotated[str, SchemaDoc("IPv6 routing table name.")]


class RouteCounts(TypedDict):
    """Route source counters and breakdown."""

    networks: int
    overhead: int
    memory_bytes: int
    breakdown: NotRequired[dict[RouteType, int]]


class RouteTable(TypedDict):
    """IPv6 routing table summary."""

    table_id: int
    scope: str
    entries: int
    maximum_paths: NotRequired[int]
    sources: NotRequired[dict[RouteSource, RouteCounts]]
    processes: NotRequired[dict[RoutingProtocol, dict[RoutingProcess, RouteCounts]]]
    total: NotRequired[RouteCounts]
    prefix_lengths: NotRequired[dict[PrefixLength, int]]


class RouteSummary(TypedDict):
    """IPv6 summaries by table name."""

    tables: dict[TableName, RouteTable]


_HEADER = re.compile(
    r"IPv6 routing table name is (\S+)\((\d+)\) (\S+) scope - (\d+) entries"
)
_MAX_PATHS = re.compile(r"IPv6 routing table (\S+) maximum-paths is (\d+)")
_SOURCE = re.compile(r"[A-Za-z][\w-]*\s+(?=(?:\S+\s+)?\d+\s+\d+(?:\s|$))")
_DETAIL = re.compile(r"([A-Za-z][\w -]*):\s+(\d+)")


def _source(line: str, table: RouteTable) -> RouteCounts:
    source, *values = line.rsplit(maxsplit=3)
    name, *processes = source.split()
    if (
        len(processes) > 1
        or (name in {"ospf", "bgp"} and not processes)
        or re.search(r"\s{2,}", source)
    ):
        raise ValueError(f"Invalid route source: {line}")
    process = processes[0] if processes else None
    networks, overhead, memory = map(int, values)
    counts: RouteCounts = {
        "networks": networks,
        "overhead": overhead,
        "memory_bytes": memory,
    }
    if process:
        table.setdefault("processes", {}).setdefault(name, {})[process] = counts
    elif name == "Total":
        table["total"] = counts
    else:
        table.setdefault("sources", {})[name] = counts
    return counts


def _prefixes(line: str, table: RouteTable) -> None:
    for pair in line.split(","):
        prefix, count = pair.strip().split(":")
        if not re.fullmatch(r"/\d+", prefix):
            raise ValueError(f"Malformed prefix length: {prefix}")
        table.setdefault("prefix_lengths", {})[prefix] = int(count)


def _details(line: str, current: RouteCounts | None, table: RouteTable) -> None:
    if line == "Number of prefixes:":
        table.setdefault("prefix_lengths", {})
        return
    if line.startswith("Route Source"):
        table.setdefault("sources", {})
        return
    if not re.match(r"[A-Za-z][\w -]*:\s+\d+(?:\s|$)", line):
        return
    if current is None:
        raise ValueError("Missing route source")
    for field in re.split(r"\s{2,}", line):
        match = _DETAIL.fullmatch(field)
        if not match:
            raise ValueError(f"Malformed route breakdown: {field}")
        key = re.sub(r"[ -]+", "_", match[1].lower())
        current.setdefault("breakdown", {})[key] = int(match[2])


@register(OS.CISCO_IOSXE, "show ipv6 route summary")
class ShowIpv6RouteSummaryParser(BaseParser[RouteSummary, "RouteSummaryWithNulls"]):
    """Parse IPv6 route summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> RouteSummary:
        """Collect source, process and prefix length counters."""
        tables: dict[str, RouteTable] = {}
        table: RouteTable | None = None
        current = None
        for raw in output.splitlines():
            line = raw.strip()
            if m := _HEADER.fullmatch(line):
                table = {
                    "table_id": int(m[2]),
                    "scope": m[3],
                    "entries": int(m[4]),
                }
                tables[m[1]] = table
                current = None
            elif m := _MAX_PATHS.fullmatch(line):
                if m[1] not in tables:
                    raise ValueError(f"Unknown IPv6 table: {line}")
                tables[m[1]]["maximum_paths"] = int(m[2])
            elif line.startswith("IPv6 routing table name is ") or re.match(
                r"IPv6 routing table \S+ maximum-paths is\b", line
            ):
                raise ValueError(f"Invalid IPv6 summary: {line}")
            elif table is None:
                continue
            elif _SOURCE.match(line):
                current = _source(line, table)
            elif re.match(r"/\d", line):
                _prefixes(line, table)
            else:
                _details(line, current, table)
        if not tables:
            raise ValueError("No IPv6 routing table summary")
        return {"tables": tables}
