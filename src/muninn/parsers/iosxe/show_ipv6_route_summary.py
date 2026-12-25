"""Parse IOS-XE 'show ipv6 route summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._mpls import NUMBER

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

    table_id: int | str
    scope: str
    entries: int
    maximum_paths: NotRequired[int]
    default_maximum_paths: NotRequired[int]
    sources: NotRequired[dict[RouteSource, RouteCounts]]
    processes: NotRequired[dict[RoutingProtocol, dict[RoutingProcess, RouteCounts]]]
    total: NotRequired[RouteCounts]
    prefix_lengths: NotRequired[dict[PrefixLength, int]]


class RouteSummary(TypedDict):
    """IPv6 summaries by table name."""

    tables: dict[TableName, RouteTable]


_HEADER = re.compile(
    r"IPv6 routing table name is (\S+)\(([\da-fA-F]+)\) (\S+) scope - (\d+) entries"
)
_MAX_PATHS = re.compile(rf"IPv6 routing table (\S+) maximum-paths is {NUMBER}")
_INTERNAL = r"show ipv6 route vrf \S+ summary internal"
_SOURCE = re.compile(r"[A-Za-z][\w-]*\s+(?=(?:\S+\s+)?\d+\s+\d+(?:\s|$))")
_MALFORMED = re.compile(r"IPv6 routing table (?:name is |\S+ maximum-paths is\b)")
_DETAIL = re.compile(r"([A-Za-z][\w -]*):\s+(\d+)")


def _source(line: str, table: RouteTable, *, internal: bool) -> RouteCounts:
    source, *values = line.rsplit(maxsplit=3)
    name, *processes = source.split()
    if (
        len(processes) > 1
        or (name in {"ospf", "bgp"} and not processes)
        or re.search(r"\s{2,}", source)
    ):
        raise ValueError(f"Invalid route source: {line}")
    process = processes[0] if processes else None
    try:
        networks, overhead, memory = map(int, values)
    except ValueError as exc:
        raise ValueError(f"Invalid route source: {line}") from exc
    counts: RouteCounts = {
        "networks": networks,
        "overhead": overhead,
        "memory_bytes": memory,
    }
    if process:
        entries = table.setdefault("processes", {}).setdefault(name, {})
        key = process
    elif name == "Total":
        if internal and "total" in table:
            raise ValueError(f"Duplicate route total: {line}")
        table["total"] = counts
        return counts
    else:
        entries = table.setdefault("sources", {})
        key = name
    if internal and key in entries:
        raise ValueError(f"Duplicate route source: {line}")
    entries[key] = counts
    return counts


def _prefixes(line: str, table: RouteTable, *, internal: bool) -> None:
    counts = table.setdefault("prefix_lengths", {})
    for pair in line.split(","):
        prefix, _, count = pair.strip().partition(":")
        if not re.fullmatch(r"/\d+", prefix) or (internal and prefix in counts):
            raise ValueError(f"Invalid prefix length row: {line}")
        try:
            counts[prefix] = int(count)
        except ValueError as exc:
            raise ValueError(f"Invalid prefix length row: {line}") from exc


def _details(
    line: str, current: RouteCounts | None, table: RouteTable, *, internal: bool
) -> None:
    if line == "Number of prefixes:":
        table.setdefault("prefix_lengths", {})
        return
    if (not internal and line.startswith("Route Source")) or re.fullmatch(
        r"Route Source\s+Networks\s+Overhead\s+Memory \(bytes\)", line
    ):
        table.setdefault("sources", {})
        return
    if not internal and not re.match(r"[A-Za-z][\w -]*:\s+\d+(?:\s|$)", line):
        return
    if current is None:
        raise ValueError(f"Missing route source: {line}")
    for field in re.split(r"\s{2,}", line):
        match = _DETAIL.fullmatch(field)
        if not match:
            raise ValueError(f"Malformed route breakdown: {line}")
        key = re.sub(r"[ -]+", "_", match[1].lower())
        breakdown = current.setdefault("breakdown", {})
        if internal and key in breakdown:
            raise ValueError(f"Duplicate route breakdown: {line}")
        breakdown[key] = int(match[2])


def _maximum_paths(
    row: re.Match[str], name: str, tables: dict[str, RouteTable], *, internal: bool
) -> None:
    if not internal:
        if row[1] not in tables or row[2] is None:
            raise ValueError(f"Invalid maximum-paths row: {row[0]}")
        tables[row[1]]["maximum_paths"] = int(row[2])
        return
    if name not in tables:
        raise ValueError(f"Missing IPv6 table: {row[0]}")
    if row[2] is None:
        return
    table = tables[name]
    if row[1] == name and "maximum_paths" not in table:
        table["maximum_paths"] = int(row[2])
    elif (
        row[1] == "default"
        and name != "default"
        and "default_maximum_paths" not in table
    ):
        table["default_maximum_paths"] = int(row[2])
    else:
        raise ValueError(f"Invalid maximum-paths row: {row[0]}")


def _row(
    line: str, current: RouteCounts | None, table: RouteTable, *, internal: bool
) -> RouteCounts | None:
    if _SOURCE.match(line):
        return _source(line, table, internal=internal)
    if _MALFORMED.match(line):
        raise ValueError(f"Invalid IPv6 summary: {line}")
    if re.match(r"/\d", line):
        _prefixes(line, table, internal=internal)
    else:
        _details(line, current, table, internal=internal)
    return current


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 route vrf (?P<vrf>[^\s|]+) summary internal",
    doc_template="show ipv6 route vrf <vrf> summary internal",
)
@register(OS.CISCO_IOSXE, "show ipv6 route summary")
class ShowIpv6RouteSummaryParser(BaseParser[RouteSummary, "RouteSummaryWithNulls"]):
    """Parse IPv6 route summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> RouteSummary:
        """Collect source, process and prefix length counters."""
        tables: dict[str, RouteTable] = {}
        table: RouteTable | None = None
        name = ""
        current = None
        # A bare decimal summary also belongs to the released command, which
        # accepts unrelated status lines. Only internal output is strict.
        internal = False
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if lines and re.fullmatch(r"\S+[>#]", lines[-1].strip()):
            lines.pop()
        for line in lines:
            if re.fullmatch(rf"(?:\S+[#>]\s*)?{_INTERNAL}", line, re.I):
                internal = True
            elif m := _HEADER.fullmatch(line):
                name = m[1]
                internal = internal or not m[2].isdecimal()
                if internal and name in tables:
                    raise ValueError(f"Duplicate routing table: {line}")
                table = {
                    "table_id": int(m[2]) if m[2].isdecimal() else m[2],
                    "scope": m[3],
                    "entries": int(m[4]),
                }
                tables[name] = table
                current = None
            elif m := _MAX_PATHS.fullmatch(line):
                _maximum_paths(m, name, tables, internal=internal)
            elif table is not None:
                current = _row(line, current, table, internal=internal)
            elif internal or _MALFORMED.match(line):
                raise ValueError(f"Invalid IPv6 summary: {line}")
        if not tables:
            raise ValueError("No IPv6 routing table summary")
        return {"tables": tables}
