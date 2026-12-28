"""Parser for 'show route table' command on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    TABLE,
    Destination,
    TableCounts,
    TableName,
    blocks,
    insert_unique,
    output_lines,
    table_counts,
    unwrap,
)
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_route_table import (
        ShowRouteTableResultWithNulls,
    )


class NextHopEntry(TypedDict):
    """Schema for a single next-hop within a route entry."""

    to: NotRequired[str]
    via: NotRequired[str]
    selected: bool
    local: NotRequired[bool]
    label_operations: NotRequired[list[str]]
    label_switched_path: NotRequired[str]


class RouteEntry(TypedDict):
    """Schema for a single route entry (one protocol contributing a route)."""

    protocol: str
    preference: NotRequired[int]
    preference2: NotRequired[int]
    age: NotRequired[str]
    metric: NotRequired[int]
    tag: NotRequired[int]
    med: NotRequired[int]
    local_preference: NotRequired[int]
    from_peer: NotRequired[str]
    as_path: NotRequired[str]
    validation_state: NotRequired[str]
    next_hops: NotRequired[list[NextHopEntry]]
    active: bool
    action: NotRequired[str]


class PrefixEntry(TypedDict):
    """Schema for a destination prefix with one or more route entries."""

    routes: list[RouteEntry]


class RoutingTableEntry(TableCounts):
    """Schema for a routing table (RIB)."""

    prefixes: NotRequired[dict[Destination, PrefixEntry]]


ShowRouteTableResult = dict[TableName, RoutingTableEntry]

_DESTINATION = r"(?:\S+/\d+|\d+(?:\(S=\d+\))?)"
_ROUTE = re.compile(
    rf"(?:(?P<prefix>{_DESTINATION})\s+)?(?P<active>[*+-]?)"
    rf"\[(?P<protocol>[^/\s]+)/(?P<pref>{COUNT})(?:/(?P<pref2>-?\d+|{COUNT}))?\]\s+"
    r"(?P<age>[^,]+)(?P<attributes>(?:,\s*[^,]+)*)"
)
_NEXT_HOP = re.compile(r"(>)?\s*(?:(Local)|to\s+(\S+))?\s*via\s+([^,\s]+)(?:,\s*(.+))?")
_AS_PATH = re.compile(r"AS path:\s+(.+?)(?:,\s*validation-state:\s*(\S+))?")


def _route(m: re.Match[str]) -> RouteEntry:
    entry = RouteEntry(
        protocol=m["protocol"],
        active=m["active"] in {"*", "+"},
    )
    if populated(m["pref"]):
        entry["preference"] = int(m["pref"])
    if populated(m["age"].strip()):
        entry["age"] = m["age"].strip()
    if populated(m["pref2"]):
        entry["preference2"] = int(m["pref2"])
    for attr in m["attributes"].split(",")[1:]:
        _attribute(entry, attr.strip(), m[0])
    return entry


def _attribute(entry: RouteEntry, attr: str, line: str) -> None:
    name, _, value = attr.partition(" ")
    value = value.strip()
    if name == "from" and "from_peer" not in entry and value:
        if populated(value):
            entry["from_peer"] = value
    elif name in {"metric", "tag", "MED", "localpref"} and re.fullmatch(COUNT, value):
        key = "local_preference" if name == "localpref" else name.lower()
        if key in entry:
            raise ValueError(f"Repeated route attribute: {line}")
        if populated(value):
            entry.update({key: int(value)})
    else:
        raise ValueError(f"Invalid route attribute: {line}")


def _next_hop(m: re.Match[str]) -> NextHopEntry:
    hop = NextHopEntry(selected=bool(m[1]))
    if populated(m[4]):
        hop["via"] = canonical_interface_name(m[4], os=OS.JUNIPER_JUNOS)
    if m[2]:
        hop["local"] = True
    if populated(m[3]):
        hop["to"] = m[3]
    if populated(m[5]):
        if m[5].startswith("label-switched-path "):
            hop["label_switched_path"] = m[5].split(maxsplit=1)[1]
        else:
            hop["label_operations"] = re.split(r",\s*", m[5])
    return hop


def _continuation(entry: RouteEntry, line: str) -> None:
    if m := _NEXT_HOP.fullmatch(line):
        entry.setdefault("next_hops", []).append(_next_hop(m))
    elif (m := _AS_PATH.fullmatch(line)) and "as_path" not in entry:
        if populated(m[1]):
            entry["as_path"] = m[1]
        if populated(m[2]):
            entry["validation_state"] = m[2]
    elif line in {"Reject", "MultiRecv"} and "action" not in entry:
        entry["action"] = line
    else:
        raise ValueError(f"Invalid route continuation: {line}")


def _routes(rows: list[str]) -> dict[str, PrefixEntry]:
    prefixes: dict[str, PrefixEntry] = {}
    current = None
    for line in unwrap(rows, _DESTINATION, r".+"):
        if line == "+ = Active Route, - = Last Active, * = Both":
            continue
        if m := _ROUTE.fullmatch(line):
            if m["prefix"]:
                current = prefixes.setdefault(m["prefix"], PrefixEntry(routes=[]))
            if current is None:
                raise ValueError(f"Missing destination: {line}")
            current["routes"].append(_route(m))
        elif current:
            _continuation(current["routes"][-1], line)
        else:
            raise ValueError(f"Invalid route: {line}")
    for prefix, entry in prefixes.items():
        routes = entry["routes"]
        if any(route in routes[:i] for i, route in enumerate(routes)):
            raise ValueError(f"Duplicate route for {prefix}")
    return prefixes


@register(
    OS.JUNIPER_JUNOS,
    r"show route protocol ospf"
    r"(?: table (?P<table>"
    r"(?!(?:detail|summary|all|vrf|interface|extensive)$)[^\s|]+))?",
    doc_template="show route protocol ospf [table <table>]",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show route protocol static (?P<prefix>[\da-f.:]*[.:][\da-f.:]+(?:/\d+)?)",
    doc_template="show route protocol static <prefix>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show route table (?P<table>[^\s|]+) label-switched-path (?P<name>[^\s|]+)",
    doc_template="show route table <table> label-switched-path <name>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show route table (?P<table>[^\s|]+)(?: "
    r"(?P<prefix>(?!label-switched-path\b)[^\s|]+)(?: (?P<destination>[^\s|]+))?)?",
    doc_template="show route table <table> [<prefix> [<destination>]]",
)
class ShowRouteTableParser(
    BaseParser["ShowRouteTableResult", "ShowRouteTableResultWithNulls"]
):
    """Parser for 'show route table' command on Juniper Junos.

    Parses routing table headers, destination prefixes, route entries
    with protocol/preference/age, next-hops, AS paths, and metrics.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRouteTableResult:
        """Parse 'show route table' output on Juniper Junos.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed routing table information keyed by table name.

        Raises:
            ValueError: If no routing tables are found in output.
        """
        result: ShowRouteTableResult = {}
        for header, rows in blocks(output_lines(output), TABLE):
            table = RoutingTableEntry(**table_counts(header))
            prefixes = _routes(rows)
            if prefixes or table.get("destinations") == 0:
                table["prefixes"] = prefixes
            insert_unique(result, header[1], table, header[0])
        return result
