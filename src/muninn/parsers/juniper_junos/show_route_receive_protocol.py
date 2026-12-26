"""Parser for 'show route receive-protocol' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    TABLE,
    TableCounts,
    TableName,
    blocks,
    insert_unique,
    output_lines,
    table_counts,
)
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_route_receive_protocol import (
        ShowRouteReceiveProtocolResultWithNulls,
    )


class PeerRoute(TypedDict):
    """One received or advertised path."""

    active: NotRequired[bool]
    next_hop: NotRequired[str]
    med: NotRequired[int]
    local_preference: NotRequired[int]
    as_path: NotRequired[str]


class PrefixEntry(TypedDict):
    """Peer paths to a prefix."""

    routes: list[PeerRoute]


class RoutingTableEntry(TableCounts):
    """RIB totals and any paths matching the peer filter."""

    prefixes: NotRequired[dict[Prefix, PrefixEntry]]


ShowRouteReceiveProtocolResult = dict[TableName, RoutingTableEntry]
_HEADER = "Prefix Nexthop MED Lclpref AS path"
_ROW = re.compile(r"(\*)?\s*(?:(\S+/\d+)\s+)?(\S+)\s+(.+)")
_TOKEN = re.compile(r"\S+")


def _path(m: re.Match[str]) -> PeerRoute:
    # The prefix and header widths vary independently. Measure offsets from
    # Nexthop so that wrapped prefixes and long IPv6 hops keep their columns.
    path = PeerRoute()
    if m[1]:
        path["active"] = True
    if populated(m[3]):
        path["next_hop"] = m[3]
    _columns(m, path)
    return path


def _columns(m: re.Match[str], path: PeerRoute) -> None:
    # MED starts 21 characters from Nexthop, or after the address when
    # the hop fills its column. Local preference and AS path follow it.
    start = max(m.start(3) + 21, m.end(3))
    seen: set[str] = set()
    for token in _TOKEN.finditer(m[0], m.start(4)):
        offset = token.start() - start
        if offset >= 15:
            as_path = m[0][token.start() :]
            if populated(as_path):
                path["as_path"] = as_path
            return
        key = "med" if offset < 6 and "med" not in seen else "local_preference"
        if key in seen:
            raise ValueError(f"Unexpected peer column: {m[0]}")
        seen.add(key)
        if populated(token[0]):
            if not token[0].isdecimal():
                raise ValueError(f"Invalid peer metric: {m[0]}")
            path.update({key: int(token[0])})
    raise ValueError(f"Missing AS path column: {m[0]}")


def _prefixes(rows: list[str]) -> dict[str, PrefixEntry]:
    if " ".join(rows[0].split()) != _HEADER:
        raise ValueError(f"Invalid peer route heading: {rows[0]}")
    prefixes: dict[str, PrefixEntry] = {}
    pending = None
    for line in rows[1:]:
        if pending is None and re.fullmatch(r"(?:\*\s*)?\S+/\d+", line):
            pending = line
            continue
        if pending and pending.startswith("*"):
            pending = pending[1:].strip()
            line = "* " + line
        m = _ROW.fullmatch(line.expandtabs())
        if not m or bool(pending) == bool(m[2]):
            raise ValueError(f"Invalid peer route: {line}")
        prefix = pending or m[2]
        path = _path(m)
        routes = prefixes.setdefault(prefix, PrefixEntry(routes=[]))["routes"]
        if path in routes:
            raise ValueError(f"Duplicate peer route: {line}")
        routes.append(path)
        pending = None
    if pending:
        raise ValueError(f"Missing path for {pending}")
    return prefixes


@register(
    OS.JUNIPER_JUNOS,
    r"show route advertising-protocol (?P<protocol>[^\s|]+) "
    r"(?P<neighbor>[^\s|]+)(?: (?P<route>[^\s|]+))?",
    doc_template="show route advertising-protocol <protocol> <neighbor> [<route>]",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show route receive-protocol (?P<protocol>[^\s|]+) "
    r"(?P<peer>[^\s|]+)(?: (?P<target>(?!extensive\b)[^\s|]+))?",
    doc_template="show route receive-protocol <protocol> <peer> [<target>]",
)
class ShowRouteReceiveProtocolParser(
    BaseParser[
        ShowRouteReceiveProtocolResult, "ShowRouteReceiveProtocolResultWithNulls"
    ]
):
    """Parse Junos received and advertised peer route tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BGP})

    @classmethod
    def parse(cls, output: str) -> ShowRouteReceiveProtocolResult:
        """Parse Junos received and advertised peer route tables."""
        result: ShowRouteReceiveProtocolResult = {}
        for header, rows in blocks(output_lines(output), TABLE):
            table = RoutingTableEntry(**table_counts(header))
            if rows:
                table["prefixes"] = _prefixes(rows)
            insert_unique(result, header[1], table, header[0])
        return result
