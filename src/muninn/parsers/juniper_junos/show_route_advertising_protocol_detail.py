"""Parser for 'show route advertising-protocol detail' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    PREFIX,
    TABLE,
    PathAttributes,
    TableCounts,
    TableName,
    blocks,
    counters,
    insert_unique,
    output_lines,
    path_attribute,
    table_counts,
)
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_route_advertising_protocol_detail import (
        ShowRouteAdvertisingProtocolDetailResultWithNulls,
    )


class PeerRoute(PathAttributes):
    """BGP group or acceptance status and associated path attributes."""

    group: NotRequired[str]
    type: NotRequired[str]
    status: NotRequired[str]


class PrefixEntry(TypedDict):
    """Per-prefix totals and peer paths."""

    active: NotRequired[bool]
    entries: NotRequired[int]
    announced: NotRequired[int]
    routes: NotRequired[list[PeerRoute]]


class RoutingTableEntry(TableCounts):
    """Routing table counts and the prefixes shown for this peer."""

    prefixes: NotRequired[dict[Prefix, PrefixEntry]]


ShowRouteAdvertisingProtocolDetailResult = dict[TableName, RoutingTableEntry]

_GROUP = re.compile(r"BGP group (\S+) type (\S+)")


def _paths(rows: list[str]) -> list[PeerRoute]:
    paths: list[PeerRoute] = []
    values: dict[str, object] = {}
    for i, line in enumerate(rows):
        if m := _GROUP.fullmatch(line):
            values = {"group": m[1], "type": m[2]}
        elif (
            (not values or ("as_path" in values and "group" not in values))
            and re.fullmatch(r"[^:\s]+", line)
            and i + 1 < len(rows)
            and ":" in rows[i + 1]
        ):
            values = {"status": line} if populated(line) else {}
        elif not path_attribute(line, values):
            raise ValueError(f"Invalid peer path: {rows[i : i + 2]}")
        if values and (not paths or paths[-1] is not values):
            paths.append(cast(PeerRoute, values))
    if any(path in paths[:i] for i, path in enumerate(paths)):
        raise ValueError(f"Duplicate peer path: {rows}")
    return paths


@register(
    OS.JUNIPER_JUNOS,
    r"show route receive-protocol (?P<protocol>[^\s|]+) "
    r"(?P<peer>[^\s|]+)(?: (?P<target>[^\s|]+))? extensive",
    doc_template="show route receive-protocol <protocol> <peer> [<target>] extensive",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show route advertising-protocol (?P<protocol>[^\s|]+) "
    r"(?P<neighbor>[^\s|]+) (?P<route>[^\s|]+) detail",
    doc_template="show route advertising-protocol <protocol> <neighbor> <route> detail",
)
class ShowRouteAdvertisingProtocolDetailParser(
    BaseParser[
        ShowRouteAdvertisingProtocolDetailResult,
        "ShowRouteAdvertisingProtocolDetailResultWithNulls",
    ]
):
    """Parse Junos advertised and received path details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRouteAdvertisingProtocolDetailResult:
        """Parse Junos advertised and received path details."""
        result: ShowRouteAdvertisingProtocolDetailResult = {}
        for header, rows in blocks(output_lines(output), TABLE):
            table = RoutingTableEntry(**table_counts(header))
            for m, details in blocks(rows, PREFIX):
                prefix = cast(
                    PrefixEntry, counters(("entries", "announced"), m.groups()[2:])
                )
                if details:
                    prefix["routes"] = _paths(details)
                if m[1]:
                    prefix["active"] = True
                insert_unique(table.setdefault("prefixes", {}), m[2], prefix, m[0])
            insert_unique(result, header[1], table, header[0])
        return result
