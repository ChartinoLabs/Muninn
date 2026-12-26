"""Parser for 'ip route show table all' command on Linux."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._shell_output import command_lines
from .ip_route_show import NextHopEntry, RouteDestination

if TYPE_CHECKING:
    from muninn.nulls.linux.ip_route_show_table_all import (
        IpRouteShowTableAllResultWithNulls,
    )


class TableNextHop(NextHopEntry):
    """Route type as printed on each path."""

    route_type: NotRequired[str]


class RouteEntry(TypedDict):
    """Schema for a route grouped by destination network."""

    network: str
    next_hops: list[TableNextHop]


TableName = Annotated[str, SchemaDoc("Routing table name or number.")]
Routes = dict[RouteDestination, RouteEntry]


class IpRouteShowTableAllResult(TypedDict):
    """Routes with no printed table and routes grouped by explicit table."""

    routes: NotRequired[Routes]
    tables: NotRequired[dict[TableName, Routes]]


_ROUTE = re.compile(
    r"(?:(?P<route_type>\S+)\s+)?(?P<network>default|[\da-fA-F.:]+(?:/\d+)?)"
    r"(?:\s+via\s+(?P<gateway>\S+))?\s+dev\s+(?P<interface>\S+)"
    r"(?P<attributes>.*)"
)
_ATTRIBUTES: dict[str, Literal["protocol", "scope", "table", "src", "metric"]] = {
    "proto": "protocol",
    "table": "table",
    "scope": "scope",
    "src": "src",
    "metric": "metric",
}


def _next_hop(match: re.Match[str]) -> tuple[str | None, TableNextHop]:
    hop = TableNextHop(
        nexthop_if=canonical_interface_name(match["interface"], os=OS.LINUX)
    )
    if match["route_type"]:
        hop["route_type"] = match["route_type"]
    if populated(match["gateway"]):
        hop["nexthop_ip"] = match["gateway"]
    return _attributes(match, hop)


def _attributes(
    match: re.Match[str], hop: TableNextHop
) -> tuple[str | None, TableNextHop]:
    table = None
    seen = set()
    tokens = iter(match["attributes"].split())
    for token in tokens:
        if token in {"onlink", "linkdown", "pervasive"}:
            hop.setdefault("flags", []).append(token)
            continue
        key = _ATTRIBUTES.get(token)
        value = next(tokens, None)
        if not key or key in seen or not value:
            raise ValueError(f"Invalid route attribute: {match[0]}")
        seen.add(key)
        if not populated(value):
            continue
        if key == "table":
            table = value
        elif key == "metric":
            if not value.isdecimal():
                raise ValueError(f"Invalid route metric: {match[0]}")
            hop["metric"] = int(value)
        else:
            hop[key] = value
    return table, hop


@register(OS.LINUX, "ip route show table all")
class IpRouteShowTableAllParser(
    BaseParser[IpRouteShowTableAllResult, "IpRouteShowTableAllResultWithNulls"]
):
    """Parse routes across all Linux routing tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> IpRouteShowTableAllResult:
        """Keep route types on individual paths across repeated destinations."""
        result = IpRouteShowTableAllResult()
        for line in command_lines(output, cls.command):
            if not (row := _ROUTE.fullmatch(line.strip())):
                raise ValueError(f"Invalid route: {line}")
            network = row["network"]
            table, hop = _next_hop(row)
            routes = (
                result.setdefault("tables", {}).setdefault(table, {})
                if table
                else result.setdefault("routes", {})
            )
            entry = routes.setdefault(
                network, RouteEntry(network=network, next_hops=[])
            )
            if hop in entry["next_hops"]:
                raise ValueError(f"Duplicate route: {line}")
            entry["next_hops"].append(hop)
        if not result:
            raise ValueError("No routes found in output")
        return result
