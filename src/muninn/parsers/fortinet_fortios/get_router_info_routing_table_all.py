"""Parse Fortinet FortiOS 'get router info routing-table all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    COUNTER,
    insert,
    lines,
    match_row,
    number,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_router_info_routing_table_all import (
        GetRouterInfoRoutingTableAllResultWithNulls,
    )

RouteCode = Annotated[
    str, SchemaDoc("Route code including any qualifiers and default marker.")
]


class Path(TypedDict):
    """One connected or gateway path."""

    interface: str
    connection: NotRequired[str]
    distance: NotRequired[int]
    metric: NotRequired[int]
    next_hop: NotRequired[str]
    age: NotRequired[str]


class GetRouterInfoRoutingTableAllResult(TypedDict):
    """Routes by VRF, prefix and code with all reported paths."""

    vrfs: dict[VrfName, dict[Prefix, dict[RouteCode, list[Path]]]]


def _path(data: str, row: str) -> Path:
    if link := re.fullmatch(r"is (directly connected), (\S+)", data):
        return Path(interface=link[2], connection=link[1])
    via = re.fullmatch(
        rf"\[({COUNTER})/({COUNTER})\] via ([^,]+), ([^,]+)(?:, (\S+))?", data
    )
    if not via:
        raise ValueError(f"Invalid route: {row}")
    path = Path(interface=via[4])
    if populated(via[1]):
        path["distance"] = number(via[1], row)
    if populated(via[2]):
        path["metric"] = number(via[2], row)
    if populated(via[3]):
        path["next_hop"] = via[3]
    if populated(via[5]):
        path["age"] = via[5]
    return path


@register(OS.FORTINET_FORTIOS, "get router info routing-table all")
class GetRouterInfoRoutingTableAllParser(
    BaseParser[
        GetRouterInfoRoutingTableAllResult,
        "GetRouterInfoRoutingTableAllResultWithNulls",
    ]
):
    """Parse 'get router info routing-table all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> GetRouterInfoRoutingTableAllResult:
        """Read connected and routed paths including continuation rows."""
        result = GetRouterInfoRoutingTableAllResult(vrfs={})
        routes = None
        paths = None
        output = re.sub(rf"({IPV4_PREFIX})[ \t]*\r?\n[ \t]+", r"\1 ", output)
        for row in lines(output):
            if heading := re.fullmatch(r"Routing table for VRF=(\S+)", row):
                routes = {}
                insert(result["vrfs"], heading[1], routes, row)
                paths = None
                continue
            if row.startswith("Codes: "):
                routes = None
            if routes is None:
                match_row(r"(?:Codes: )?\S+ - [^,]+(?:, \S+ - [^,]+)*", row)
                continue
            data = row
            if route := re.fullmatch(rf"(\S+(?: \S+)?)\s+({IPV4_PREFIX}) (.+)", row):
                code, prefix, data = route.groups()
                paths = routes.setdefault(prefix, {}).setdefault(code, [])
            if paths is None:
                raise ValueError(f"Missing route prefix: {row}")
            path = _path(data, row)
            if path in paths:
                raise ValueError(f"Duplicate route: {row}")
            paths.append(path)
        if not result["vrfs"] or not all(result["vrfs"].values()):
            raise ValueError("Missing routing table")
        return result
