"""Parse Junos show ospf route output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ospf import (
    NUMBER,
    PLACEHOLDER,
    TopologyName,
    insert,
    lines,
    read_fields,
    unwrapped,
)

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_route import ShowOspfRouteResultWithNulls


Destination = Annotated[
    str,
    SchemaDoc(
        "Prefix column, including router IDs and MPLS labels with any S bit qualifier."
    ),
]
NextHopType = Annotated[str, SchemaDoc("Next-hop type, such as IP or Spring.")]


class OspfNextHop(TypedDict):
    """A primary or backup hop, in printed order."""

    interface: NotRequired[str]
    address: NotRequired[str]
    backup_type: NotRequired[str]


class OspfRoute(TypedDict):
    """Route attributes and next hops for one forwarding type."""

    path_type: str
    route_type: str
    metric: NotRequired[int]
    next_hops: NotRequired[list[OspfNextHop]]
    area: NotRequired[str]
    origin: NotRequired[str]
    priority: NotRequired[str]
    optional_capability: NotRequired[str]


Routes = dict[Destination, dict[NextHopType, OspfRoute]]


class RouteTable(TypedDict):
    """Routes for one named topology."""

    routes: Routes


class ShowOspfRouteResult(TypedDict):
    """Routes by topology where printed, or directly for OSPF3."""

    topologies: NotRequired[dict[TopologyName, RouteTable]]
    routes: NotRequired[Routes]


_WRAPPED = re.compile(rf"{IPV4_ADDRESS}(?:/\d+)?|[\da-fA-F:]+/\d+")
# Junos prints the address immediately after a full 14-character interface.
_JOINED_HOP = re.compile(rf"([A-Za-z]\S{{12}}\d)({IPV4_ADDRESS})")
_HOP_INTERFACE = r"[A-Za-z][\w-]*\d[\d/.:]*"
_V4 = re.compile(
    rf"({IPV4_ADDRESS}(?:/\d+)?|\d+(?: \(S=\d+\))?)\s+"
    rf"(\S+)\s+(.+?)\s+(\S+)\s+({NUMBER})"
    rf"(?:\s+({_HOP_INTERFACE}|{PLACEHOLDER}))?(?:\s+(\S+))?"
)
_V6 = re.compile(rf"([\da-fA-F:]+/\d+)\s+(\S+)\s+(.+?)\s+(\S+)\s+({NUMBER})")
_HOP = re.compile(rf"(?:Bkup\s+(\S+)\s+)?({_HOP_INTERFACE})(?:\s+(\S+))?")
_HOP6 = re.compile(r"NH-interface ([^, ]+)(?:, NH-addr (\S+))?")
_DETAIL = (
    re.compile(
        r"area (?P<area>\S+), origin (?P<origin>\S+), "
        r"(?:priority (?P<priority>\S+)|"
        r"optional-capability (?P<optional_capability>\S+))",
        re.IGNORECASE,
    ),
)


def _hop(
    route: OspfRoute, name: str | None, address: str | None, backup: str | None = None
) -> None:
    if name and not address and (joined := _JOINED_HOP.fullmatch(name)):
        name, address = joined.groups()
    hop = OspfNextHop()
    if name and not re.fullmatch(PLACEHOLDER, name):
        hop["interface"] = canonical_interface_name(name, os=OS.JUNIPER_JUNOS)
    if address and not re.fullmatch(PLACEHOLDER, address):
        hop["address"] = address
    if backup:
        hop["backup_type"] = backup
    if hop:
        route.setdefault("next_hops", []).append(hop)


def _parse_table(rows: list[str], ipv6: bool) -> Routes:
    routes: Routes = {}
    route = None
    pattern = _V6 if ipv6 else _V4
    for line in unwrapped(rows, _WRAPPED):
        if match := pattern.fullmatch(line):
            route = OspfRoute(path_type=match[2], route_type=match[3])
            if match[5].isdecimal():
                route["metric"] = int(match[5])
            insert(routes.setdefault(match[1], {}), match[4], route, line)
            if not ipv6:
                _hop(route, match[6], match[7])
        elif route is None:
            raise ValueError(f"Expected OSPF route: {line}")
        elif ipv6 and (match := _HOP6.fullmatch(line)):
            _hop(route, match[1], match[2])
        elif not ipv6 and (match := _HOP.fullmatch(line)):
            _hop(route, match[2], match[3], match[1])
        elif not read_fields(route, line, _DETAIL):
            raise ValueError(f"Unexpected OSPF route detail: {line}")
    if not routes:
        raise ValueError("No OSPF routes found")
    return routes


@register(
    OS.JUNIPER_JUNOS,
    r"show ospf3 route (?P<prefix>[\da-fA-F:]+/\d+)",
    doc_template="show ospf3 route <prefix>",
)
@register(OS.JUNIPER_JUNOS, "show ospf3 route network extensive")
@register(
    OS.JUNIPER_JUNOS,
    rf"show ospf route (?P<prefix>{IPV4_PREFIX})",
    doc_template="show ospf route <prefix>",
)
@register(OS.JUNIPER_JUNOS, "show ospf route network extensive")
@register(OS.JUNIPER_JUNOS, "show ospf route detail")
@register(OS.JUNIPER_JUNOS, "show ospf route brief")
class ShowOspfRouteParser(
    BaseParser[ShowOspfRouteResult, "ShowOspfRouteResultWithNulls"]
):
    """Parse Junos OSPF and OSPF3 route tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfRouteResult:
        """Split named topologies without inventing one for OSPF3."""
        tables: dict[str, RouteTable] = {}
        rows: list[str] = []
        name = None
        for line in lines(output):
            if " ".join(line.split()) in {
                "Prefix Path Route NH Metric NextHop Nexthop",
                "Type Type Type Interface Address/LSP",
                "Prefix Path Route NH Metric",
                "Type Type Type",
            }:
                continue
            if match := re.fullmatch(r"Topology (\S+) Route Table:", line):
                if name is not None:
                    insert(
                        tables, name, RouteTable(routes=_parse_table(rows, False)), name
                    )
                elif rows:
                    raise ValueError(f"Unexpected route before topology: {rows[0]}")
                name = match[1]
                rows = []
            else:
                rows.append(line)
        if name is None:
            return {"routes": _parse_table(rows, True)}
        insert(tables, name, RouteTable(routes=_parse_table(rows, False)), name)
        return {"topologies": tables}
