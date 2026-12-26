"""Parse the NX-OS FabricPath unicast route table."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._routing import MISSING, insert, interface_name, present, row_fields
from ._tables import NUMBER, blocks, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fabricpath_route import (
        ShowFabricpathRouteResultWithNulls,
    )

TopologyName = Annotated[str, SchemaDoc("FabricPath topology name.")]
Ftag = Annotated[str, SchemaDoc("FabricPath forwarding tag.")]
SwitchId = Annotated[str, SchemaDoc("FabricPath switch ID.")]
SubswitchId = Annotated[str, SchemaDoc("FabricPath subswitch ID.")]


class NextHop(TypedDict, total=False):
    """A forwarding path or local route without an outgoing interface."""

    interface: str
    admin_distance: int
    metric: int
    uptime: str
    protocol: str


class Route(TypedDict):
    """Reported count and paths, including local entries with a count of zero."""

    next_hop_count: NotRequired[int]
    next_hops: NotRequired[list[NextHop]]


class Topology(TypedDict):
    """Routes by forwarding tag, switch ID, and subswitch ID."""

    routes: dict[Ftag, dict[SwitchId, dict[SubswitchId, Route]]]


class ShowFabricpathRouteResult(TypedDict):
    """FabricPath unicast routes by topology."""

    topologies: dict[TopologyName, Topology]


_LEGEND = {
    "FabricPath Unicast Route Table",
    "'a/b/c' denotes ftag/switch-id/subswitch-id",
    "'[x/y]' denotes [admin distance/metric]",
    "ftag 0 is local ftag",
    "subswitch-id 0 is default subswitch-id",
}
_ROUTE = rf"(\d+)/(\d+)/(\d+), number of next-hops: ({NUMBER})"
_HOP = re.compile(
    rf"via (?:----|(?P<interface>{INTERFACE_NAME}|{MISSING})), "
    rf"\[(?P<admin_distance>{NUMBER})/(?P<metric>{NUMBER})\], "
    rf"(?P<uptime>[^,]+),(?: (?P<protocol>{MISSING}|\S+))?"
)


def _route(count: str, rows: list[str]) -> Route:
    route = Route()
    if present(count):
        route["next_hop_count"] = int(count)
    for row in rows:
        if not (m := _HOP.fullmatch(row)):
            raise ValueError(f"Invalid FabricPath next hop: {row}")
        path = cast(
            NextHop,
            row_fields(m, interface=interface_name, admin_distance=int, metric=int),
        )
        paths = route.setdefault("next_hops", [])
        if path in paths:
            raise ValueError(f"Duplicate FabricPath path: {row}")
        paths.append(path)
    return route


@register(OS.CISCO_NXOS, "show fabricpath route")
class ShowFabricpathRouteParser(
    BaseParser[ShowFabricpathRouteResult, "ShowFabricpathRouteResultWithNulls"]
):
    """Parse 'show fabricpath route' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFabricpathRouteResult:
        """Keep all paths independently of the printed next-hop count."""
        rows = (row for row in lines(output) if row not in _LEGEND)
        topologies: dict[str, Topology] = {}
        for heading, body in blocks(rows, r"FabricPath Unicast Route Table for (\S+)"):
            topology = Topology(routes={})
            insert(topologies, heading[1], topology, heading[0])
            for header, paths in blocks(body, _ROUTE):
                switches = topology["routes"].setdefault(header[1], {})
                subswitches = switches.setdefault(header[2], {})
                insert(subswitches, header[3], _route(header[4], paths), header[0])
        return {"topologies": topologies}
