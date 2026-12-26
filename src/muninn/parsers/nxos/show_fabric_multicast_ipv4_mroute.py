"""Parse 'show fabric multicast ipv4 mroute' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

from ._mroute import FabricNode, InterestedNode, Source, interested_nodes
from ._multicast import blocks, insert, present
from ._routing import row_fields
from ._tables import NUMBER, blocks as tables, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fabric_multicast_ipv4_mroute import (
        ShowFabricMulticastIpv4MrouteResultWithNulls,
    )


class Route(TypedDict, total=False):
    """Fabric multicast route and interested nodes."""

    ptr: str
    flags: int
    rd_rt_ext_comm_route_import: str
    uptime: str
    interested_fabric_nodes: dict[FabricNode, InterestedNode]


class Database(TypedDict):
    """Group and source prefixes within a VRF."""

    vni: NotRequired[int]
    routes: dict[Prefix, dict[Source, Route]]


class ShowFabricMulticastIpv4MrouteResult(TypedDict):
    """Multicast databases by VRF."""

    vrfs: dict[VrfName, Database]


_HEADER = rf'VRF "([^"]+)" Fabric mroute Database VNI: (?P<vni>{NUMBER})'
_ROUTE = re.compile(
    rf"Fabric Mroute: \((\*|{IPV4_PREFIX}), ({IPV4_PREFIX})\) "
    r"ptr: (?P<ptr>\S+) flags: (?P<flags>\S+) "
    r"uptime: (?P<uptime>\S+)"
)


def _route(header: re.Match[str], rows: list[str]) -> Route:
    entry = cast(Route, row_fields(header, flags=int))
    if rows and (
        match := re.fullmatch(r"RD-RT ext comm Route-Import:(?: (.+))?", rows[0])
    ):
        if present(match[1]):
            entry["rd_rt_ext_comm_route_import"] = match[1]
        rows = rows[1:]
    if rows:
        entry["interested_fabric_nodes"] = interested_nodes(rows)
    return entry


@register(
    OS.CISCO_NXOS,
    r"show fabric multicast ipv4 mroute(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show fabric multicast ipv4 mroute [vrf <vrf>]",
)
class ShowFabricMulticastIpv4MrouteParser(
    BaseParser[
        ShowFabricMulticastIpv4MrouteResult,
        "ShowFabricMulticastIpv4MrouteResultWithNulls",
    ]
):
    """Parse 'show fabric multicast ipv4 mroute' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFabricMulticastIpv4MrouteResult:
        """Parse the CLI output."""
        vrfs: dict[str, Database] = {}
        for header, rows in tables(lines(output), _HEADER):
            table: Database = {"routes": {}, **row_fields(header, vni=int)}
            insert(vrfs, header[1], table, header[0])
            for route, body in blocks(rows, _ROUTE):
                entry = _route(route, body)
                sources = table["routes"].setdefault(route[2], {})
                insert(sources, route[1], entry, route[0])
        return {"vrfs": vrfs}
