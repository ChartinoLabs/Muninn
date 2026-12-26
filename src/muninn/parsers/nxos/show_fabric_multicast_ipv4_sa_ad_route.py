"""Parse 'show fabric multicast ipv4 sa-ad-route' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

from ._mroute import FabricNode, InterestedNode, Source, interested_nodes
from ._multicast import blocks, insert
from ._routing import row_fields
from ._tables import NUMBER, blocks as tables, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fabric_multicast_ipv4_sa_ad_route import (
        ShowFabricMulticastIpv4SaAdRouteResultWithNulls,
    )


class Route(TypedDict, total=False):
    """Source active advertisement and interested nodes."""

    route_type: str
    uptime: str
    interested_fabric_nodes: dict[FabricNode, InterestedNode]


class Database(TypedDict):
    """Group and source prefixes within a VRF."""

    vni: NotRequired[int]
    routes: dict[Prefix, dict[Source, Route]]


class ShowFabricMulticastIpv4SaAdRouteResult(TypedDict):
    """Multicast databases by VRF."""

    vrfs: dict[VrfName, Database]


_HEADER = rf'VRF "([^"]+)" MVPN SA AD Route Database VNI: (?P<vni>{NUMBER})'
_ROUTE = re.compile(
    rf"(?P<route_type>[^:]+): \(({IPV4_PREFIX}), ({IPV4_PREFIX})\) "
    r"uptime: (?P<uptime>\S+)"
)


@register(
    OS.CISCO_NXOS,
    r"show fabric multicast ipv4 sa-ad-route(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show fabric multicast ipv4 sa-ad-route [vrf <vrf>]",
)
class ShowFabricMulticastIpv4SaAdRouteParser(
    BaseParser[
        ShowFabricMulticastIpv4SaAdRouteResult,
        "ShowFabricMulticastIpv4SaAdRouteResultWithNulls",
    ]
):
    """Parse 'show fabric multicast ipv4 sa-ad-route' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFabricMulticastIpv4SaAdRouteResult:
        """Parse the CLI output."""
        vrfs: dict[str, Database] = {}
        for header, rows in tables(lines(output), _HEADER):
            table: Database = {"routes": {}, **row_fields(header, vni=int)}
            insert(vrfs, header[1], table, header[0])
            for route, body in blocks(rows, _ROUTE):
                entry = cast(Route, row_fields(route))
                if body:
                    entry["interested_fabric_nodes"] = interested_nodes(body)
                sources = table["routes"].setdefault(route[3], {})
                insert(sources, route[2], entry, route[0])
        return {"vrfs": vrfs}
