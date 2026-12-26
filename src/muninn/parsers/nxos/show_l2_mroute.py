"""Parse NX-OS 'show l2 mroute' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

from ._cli import insert
from ._mroute import Forwarding, outgoing
from ._tables import blocks, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_l2_mroute import (
        ShowL2MrouteResultWithNulls,
    )


Group = Annotated[str, SchemaDoc("Multicast group or * for router ports.")]
Source = Annotated[str, SchemaDoc("Source address or * for router ports.")]


class Route(Forwarding, total=False):
    """VLAN route and outgoing ports."""

    protocols: list[str]


class Vlan(TypedDict):
    """Layer 2 routes by group and source."""

    routes: dict[Group, dict[Source, Route]]


class ShowL2MrouteResult(TypedDict):
    """Layer 2 multicast routes by VLAN."""

    vlans: dict[VlanId, Vlan]


_HEADER = (
    rf"\(vlan/(\d+), (\*|{IPV4_ADDRESS}), (\*|{IPV4_ADDRESS})\), "
    r"(?:([^,]+), )?uptime: ([^,]+), (.+)"
)


@register(OS.CISCO_NXOS, "show l2 mroute")
class ShowL2MrouteParser(BaseParser[ShowL2MrouteResult, "ShowL2MrouteResultWithNulls"]):
    """Parse show l2 mroute on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2MrouteResult:
        """Read the CLI output."""
        vlans: dict[str, Vlan] = {}
        for header, rows in blocks(lines(output), _HEADER):
            route = Route()
            if present(header[4]):
                route["mode"] = header[4]
            if present(header[5]):
                route["uptime"] = header[5]
            if present(header[6]):
                route["protocols"] = re.split(r",\s*", header[6])
            outgoing(route, [line.removeprefix("Interface ") for line in rows])
            routes = vlans.setdefault(header[1], {"routes": {}})["routes"]
            insert(routes.setdefault(header[3], {}), header[2], route, header[0])
        return {"vlans": vlans}
