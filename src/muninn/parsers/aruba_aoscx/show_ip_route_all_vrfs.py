"""Parse Aruba AOS-CX 'show ip route all-vrfs' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    cells,
    insert,
    interface,
    lines,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_ip_route_all_vrfs import (
        ShowIpRouteAllVrfsResultWithNulls,
    )


Via = Annotated[
    str, SchemaDoc("Next-hop address or outgoing interface shown after via.")
]


class RoutePath(TypedDict, total=False):
    """Route selection attributes of one forwarding path."""

    distance: int
    metric: int
    protocol: str


class ShowIpRouteAllVrfsResult(TypedDict):
    """Selected IPv4 routes by VRF, prefix, and forwarding target."""

    vrfs: dict[VrfName, dict[Prefix, dict[Via, RoutePath]]]


_PREFIX = re.compile(rf"({IPV4_PREFIX}),\s+vrf\s+(\S+)")
_PATH = re.compile(r"via\s+([^,\s]+),\s+\[((?i:n/a)|[^\s/]+)/(\S+)\],\s+(.+)")


def _add_paths(paths: dict[str, RoutePath], rows: list[str]) -> None:
    for row in rows:
        match = _PATH.fullmatch(row)
        if not match:
            raise ValueError(f"Invalid route path: {row}")
        via = match[1] if re.fullmatch(IPV4_ADDRESS, match[1]) else interface(match[1])
        data = cells(
            row,
            ("distance", "metric", "protocol"),
            match.groups()[1:],
            numbers=("distance", "metric"),
        )
        insert(paths, via, cast(RoutePath, data), row)


@register(OS.ARUBA_AOSCX, "show ip route all-vrfs")
class ShowIpRouteAllVrfsParser(
    BaseParser[ShowIpRouteAllVrfsResult, "ShowIpRouteAllVrfsResultWithNulls"]
):
    """Parse 'show ip route all-vrfs'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.VRF})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteAllVrfsResult:
        """Group forwarding paths under their VRF and prefix."""
        rows = lines(output, cls.command)
        if rows[:2] != [
            "Displaying ipv4 routes selected for forwarding",
            "'[x/y]' denotes [distance/metric]",
        ]:
            raise ValueError(f"Missing IPv4 route heading: {rows[:2]}")
        result = ShowIpRouteAllVrfsResult(vrfs={})
        for match, group in blocks(rows[2:], _PREFIX):
            if not group or not populated(match[2]):
                raise ValueError(f"Incomplete route: {match[0]}")
            routes = result["vrfs"].setdefault(match[2], {})
            _add_paths(routes.setdefault(match[1], {}), group)
        return result
