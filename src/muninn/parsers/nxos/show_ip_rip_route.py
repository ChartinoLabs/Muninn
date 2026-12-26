"""Parser for 'show ip rip route' and its IPv6 form on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._rip import RipProcessName, tables
from ._routing import (
    MISSING,
    blocks,
    insert,
    interface_name,
    lines_of,
    present,
    row_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_rip_route import ShowIpRipRouteResultWithNulls


NextHopAddress = Annotated[str, SchemaDoc("IPv4 or IPv6 address printed after via.")]


class Path(TypedDict, total=False):
    """RIP path attributes."""

    interface: str
    metric: int
    tag: int
    route_type: str
    timeout: str


class RipRoute(TypedDict):
    """Printed count and paths, including direct routes."""

    best: NotRequired[bool]
    next_hop_count: NotRequired[int]
    next_hops: NotRequired[dict[NextHopAddress, list[Path]]]


class ProcessEntry(TypedDict):
    """RIP routes for one process."""

    routes: dict[Prefix, RipRoute]


class VrfEntry(TypedDict):
    """RIP processes in this VRF."""

    processes: dict[RipProcessName, ProcessEntry]


_IPV6 = r"[0-9A-Fa-f]*:[0-9A-Fa-f:]+"
_ROUTE = re.compile(rf"(>)?({IPV4_PREFIX}|{_IPV6}/\d+) next-hops (\d+|{MISSING})")
_HOP = re.compile(
    rf"via ({IPV4_ADDRESS}|{_IPV6})(?: (?P<interface>{INTERFACE_NAME}|{MISSING}))?, "
    r"metric (?P<metric>\S+), tag (?P<tag>\S+), "
    r"(?:timeout (?P<timeout>\S+)|(?P<route_type>.+) route)"
)


def _route(header: re.Match[str], lines: list[str]) -> RipRoute:
    route: RipRoute = {}
    if present(header[3]):
        route["next_hop_count"] = int(header[3])
    if header[1]:
        route["best"] = True
    for line in lines:
        if not (match := _HOP.fullmatch(line)):
            raise ValueError(f"Unrecognized RIP next hop: {line}")
        path = row_fields(match, interface=interface_name, metric=int, tag=int)
        paths = route.setdefault("next_hops", {}).setdefault(match[1], [])
        if any(p.get("interface") == path.get("interface") for p in paths):
            raise ValueError(f"Duplicate RIP path: {line}")
        paths.append(cast(Path, path))
    return route


class ShowIpRipRouteResult(TypedDict):
    """Schema for 'show ip rip route' and its IPv6 form output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ipv6 rip route(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ipv6 rip route [vrf <vrf>]",
)
@register(
    OS.CISCO_NXOS,
    r"show ip rip route(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip rip route [vrf <vrf>]",
)
class ShowIpRipRouteParser(
    BaseParser[ShowIpRipRouteResult, "ShowIpRipRouteResultWithNulls"]
):
    """Parse 'show ip rip route' and its IPv6 form on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.RIP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRipRouteResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in tables(lines_of(output), "RIP routing table"):
            processes = vrfs.setdefault(header[2], {"processes": {}})["processes"]
            routes: dict[str, RipRoute] = {}
            insert(processes, header[1], {"routes": routes}, header[0])
            if lines and lines[0] == "> - indicates best RIP route":
                lines = lines[1:]
            for row, body in blocks(lines, _ROUTE):
                insert(routes, row[2], _route(row, body), row[0])
        return {"vrfs": vrfs}
