"""Parse NX-OS 'show ipv6 static-route' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._tables import blocks, fields, insert, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_static_route import (
        ShowIpv6StaticRouteResultWithNulls,
    )


NextHop = Annotated[str, SchemaDoc("Configured IPv6 next hop or interface.")]
Preference = Annotated[str, SchemaDoc("Route preference.")]


class StaticPath(TypedDict, total=False):
    """Resolution of one configured IPv6 next hop."""

    next_hop_vrf: str
    reslv_tid: str
    real_next_hop: str
    interface: str
    real_next_hop_status: str
    bfd_enabled: str


class StaticRoute(TypedDict):
    """Next hops distinguished by preference."""

    next_hops: dict[NextHop, dict[Preference, StaticPath]]


class StaticVrf(TypedDict):
    """Configured IPv6 routes in one VRF."""

    vrf_id: int
    routes: dict[Prefix, StaticRoute]


class ShowIpv6StaticRouteResult(TypedDict):
    """IPv6 static routes grouped by VRF."""

    vrfs: dict[VrfName, StaticVrf]


_DETAILS = (
    r"nh_vrf\((?P<next_hop_vrf>\S+)\) reslv_tid (?P<reslv_tid>\S+)",
    r"rnh\((?P<real_next_hop_status>.+)\)",
    r"bfd_enabled (?P<bfd_enabled>\S+)",
)


def _path(rows: list[str]) -> StaticPath:
    path = StaticPath()
    for line in rows:
        if match := re.fullmatch(r"real-next-hop: (\S+), interface:(?: (\S+))?", line):
            if "real_next_hop" in path or "interface" in path:
                raise ValueError(f"Duplicate resolution: {line}")
            if present(match[1]):
                path["real_next_hop"] = match[1]
            if present(match[2]):
                path["interface"] = canonical_interface_name(match[2], os=OS.CISCO_NXOS)
        elif not fields(line, _DETAILS, path, set()):
            raise ValueError(f"Invalid route detail: {line}")
    return path


@register(
    OS.CISCO_NXOS,
    r"show ipv6 static-route(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ipv6 static-route [vrf <vrf>]",
)
class ShowIpv6StaticRouteParser(
    BaseParser[ShowIpv6StaticRouteResult, "ShowIpv6StaticRouteResultWithNulls"]
):
    """Parse show ipv6 static-route on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6StaticRouteResult:
        """Parse the CLI output."""
        vrfs: dict[str, StaticVrf] = {}
        heading = r'IPv6 Configured Static Routes for VRF "([^"]+)"\((\d+)\)'
        for header, rows in blocks(lines(output), heading):
            vrf = StaticVrf(vrf_id=int(header[2]), routes={})
            insert(vrfs, header[1], vrf)
            if not rows:
                continue
            for match, details in blocks(
                rows, r"([a-fA-F0-9:]+/\d+) -> (\S+), preference: (\d+)"
            ):
                hops = vrf["routes"].setdefault(match[1], {"next_hops": {}})[
                    "next_hops"
                ]
                hop = match[2]
                if re.fullmatch(INTERFACE_NAME, hop):
                    hop = canonical_interface_name(hop, os=OS.CISCO_NXOS)
                insert(hops.setdefault(hop, {}), match[3], _path(details))
        return {"vrfs": vrfs}
