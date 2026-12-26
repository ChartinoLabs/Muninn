"""Parse NX-OS 'show forwarding ipv4 route' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._routing import MISSING, present
from ._tables import NUMBER, blocks, insert, lines, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_ipv4_route import (
        ShowForwardingIpv4RouteResultWithNulls,
    )


TableName = Annotated[str, SchemaDoc("Forwarding table name.")]
NextHop = Annotated[str, SchemaDoc("Next-hop address or forwarding action.")]


class Path(TypedDict, total=False):
    """Interfaces printed for this next hop."""

    interfaces: list[str]
    vni: int


class ForwardingRoute(TypedDict):
    """Interfaces for each next hop or action."""

    marker: NotRequired[str]
    next_hops: dict[NextHop, Path]


class ForwardingVrf(TypedDict):
    """IPv4 forwarding tables for a VRF."""

    tables: dict[TableName, dict[Prefix, ForwardingRoute]]


class ShowForwardingIpv4RouteResult(TypedDict):
    """IPv4 forwarding routes by VRF."""

    vrfs: dict[VrfName, ForwardingVrf]


def _add_path(
    route: ForwardingRoute, hop: str, interface: str | None, vni: str | None, line: str
) -> None:
    if not interface and hop in route["next_hops"]:
        raise ValueError(f"Duplicate path: {line}")
    path = route["next_hops"].setdefault(hop, {})
    if vni and present(vni):
        if "vni" in path and path["vni"] != int(vni):
            raise ValueError(f"Conflicting VNI: {line}")
        path["vni"] = int(vni)
    if interface:
        interfaces = path.setdefault("interfaces", [])
        name = canonical_interface_name(interface, os=OS.CISCO_NXOS)
        if name in interfaces:
            raise ValueError(f"Duplicate path: {line}")
        interfaces.append(name)


def forwarding_table(rows: list[str]) -> dict[str, ForwardingRoute]:
    """Read routes and their continuation paths in one forwarding table."""
    routes: dict[str, ForwardingRoute] = {}
    current = None
    details = rf"(?: ({INTERFACE_NAME})| {MISSING})?(?: vni: ({NUMBER}))?"
    pattern = rf"(\*?)({IPV4_PREFIX}) (\S+){details}"
    continuation = rf"({IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+){details}"
    for line in wrapped(rows, pattern):
        if line in {
            "Prefix | Next-hop | Interface | Labels",
            "Prefix | Next-hop | Interface | Labels | Partial Install",
        } or re.fullmatch(r"[-+]+", line):
            continue
        if match := re.fullmatch(pattern, line):
            current = ForwardingRoute(next_hops={})
            insert(routes, match[2], current)
            if match[1]:
                current["marker"] = match[1]
            hop, interface, vni = match[3], match[4], match[5]
        elif current and (match := re.fullmatch(continuation, line)):
            hop, interface, vni = match.groups()
        else:
            raise ValueError(f"Invalid forwarding route: {line}")
        _add_path(current, hop, interface, vni, line)
    if not routes:
        raise ValueError("No IPv4 forwarding routes")
    return routes


@register(OS.CISCO_NXOS, "show forwarding ipv4 route")
class ShowForwardingIpv4RouteParser(
    BaseParser[ShowForwardingIpv4RouteResult, "ShowForwardingIpv4RouteResultWithNulls"]
):
    """Parse show forwarding ipv4 route on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowForwardingIpv4RouteResult:
        """Parse the CLI output."""
        vrfs: dict[str, ForwardingVrf] = {}
        for header, rows in blocks(lines(output), r"IPv4 routes for table (\S+)/(\S+)"):
            tables = vrfs.setdefault(header[1], {"tables": {}})["tables"]
            insert(tables, header[2], forwarding_table(rows))
        return {"vrfs": vrfs}
