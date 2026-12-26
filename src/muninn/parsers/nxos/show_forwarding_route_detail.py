"""Parse NX-OS 'show forwarding route <prefix> detail module <module>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import interface_name
from ._routing import MISSING
from ._tables import NUMBER, blocks, fields, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_route_detail import (
        ShowForwardingRouteDetailResultWithNulls,
    )


NextHop = Annotated[str, SchemaDoc("Forwarding next-hop address.")]


class Counters(TypedDict, total=False):
    """Link-layer destination and traffic counters."""

    dmac: str
    packets: int
    bytes: int


class RepairPath(Counters):
    """Alternate next hop."""

    next_hop: str
    interface: str


class Path(Counters, total=False):
    """Forwarding object, AS numbers, and optional repair path."""

    vobj_id: int
    orig_as: str
    peer_as: str
    rnh: str
    repair_path: RepairPath


class Route(TypedDict):
    """Route update time and reported paths."""

    number_of_paths: NotRequired[int]
    update_time: NotRequired[str]
    next_hops: dict[NextHop, dict[InterfaceName, Path]]


class ShowForwardingRouteDetailResult(TypedDict):
    """Detailed forwarding routes keyed by prefix."""

    routes: dict[Prefix, Route]


_HEADER = rf"Prefix ({IPV4_PREFIX}), No of paths: ({NUMBER}), Update time: (.+)"
_OBJECT = (
    rf"Vobj id: (?P<vobj_id>{NUMBER}) orig_as: (?P<orig_as>\S+) "
    r"peer_as: (?P<peer_as>\S+) rnh: (?P<rnh>\S+)"
)
_PATH = rf"({IPV4_ADDRESS}) ({INTERFACE_NAME}) (.+)"
_COUNTERS = (
    rf"DMAC: (?P<dmac>{MAC_ADDRESS}|{MISSING})"
    rf"(?: packets: (?P<packets>{NUMBER}) bytes: (?P<bytes>{NUMBER}))?",
)


def _path(line: str, counters: Counters) -> tuple[str, str]:
    if not (match := re.fullmatch(_PATH, line)) or not fields(
        match[3], _COUNTERS, counters, {"packets", "bytes"}
    ):
        raise ValueError(f"Invalid forwarding path: {line}")
    return match[1], interface_name(match[2], line)


def _route(header: re.Match[str], rows: list[str]) -> Route:
    route = Route(next_hops={})
    if present(header[2]):
        route["number_of_paths"] = int(header[2])
    if present(header[3]):
        route["update_time"] = header[3]
    if not rows and route.get("number_of_paths") == 0:
        return route
    for obj, body in blocks(rows, _OBJECT):
        path = Path()
        fields(obj[0], (_OBJECT,), path, {"vobj_id"})
        # The primary counters and the repair path can share a line.
        primary, _, repair = " ".join(body).partition(" Repair path ")
        hop, name = _path(primary, path)
        if repair:
            counters = Counters()
            backup_hop, backup_port = _path(repair, counters)
            path["repair_path"] = RepairPath(
                next_hop=backup_hop, interface=backup_port, **counters
            )
        ports = route["next_hops"].setdefault(hop, {})
        insert(ports, name, path, primary)
    return route


@register(
    OS.CISCO_NXOS,
    rf"show forwarding route (?P<prefix>{IPV4_PREFIX}) detail module (?P<module>\d+)",
    doc_template="show forwarding route <prefix> detail module <module>",
)
class ShowForwardingRouteDetailParser(
    BaseParser[
        ShowForwardingRouteDetailResult, "ShowForwardingRouteDetailResultWithNulls"
    ]
):
    """Parse forwarding paths and optional repair paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowForwardingRouteDetailResult:
        """Read the CLI output."""
        routes: dict[str, Route] = {}
        for header, rows in blocks(lines(output), _HEADER):
            insert(routes, header[1], _route(header, rows), header[0])
        return {"routes": routes}
