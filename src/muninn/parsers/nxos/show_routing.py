"""Parse 'show routing' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

from ._routing import MISSING, insert, interface_name, row_fields
from ._tables import NUMBER, blocks, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_routing import ShowRoutingResultWithNulls


class NextHop(TypedDict, total=False):
    """Forwarding path, protocol attributes, and optional overlay."""

    best: bool
    best_mcast: bool
    next_hop: str
    next_hop_vrf: str
    interface: str
    preference: int
    metric: int
    uptime: str
    protocol: str
    process: str
    route_type: str
    tag: int
    modifier: str
    segid: int
    tunnelid: str
    encap: str


class Route(TypedDict, total=False):
    """Unicast and multicast path counts and printed paths."""

    ubest: int
    mbest: int
    ubest_mbest_suffix: str
    attached: bool
    next_hops: list[NextHop]


class VrfRoutes(TypedDict):
    """Routes within a named VRF."""

    routes: dict[Prefix, Route]


class ShowRoutingResult(TypedDict):
    """Routing tables by VRF."""

    vrfs: dict[VrfName, VrfRoutes]


_VRF = r'(?:IP Route|IPv6 Routing) Table for VRF "([^"]+)"'
_PREFIX = (
    rf"({IPV4_PREFIX}|[a-fA-F\d:]+/\d+), "
    rf"ubest/mbest: (?P<ubest>{NUMBER})/(?P<mbest>{NUMBER})"
    r"(?: (?P<ubest_mbest_suffix>time))?(?:, (?P<attached>attached))?"
)
_LEGEND = {
    "'%<string>' in via output denotes VRF <string>",
    "'*' denotes best ucast next-hop",
    "'**' denotes best mcast next-hop",
    "'[x/y]' denotes [preference/metric]",
}
_HOP = re.compile(
    r"(\*{1,2})?via (?:vrf (?P<vrf>[^, ]+)|(?P<next_hop>[^,% ]+)"
    r"(?:%(?P<next_hop_vrf>[^, ]+))?)"
    rf"(?:, (?P<interface>{INTERFACE_NAME}|{MISSING}))?, "
    rf"\[(?P<preference>{NUMBER})/(?P<metric>{NUMBER})\], (?P<uptime>[^, ]+), "
    r"(?P<protocol>[^, ]+)"
    rf"(?:, (?P<route_type>[^, ]+))?(?:, tag (?P<tag>{MISSING}|\S+))?"
    r"(?: \((?P<modifier>[^)]+)\))?"
    r"(?:, segid:? (?P<segid>\S+) tunnelid: (?P<tunnelid>\S+) encap: (?P<encap>\S+))?"
)


def _path(row: str) -> NextHop:
    match = _HOP.fullmatch(row)
    if not match:
        raise ValueError(f"Invalid routing path: {row}")
    data = row_fields(
        match,
        interface=interface_name,
        preference=int,
        metric=int,
        tag=int,
        segid=int,
    )
    if "vrf" in data:
        data["next_hop_vrf"] = data.pop("vrf")
    path = cast(NextHop, data)
    if match[1] == "**":
        path["best_mcast"] = True
    elif match[1]:
        path["best"] = True
    if "next_hop" in path and INTERFACE_NAME_RE.fullmatch(path["next_hop"]):
        path["next_hop"] = interface_name(path["next_hop"])
    protocol, sep, process = path.get("protocol", "").partition("-")
    if sep and process:
        path["protocol"] = protocol
        path["process"] = process
    return path


def _routes(rows: list[str]) -> dict[str, Route]:
    routes: dict[str, Route] = {}
    while rows and rows[0] in _LEGEND:
        rows.pop(0)
    if not rows:
        return routes
    for header, body in blocks(rows, _PREFIX):
        entry = cast(Route, row_fields(header, ubest=int, mbest=int, attached=bool))
        for row in body:
            path = _path(row)
            paths = entry.setdefault("next_hops", [])
            if path in paths:
                raise ValueError(f"Duplicate routing path: {row}")
            paths.append(path)
        insert(routes, header[1], entry, header[0])
    return routes


@register(
    OS.CISCO_NXOS,
    rf"show routing(?: (?P<address>(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:.]+)"
    r"(?:/\d+)?))? vrf (?P<vrf>[^\s|]+)",
    doc_template="show routing [<address>] vrf <vrf>",
)
@register(
    OS.CISCO_NXOS,
    r"show routing(?: (?P<protocol>[^\s|]+))?",
    doc_template="show routing [<protocol>]",
)
class ShowRoutingParser(BaseParser[ShowRoutingResult, "ShowRoutingResultWithNulls"]):
    """Parse 'show routing' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRoutingResult:
        """Parse the CLI output."""
        rows = list(lines(output))
        vrfs: dict[str, VrfRoutes] = {}
        for header, body in blocks(rows, _VRF):
            insert(vrfs, header[1], {"routes": _routes(body)}, header[0])
        return {"vrfs": vrfs}
