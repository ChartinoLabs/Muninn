"""Parse IOS-XE 'show ip static route' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, add, interface, lines, present
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_static_route import ShowIpStaticRouteResultWithNulls


class StaticPath(TypedDict):
    """One path in the static local RIB."""

    code: str
    admin_distance: NotRequired[int]
    metric: NotRequired[int]
    outgoing_interface: NotRequired[str]
    next_hop: NotRequired[str]
    status: NotRequired[str]


class StaticTable(TypedDict):
    """Paths by prefix, including paths without a next-hop address."""

    routes: dict[Prefix, list[StaticPath]]


class ShowIpStaticRouteResult(TypedDict):
    """Static local RIB by VRF."""

    vrfs: dict[VrfName, StaticTable]


_PATH = re.compile(
    rf"(\S+)\s+(?:({IPV4_PREFIX})\s+)?\[({NUMBER})/({NUMBER})\] via "
    rf"(?:({INTERFACE_NAME})\s+)?(?:({IPV4_ADDRESS})\s+)?\[(\S+)\]"
)


def _path(match: re.Match[str]) -> StaticPath:
    code, _, distance, metric, name, address, status = match.groups()
    if not name and not address:
        raise ValueError(f"Missing static next hop: {match[0]}")
    path = StaticPath(code=code)
    if present(distance):
        path["admin_distance"] = int(distance)
    if present(metric):
        path["metric"] = int(metric)
    if present(status):
        path["status"] = status
    if name:
        path["outgoing_interface"] = interface(name)
    if address:
        path["next_hop"] = address
    return path


@register(
    OS.CISCO_IOSXE,
    r"show ip static route vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip static route vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ip static route")
class ShowIpStaticRouteParser(
    BaseParser[ShowIpStaticRouteResult, "ShowIpStaticRouteResultWithNulls"]
):
    """Parse 'show ip static route' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpStaticRouteResult:
        """Use the last destination for rows with a blank prefix column."""
        vrfs: dict[str, StaticTable] = {}
        table = prefix = None
        for line in lines(output):
            if match := re.fullmatch(r"Static local RIB for (\S+)", line):
                table = StaticTable(routes={})
                add(vrfs, match[1], table, line)
                prefix = None
            elif re.match(r"Codes(?: in \[\])?: \S+ - ", line):
                table = None
            elif table is None and re.match(r"\S+ - ", line):
                continue
            elif table is not None and (match := _PATH.fullmatch(line)):
                prefix = match[2] or prefix
                if not prefix:
                    raise ValueError(f"Missing static prefix: {line}")
                paths = table["routes"].setdefault(prefix, [])
                path = _path(match)
                if path in paths:
                    raise ValueError(f"Duplicate static path: {line}")
                paths.append(path)
            else:
                raise ValueError(f"Invalid static route: {line}")
        if not vrfs or any(not table["routes"] for table in vrfs.values()):
            raise ValueError("No static routes")
        return {"vrfs": vrfs}
