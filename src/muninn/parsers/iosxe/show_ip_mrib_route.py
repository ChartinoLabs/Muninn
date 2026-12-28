"""Parse IOS-XE show ip mrib route."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, unset
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.parsers.iosxe.show_ip_mfib import GroupRange, SourceAddress
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mrib_route import ShowIpMribRouteResultWithNulls


class Interface(TypedDict, total=False):
    """MRIB interface flags, encapsulation, and next-hop address pair."""

    flags: list[str]
    detail: str
    next_hop: list[str]


class Route(TypedDict, total=False):
    """Source and group state in the multicast routing information base."""

    rpf_neighbor: str
    flags: list[str]
    interfaces: dict[InterfaceName, Interface]


Groups = dict[GroupRange, dict[SourceAddress, Route]]


class ShowIpMribRouteResult(TypedDict):
    """Routes by multicast group and source."""

    groups: Groups


_ROUTE = re.compile(
    rf"\((\*|{IPV4_ADDRESS}),\s*({IPV4_ADDRESS}(?:/\d+)?)\)"
    r"(?: RPF nbr: (\S+))? Flags: *(.*)"
)
_INTERFACE = re.compile(
    rf"({INTERFACE_NAME}) Flags:([\w /-]*?)"
    r"(?:\s+(\S+ Encap/Decap))?"
    rf"(?:\s+Next-hop: \(({IPV4_ADDRESS}),\s*({IPV4_ADDRESS})\))?"
)


def _route(groups: Groups, line: str) -> Route:
    match = _ROUTE.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid MRIB route: {line}")
    source, group, neighbor, flags = match.groups()
    sources = groups.setdefault(group, {})
    if source in sources:
        raise ValueError(f"Duplicate MRIB route: {line}")
    route = sources[source] = Route()
    if neighbor and not unset(neighbor):
        route["rpf_neighbor"] = neighbor
    if not unset(flags.strip()):
        route["flags"] = flags.split()
    return route


def _interface(route: Route, line: str) -> None:
    match = _INTERFACE.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid MRIB interface: {line}")
    name, flags, detail, first, second = match.groups()
    interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    interfaces = route.setdefault("interfaces", {})
    if interface in interfaces:
        raise ValueError(f"Duplicate MRIB interface: {line}")
    entry = interfaces[interface] = Interface()
    if not unset(flags.strip()):
        entry["flags"] = flags.split()
    if detail:
        entry["detail"] = detail
    if first:
        entry["next_hop"] = [first, second]


@register(
    OS.CISCO_IOSXE,
    rf"show ip mrib vrf (?P<vrf>{VRF_ARGUMENT}) route",
    doc_template="show ip mrib vrf <vrf> route",
)
@register(OS.CISCO_IOSXE, "show ip mrib route")
class ShowIpMribRouteParser(
    BaseParser[ShowIpMribRouteResult, "ShowIpMribRouteResultWithNulls"]
):
    """Parse show ip mrib route."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMribRouteResult:
        """Attach interfaces to the preceding source and group."""
        groups: Groups = {}
        route = None
        for line in content_lines(output):
            if line.startswith("("):
                route = _route(groups, line)
            elif route is not None:
                _interface(route, line)
            else:
                raise ValueError(f"Expected MRIB route: {line}")
        if not groups:
            raise ValueError("No MRIB routes found")
        return {"groups": groups}
