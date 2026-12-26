"""Parse IOS-XE IPv6 MRIB routes."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, absent, rows
from muninn.parsers.iosxe.show_ipv6_mfib import NextHopAddress
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, SourceAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mrib_route import ShowIpv6MribRouteResultWithNulls


class Path(TypedDict, total=False):
    """Flags for one outgoing path."""

    flags: list[str]


class Interface(Path):
    """Interface flags and any separately listed next hops."""

    next_hops: NotRequired[dict[NextHopAddress, Path]]


class Route(Path):
    """Reverse path neighbor and MRIB interfaces."""

    rpf_neighbor: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceName, Interface]]


class ShowIpv6MribRouteResult(TypedDict):
    """MRIB entries keyed by multicast group and source."""

    groups: dict[GroupAddress, dict[SourceAddress, Route]]


_ROUTE = re.compile(rf"\(({ADDRESS}), *({ADDRESS})\)(?: RPF nbr: *(.*?))? Flags: *(.*)")
_INTERFACE = re.compile(rf"({INTERFACE_NAME}) Flags: *([^:]*?)(?: *Next-hop: *(.*))?")


def _interface(route: Route, line: str, direct: set[str]) -> None:
    match = _INTERFACE.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid MRIB interface: {line}")
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    interfaces = route.setdefault("interfaces", {})
    path: Path
    if (hop := match[3]) and not absent(hop):
        if not re.fullmatch(rf"{IPV4_ADDRESS}|{ADDRESS}", hop):
            raise ValueError(f"Invalid MRIB next hop: {line}")
        hops = interfaces.setdefault(name, Interface()).setdefault("next_hops", {})
        if hop in hops:
            raise ValueError(f"Duplicate MRIB next hop: {line}")
        path = hops[hop] = Path()
    elif name in direct:
        raise ValueError(f"Duplicate MRIB interface: {line}")
    else:
        direct.add(name)
        path = interfaces.setdefault(name, Interface())
    if not absent(match[2]):
        path["flags"] = match[2].split()


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mrib vrf (?P<vrf>[^\s|]+) route"
    rf"(?: (?P<group>{ADDRESS})(?: (?P<source>{ADDRESS}))?)?",
    doc_template="show ipv6 mrib vrf <vrf> route [<group> [<source>]]",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mrib route (?P<group>{ADDRESS})(?: (?P<source>{ADDRESS}))?",
    doc_template="show ipv6 mrib route <group> [<source>]",
)
@register(OS.CISCO_IOSXE, "show ipv6 mrib route")
class ShowIpv6MribRouteParser(
    BaseParser[ShowIpv6MribRouteResult, "ShowIpv6MribRouteResultWithNulls"]
):
    """Parse show ipv6 mrib route."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MribRouteResult:
        """Keep the flags on each next hop when interfaces repeat."""
        groups: dict[str, dict[str, Route]] = {}
        route = None
        direct: set[str] = set()
        for line in rows(output):
            if match := _ROUTE.fullmatch(line):
                source, group, neighbor, flags = match.groups()
                sources = groups.setdefault(group, {})
                if source in sources:
                    raise ValueError(f"Duplicate MRIB route: {line}")
                route = sources[source] = Route()
                direct.clear()
                if neighbor and not absent(neighbor):
                    route["rpf_neighbor"] = neighbor
                if not absent(flags):
                    route["flags"] = flags.split()
            elif route is not None:
                _interface(route, line, direct)
            else:
                raise ValueError(f"Expected MRIB route: {line}")
        return {"groups": groups}
