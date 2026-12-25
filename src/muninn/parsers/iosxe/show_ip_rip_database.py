"""Parse IOS-XE 'show ip rip database' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, interface, lines, present
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_rip_database import ShowIpRipDatabaseResultWithNulls


class NextHop(TypedDict):
    """One path advertised for a RIP route."""

    metric: NotRequired[int]
    next_hop: str
    from_address: NotRequired[str]
    age: NotRequired[str]
    outgoing_interface: NotRequired[str]


class RipRoute(TypedDict):
    """A prefix may have both a summary and a route."""

    types: NotRequired[list[str]]
    outgoing_interface: NotRequired[str]
    next_hops: NotRequired[list[NextHop]]


class ShowIpRipDatabaseResult(TypedDict):
    """RIP database by IPv4 prefix."""

    routes: dict[Prefix, RipRoute]


_PREFIX = re.compile(rf"({IPV4_PREFIX})(?:\s+([^,]+?)(?:,\s+({INTERFACE_NAME}))?)?")
_PATH = re.compile(
    rf"\[({NUMBER})\] via ({IPV4_ADDRESS}),"
    rf"(?: from ({IPV4_ADDRESS}),| ([^,\s]+),(?: ({INTERFACE_NAME}))?)?"
)


def _path(line: str) -> NextHop:
    match = _PATH.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid RIP path: {line}")
    hop = NextHop(next_hop=match[2])
    if present(match[1]):
        hop["metric"] = int(match[1])
    if match[3]:
        hop["from_address"] = match[3]
    if match[4] and present(match[4]):
        hop["age"] = match[4]
    if match[5]:
        hop["outgoing_interface"] = interface(match[5])
    return hop


@register(
    OS.CISCO_IOSXE,
    r"show ip rip database vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip rip database vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ip rip database")
class ShowIpRipDatabaseParser(
    BaseParser[ShowIpRipDatabaseResult, "ShowIpRipDatabaseResultWithNulls"]
):
    """Parse 'show ip rip database' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRipDatabaseResult:
        """Retain all advertised paths, including identical via lines."""
        routes: dict[str, RipRoute] = {}
        seen: set[tuple[str, str | None]] = set()
        route = None
        for line in lines(output):
            if match := _PREFIX.fullmatch(line):
                prefix, kind, name = match.groups()
                if (prefix, kind) in seen:
                    raise ValueError(f"Duplicate RIP route: {line}")
                seen.add((prefix, kind))
                route = routes.setdefault(prefix, {})
                if kind and present(kind):
                    route.setdefault("types", []).append(kind)
                if name:
                    if "outgoing_interface" in route:
                        raise ValueError(f"Duplicate RIP interface: {line}")
                    route["outgoing_interface"] = interface(name)
            elif route is not None:
                route.setdefault("next_hops", []).append(_path(line))
            else:
                raise ValueError(f"Invalid RIP entry: {line}")
        if not routes:
            raise ValueError("No RIP routes")
        return {"routes": routes}
