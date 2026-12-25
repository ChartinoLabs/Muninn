"""Parse IOS-XE 'show ipv6 rip database' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, add, interface, lines, present
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_rip_database import (
        ShowIpv6RipDatabaseResultWithNulls,
    )


class NextHop(TypedDict):
    """Expiration of a RIP path through a neighbor."""

    expires_in_seconds: NotRequired[str | int]


class RipRoute(TypedDict):
    """Local RIB entry with per-interface neighbors."""

    metric: NotRequired[int]
    status: NotRequired[str]
    next_hops: NotRequired[dict[InterfaceName, dict[NeighborAddress, NextHop]]]


class RipDatabase(TypedDict):
    """RIP routes in one VRF."""

    routes: dict[Prefix, RipRoute]


class ShowIpv6RipDatabaseResult(TypedDict):
    """Local IPv6 RIP databases."""

    vrfs: dict[VrfName, RipDatabase]


_PREFIX = re.compile(rf"([\da-fA-F:]+/\d+), metric ({NUMBER})(?:, (.+))?")
_PATH = re.compile(
    rf"({INTERFACE_NAME})/([\da-fA-F]*:[\da-fA-F:]+)(?:, expires in (\S+) secs)?"
)


def _add_path(route: RipRoute, line: str) -> None:
    match = _PATH.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid RIP path: {line}")
    name, neighbor, expires = match.groups()
    hop = NextHop()
    if expires and present(expires):
        hop["expires_in_seconds"] = int(expires) if expires.isdecimal() else expires
    peers = route.setdefault("next_hops", {}).setdefault(interface(name), {})
    add(peers, neighbor, hop, line)


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 rip vrf (?P<vrf>[^\s|]+) database",
    doc_template="show ipv6 rip vrf <vrf> database",
)
@register(OS.CISCO_IOSXE, "show ipv6 rip database")
class ShowIpv6RipDatabaseParser(
    BaseParser[ShowIpv6RipDatabaseResult, "ShowIpv6RipDatabaseResultWithNulls"]
):
    """Parse 'show ipv6 rip database' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6RipDatabaseResult:
        """Scope each link-local next hop to the printed interface."""
        vrfs: dict[str, RipDatabase] = {}
        database = route = None
        for line in lines(output):
            if match := re.fullmatch(r'RIP VRF "([^"]+)", local RIB', line):
                database = RipDatabase(routes={})
                add(vrfs, match[1], database, line)
                route = None
            elif database is not None and (match := _PREFIX.fullmatch(line)):
                route = RipRoute()
                if present(match[2]):
                    route["metric"] = int(match[2])
                if match[3] and present(match[3]):
                    route["status"] = match[3]
                add(database["routes"], match[1], route, line)
            elif route is not None:
                _add_path(route, line)
            else:
                raise ValueError(f"Invalid RIP database entry: {line}")
        if not vrfs or any(not db["routes"] for db in vrfs.values()):
            raise ValueError("No RIP routes")
        return {"vrfs": vrfs}
