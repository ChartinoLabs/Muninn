"""Parse IOS-XR show rip [vrf <vrf>] database."""

import re
from ipaddress import IPv6Network
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    IPV4_PREFIX_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, Prefix
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rip_database import ResultWithNulls


class Hop(TypedDict):
    """A learned RIP route."""

    metric: int
    next_hop: str
    uptime: str


class Route(TypedDict, total=False):
    """Summary, connected, redistributed or learned route."""

    auto_summary: bool
    connected: dict[InterfaceName, int]
    redistributed_metric: int
    distance: int
    via: dict[NeighborAddress, dict[InterfaceName, Hop]]
    other_paths: list[str]
    flags: str


class Result(TypedDict):
    """Database keyed by network."""

    routes: dict[Prefix, Route]


def _prefix(line: str) -> bool:
    if IPV4_PREFIX_RE.match(line):
        return True
    if re.match(r"[\da-fA-F]*:[\da-fA-F:.]+/", line):
        IPv6Network(line.split()[0], strict=False)
        return True
    return False


def _path(route: Route, line: str) -> None:
    if m := re.fullmatch(r"\[(\d+)\]\s+directly connected, (\S+)", line):
        route.setdefault("connected", {})[
            canonical_interface_name(m[2], os=OS.CISCO_IOSXR)
        ] = int(m[1])
    elif m := re.fullmatch(r"\[(\d+)\] distance: (\d+)\s+redistributed", line):
        route.update(redistributed_metric=int(m[1]), distance=int(m[2]))
    elif m := re.fullmatch(
        r"\[(\d+)\] via (\S+), next hop (\S+), Uptime: (\S+), (\S+)", line
    ):
        links = route.setdefault("via", {}).setdefault(m[2], {})
        name = canonical_interface_name(m[5], os=OS.CISCO_IOSXR)
        if name in links:
            raise ValueError(line)
        links[name] = Hop(
            metric=int(m[1]),
            next_hop=m[3],
            uptime=m[4],
        )
    elif re.fullmatch(r"\[\d+\]\s+(?!\s|via\b|directly connected\b|distance:).+", line):
        route.setdefault("other_paths", []).append(line)
    else:
        raise ValueError(line)


@register(
    OS.CISCO_IOSXR,
    r"show rip(?: vrf (?P<vrf>\S+))? database",
    doc_template="show rip [vrf <vrf>] database",
)
class ShowRipDatabaseParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rip [vrf <vrf>] database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        routes: dict[str, Route] = {}
        current = None
        for line in map(str.strip, output.splitlines()):
            if _prefix(line):
                prefix, *flags = line.split()
                current = routes.setdefault(prefix, {})
                if ":" not in prefix and not IPV4_PREFIX_RE.fullmatch(prefix):
                    raise ValueError(line)
                if flags == ["auto-summary"]:
                    current["auto_summary"] = True
                elif flags:
                    current["flags"] = " ".join(flags)
            elif re.match(r"\[\d+", line):
                if current is None:
                    raise ValueError(line)
                _path(current, line)
        if (
            not routes and "Routes held in RIP's topology database:" not in output
        ) or not all(routes.values()):
            raise ValueError("Missing RIP database or route data")
        return {"routes": routes}
