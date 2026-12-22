"""Parse ``show ip route`` on Cisco SD-WAN controllers (Viptela OS)."""

from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import EMPTY, tables
from muninn.registry import register
from muninn.tags import ParserTag


class Route(TypedDict):
    """One route to a prefix."""

    protocol: str
    protocol_sub_type: NotRequired[str]
    interface: NotRequired[str]
    next_hop: NotRequired[str]
    next_hop_vpn: NotRequired[str]
    tloc_ip: NotRequired[str]
    color: NotRequired[str]
    encap: NotRequired[str]
    status: list[str]


class ShowIpRouteResult(TypedDict):
    """Routes by VPN, then prefix, then route number (1, 2, ... in table order)."""

    vpns: dict[str, dict[str, dict[str, Route]]]


_OPTIONAL = (
    "protocol_sub_type",
    "interface",
    "next_hop",
    "next_hop_vpn",
    "tloc_ip",
    "color",
    "encap",
)


@register(OS.CISCO_VIPTELA, r"show ip route vpn (?P<vpn>\d+)")
@register(OS.CISCO_VIPTELA, "show ip route")
class ShowIpRouteParser(BaseParser[ShowIpRouteResult]):
    """Read every route: protocol, interface, next hop, TLOC and status flags.

    Also registered for ``show ip route vpn <vpn>``, which prints the same
    table for one VPN.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteResult:
        """Read the 11-column table; ``-`` means the column does not apply."""
        vpns: dict[str, dict[str, dict[str, Route]]] = {}
        for header, rows in tables(output):
            if "PREFIX" not in header or "PROTOCOL" not in header:
                continue
            for row in rows:
                if len(row) != 11:
                    continue
                route = Route(protocol=row[2], status=row[10].split(","))
                for name, value in zip(_OPTIONAL, row[3:10], strict=True):
                    if value not in EMPTY:
                        route[name] = value  # type: ignore[literal-required]
                routes = vpns.setdefault(row[0], {}).setdefault(row[1], {})
                routes[str(len(routes) + 1)] = route
        if not vpns:
            raise ValueError("No routes in the output")
        return ShowIpRouteResult(vpns=vpns)
