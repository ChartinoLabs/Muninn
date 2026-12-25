"""Parser for 'show nat64 routes' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    FLAG,
    IPV6_PREFIX,
    MISSING,
    continuation,
    flags,
    insert,
    match_row,
    missing,
    prefix_flags,
    table_lines,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_routes import ShowNat64RoutesResultWithNulls


VrfId = Annotated[str, SchemaDoc("VRF identifier in the route table.")]


class Route(TypedDict):
    """NAT64 route and corresponding IPv6 prefix."""

    adjacency_address: NotRequired[str]
    enabled: NotRequired[bool | str]
    output_interface: NotRequired[str]
    global_prefix: NotRequired[bool | str]
    ipv6_prefix: NotRequired[str]


class ShowNat64RoutesResult(TypedDict):
    """Routes by VRF and IPv4 prefix."""

    vrfs: dict[VrfId, dict[Prefix, Route]]


_ROUTE = re.compile(
    rf"({IPV4_PREFIX})\s+(?:({IPV4_ADDRESS}|{MISSING})\s+)?({FLAG})\s+(\S+)"
    rf"(?:\s+({INTERFACE_NAME}|{MISSING}))?"
)
_PREFIX = re.compile(rf"({FLAG})(?:\s+({IPV6_PREFIX}|{MISSING}))?")


@register(OS.CISCO_IOSXE, "show nat64 routes")
class ShowNat64RoutesParser(
    BaseParser[ShowNat64RoutesResult, "ShowNat64RoutesResultWithNulls"]
):
    """Parse 'show nat64 routes' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowNat64RoutesResult:
        """Pair each IPv4 route with its IPv6 prefix in the printed VRF."""
        lines = table_lines(
            output,
            "IPv4 Prefix Adj. Address Enabled VRF Output IF",
            "Global IPv6 Prefix",
            wrap_before=rf"{INTERFACE_NAME}[ \t]*(?:\r?\n|$)",
        )
        vrfs: dict[str, dict[str, Route]] = {}
        for line in lines:
            prefix, adjacency, enabled, vrf, interface = match_row(
                _ROUTE, line
            ).groups()
            row = continuation(lines, line, _PREFIX)
            global_flag, ipv6 = row.groups()
            route = Route(
                **flags(enabled=enabled), **prefix_flags(row, global_prefix=global_flag)
            )
            if not missing(adjacency):
                route["adjacency_address"] = adjacency
            if not missing(interface):
                route["output_interface"] = canonical_interface_name(
                    interface, os=OS.CISCO_IOSXE
                )
            if not missing(ipv6):
                route["ipv6_prefix"] = ipv6
            insert(vrfs.setdefault(vrf, {}), prefix, route, line)
        if not vrfs:
            raise ValueError("No NAT64 routes found")
        return ShowNat64RoutesResult(vrfs=vrfs)
