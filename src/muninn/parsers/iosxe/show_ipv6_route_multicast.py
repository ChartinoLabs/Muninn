"""Parse IOS-XE show ipv6 route multicast output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import IPV6
from muninn.parsers.iosxe._fhs import NUMBER, present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_route_multicast import (
        ShowIpv6RouteMulticastResultWithNulls,
    )

Code = Annotated[str, SchemaDoc("IPv6 routing protocol code.")]


class NextHopEntry(TypedDict):
    """Path with optional VRF qualifiers and update time."""

    type: str
    next_hop: NotRequired[str]
    next_hop_vrf: NotRequired[str]
    interface: NotRequired[str]
    interface_vrf: NotRequired[str]
    last_updated: NotRequired[str]


class RouteEntry(TypedDict):
    """Route metrics and paths in CLI order."""

    network: str
    protocol: str
    admin_distance: NotRequired[int]
    metric: NotRequired[int]
    next_hops: list[NextHopEntry]


class Table(TypedDict):
    """Routing table totals, legend, and prefixes."""

    entry_count: NotRequired[int]
    codes: dict[Code, str]
    routes: dict[Prefix, RouteEntry]


class ShowIpv6RouteMulticastResult(TypedDict):
    """Multicast or timestamped IPv6 routes grouped by VRF."""

    vrfs: dict[VrfName, Table]


def _codes(lines: Lines) -> dict[str, str]:
    codes: dict[str, str] = {}
    lines.rows.appendleft(lines.expect(r"Codes: (.+)")[1])
    while row := lines.take(r"\S+ - .+"):
        for item in row[0].split(", "):
            code, sep, value = item.partition(" - ")
            if not sep or not value:
                raise ValueError(f"Malformed route code: {row[0]}")
            add(codes, code, value, row[0])
    return codes


def _hop(lines: Lines, row: re.Match[str]) -> NextHopEntry:
    first, vrf, second = row.groups()
    hop = NextHopEntry(type="via")
    if re.fullmatch(INTERFACE_NAME, first):
        hop["interface"] = canonical_interface_name(first, os=OS.CISCO_IOSXE)
        if present(second):
            hop["type"] = second
        if vrf:
            hop["interface_vrf"] = vrf
    else:
        hop["next_hop"] = first
        if vrf:
            hop["next_hop_vrf"] = vrf
        if port := re.fullmatch(rf"({INTERFACE_NAME})(?:%([^\s,]+))?", second or ""):
            hop["interface"] = canonical_interface_name(port[1], os=OS.CISCO_IOSXE)
            if port[2]:
                hop["interface_vrf"] = port[2]
        elif present(second):
            hop["type"] = second
    if updated := lines.value(r"Last updated (.+)"):
        hop["last_updated"] = updated
    return hop


def _route(lines: Lines, row: re.Match[str]) -> RouteEntry:
    route = RouteEntry(
        protocol=row[1],
        network=row[2],
        next_hops=[],
    )
    if row[3].isdecimal():
        route["admin_distance"] = int(row[3])
    if row[4].isdecimal():
        route["metric"] = int(row[4])
    while via := lines.take(
        rf"via ({IP_ADDRESS}|{INTERFACE_NAME})(?:%([^\s,]+))?(?:,\s+([^,]+))?"
    ):
        hop = _hop(lines, via)
        if hop in route["next_hops"]:
            raise ValueError(f"Duplicate path: {via[0]}")
        route["next_hops"].append(hop)
    if not route["next_hops"]:
        raise ValueError(f"Missing next hop: {lines.next_line or row[0]}")
    return route


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 route vrf (?P<vrf>[^\s|]+) updated",
    doc_template="show ipv6 route vrf <vrf> updated",
)
@register(OS.CISCO_IOSXE, "show ipv6 route updated")
@register(OS.CISCO_IOSXE, "show ipv6 route multicast")
class ShowIpv6RouteMulticastParser(
    BaseParser[ShowIpv6RouteMulticastResult, "ShowIpv6RouteMulticastResultWithNulls"]
):
    """Parse show ipv6 route multicast."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6RouteMulticastResult:
        """Read the CLI output."""
        lines = report_lines(
            output,
            r"show ipv6 route (?:multicast|(?:vrf \S+ )?updated)",
        )
        result = ShowIpv6RouteMulticastResult(vrfs={})
        while lines.next_line:
            header = lines.expect(
                rf"IPv6 (?:Multicast )?Routing Table - (\S+) - ({NUMBER}) entries"
            )
            table = Table(codes=_codes(lines), routes={})
            if header[2].isdecimal():
                table["entry_count"] = int(header[2])
            add(result["vrfs"], header[1], table, header[0])
            while row := lines.take(rf"(\S+)\s+({IPV6}/\d+) \[({NUMBER})/({NUMBER})\]"):
                add(table["routes"], row[2], _route(lines, row), row[0])
            if table.get("entry_count") != 0 and not table["routes"]:
                raise ValueError(f"Missing routes: {lines.next_line or header[0]}")
        return result
