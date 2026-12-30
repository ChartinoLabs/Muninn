"""Parse IOS-XE 'show l2route evpn multicast route' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._evpn import add, lines, present, wrapped_rows
from muninn.parsers.iosxe._fields import CpuLoad, cpu_load
from muninn.parsers.iosxe._l2route import TOPOLOGY, EthernetTag, next_hop, table
from muninn.registry import register
from muninn.schema import Evi, GroupAddress, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_multicast_route import (
        ShowL2routeEvpnMulticastRouteResultWithNulls,
    )


class MulticastRoute(TypedDict):
    """Displayed next hops and the optional truncation marker."""

    next_hops: NotRequired[list[str]]
    more_next_hops: NotRequired[bool]


class ShowL2routeEvpnMulticastRouteResult(TypedDict):
    """Multicast routes by EVI, Ethernet tag, group, and source."""

    cpu_load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    evis: dict[
        Evi, dict[EthernetTag, dict[GroupAddress, dict[SourceAddress, MulticastRoute]]]
    ]


def _header(output: str, result: ShowL2routeEvpnMulticastRouteResult) -> str:
    rows = list(
        lines(
            command_body(output, r"sh(?:ow)? l2route evpn multicast route.*"),
            aligned=True,
        )
    )
    if rows and rows[0].startswith("Load for "):
        load = cpu_load(rows[0].removeprefix("Load for "))
        if not load:
            raise ValueError(f"Invalid load header: {rows[:2]}")
        result["cpu_load"] = load
        rows.pop(0)
    if rows and rows[0].startswith("Time source is "):
        result["time_source"] = rows.pop(0).removeprefix("Time source is ")
    return "\n".join(rows)


def _route(line: str) -> tuple[str, str, str, str, MulticastRoute]:
    try:
        evi, tag, group, source, *tail = line.split(maxsplit=4)
        if not evi.isdecimal() or not tag.isdecimal():
            raise ValueError
        ip_address(group)
        if source != "*":
            ip_address(source)
        entry = MulticastRoute()
        if not tail:
            return evi, tag, group, source, entry
        hops = re.split(r",\s*", tail[0])
        if hops[-1] == "(& more)":
            entry["more_next_hops"] = True
            hops.pop()
        if "" in hops:
            raise ValueError
        if values := [next_hop(h) for h in hops if present(h)]:
            entry["next_hops"] = values
    except ValueError as exc:
        raise ValueError(f"Invalid multicast route: {line}") from exc
    return evi, tag, group, source, entry


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn multicast route {TOPOLOGY}"
    r"(?: group (?P<group>[a-f0-9:.]+)(?: source (?P<source>[a-f0-9:.*]+))?)?",
    doc_template=(
        "show l2route evpn multicast route topology <topology>"
        " [group <group> [source <source>]]"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn multicast route")
class ShowL2routeEvpnMulticastRouteParser(
    BaseParser[
        ShowL2routeEvpnMulticastRouteResult,
        "ShowL2routeEvpnMulticastRouteResultWithNulls",
    ]
):
    """Parse multicast forwarding routes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnMulticastRouteResult:
        """Read multicast forwarding routes."""
        result = ShowL2routeEvpnMulticastRouteResult(evis={})
        rows = table(
            _header(output, result), "EVI ETAG Group Source Next-hop(s)", cls.command
        )
        for line, _ in wrapped_rows(rows, 3, 4):
            evi, tag, group, source, entry = _route(line)
            sources = (
                result["evis"]
                .setdefault(evi, {})
                .setdefault(tag, {})
                .setdefault(group, {})
            )
            add(sources, source, entry, line)
        return result
