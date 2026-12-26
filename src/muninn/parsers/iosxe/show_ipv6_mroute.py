"""Parse IOS-XE IPv6 multicast routing tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import (
    ADDRESS,
    add_fields,
    fields,
    rows,
)
from muninn.parsers.iosxe._multicast import CELL
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mroute import ShowIpv6MrouteResultWithNulls

SourceAddress = Annotated[
    str, SchemaDoc("IPv6 multicast source address or '*' for any source.")
]
NextHopAddress = Annotated[str, SchemaDoc("IPv6 next-hop address.")]


class NextHop(TypedDict, total=False):
    """Forwarding state and timers for one outgoing next hop."""

    state: str
    uptime: str
    expires: str


class OutgoingInterface(TypedDict, total=False):
    """Forwarding state on an interface or its individual next hops."""

    state: str
    uptime: str
    expires: str
    next_hops: dict[NextHopAddress, NextHop]


class SourceEntry(TypedDict, total=False):
    """Route timers, incoming path, and outgoing interface lists."""

    uptime: str
    expires: str
    rp: str
    oif_count: int
    flags: str
    incoming_interface: str
    mdt_group: str
    mdt_timer: str
    rpf_neighbor: str
    outgoing_interfaces: dict[InterfaceName, OutgoingInterface]
    immediate_outgoing_interfaces: dict[InterfaceName, OutgoingInterface]
    inherited_outgoing_interfaces: dict[InterfaceName, OutgoingInterface]


class GroupEntry(TypedDict):
    """Routes for a multicast group."""

    sources: dict[SourceAddress, SourceEntry]


class ShowIpv6MrouteResult(TypedDict):
    """IPv6 multicast routes by group and source."""

    groups: dict[GroupAddress, GroupEntry]


_TIMERS = r"(?P<uptime>(?i:N/A)|[^/ ]*)/(?P<expires>\S*)"
_ROUTE = re.compile(
    rf"\((\*|{ADDRESS}), ({ADDRESS})\), {_TIMERS}"
    r"(?:, RP (?P<rp>\S+))?"
    rf"(?:, OIF count: (?P<oif_count>{CELL}))?, flags: *(?P<flags>\S*)"
)
_INCOMING = (
    re.compile(
        r"Incoming interface: *(?P<incoming_interface>\S*)"
        rf"(?: MDT: (?P<mdt_group>{IPV4_ADDRESS})/(?P<mdt_timer>\S+))?"
    ),
    re.compile(r"RPF nbr: *(?P<rpf_neighbor>\S+)"),
)
_LISTS = {
    "Outgoing interface list:": "outgoing_interfaces",
    "Immediate Outgoing interface list:": "immediate_outgoing_interfaces",
    "Inherited Outgoing interface list:": "inherited_outgoing_interfaces",
}
_OUTGOING = re.compile(
    rf"({INTERFACE_NAME}), (?:NH ({ADDRESS}), )?(?P<state>[^,]+), {_TIMERS}"
)


def _outgoing(interfaces: dict[str, OutgoingInterface], line: str) -> None:
    match = _OUTGOING.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid outgoing interface: {line}")
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    if hop := match[2]:
        hops = interfaces.setdefault(name, OutgoingInterface()).setdefault(
            "next_hops", {}
        )
        if hop in hops:
            raise ValueError(f"Duplicate outgoing next hop: {line}")
        hops[hop] = cast(NextHop, fields(match))
    elif name in interfaces and interfaces[name].keys() != {"next_hops"}:
        raise ValueError(f"Duplicate outgoing interface: {line}")
    else:
        interfaces.setdefault(name, OutgoingInterface()).update(
            cast(OutgoingInterface, fields(match))
        )


def _route(groups: dict[str, GroupEntry], block: list[str]) -> None:
    match = _ROUTE.fullmatch(block[0])
    if not match:
        raise ValueError(f"Invalid IPv6 multicast route: {block[0]}")
    sources = groups.setdefault(match[2], GroupEntry(sources={}))["sources"]
    if match[1] in sources:
        raise ValueError(f"Duplicate IPv6 multicast route: {block[0]}")
    entry = fields(match, "oif_count")
    interfaces = None
    for line in block[1:]:
        if key := _LISTS.get(line):
            if key in entry:
                raise ValueError(f"Duplicate outgoing interface list: {line}")
            interfaces = {}
            entry[key] = interfaces
        elif interfaces is not None:
            _outgoing(interfaces, line)
        else:
            add_fields(entry, line, _INCOMING)
    sources[match[1]] = cast(SourceEntry, entry)


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mroute vrf (?P<vrf>[^\s|]+) summary",
    doc_template="show ipv6 mroute vrf <vrf> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mroute vrf (?P<vrf>[^\s|]+)"
    rf"(?: (?P<source>{ADDRESS}) (?P<group>{ADDRESS}))?",
    doc_template="show ipv6 mroute vrf <vrf> [<source> <group>]",
)
@register(OS.CISCO_IOSXE, "show ipv6 mroute")
class ShowIpv6MrouteParser(
    BaseParser[ShowIpv6MrouteResult, "ShowIpv6MrouteResultWithNulls"]
):
    """Parse show ipv6 mroute."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MrouteResult:
        """Parse all route blocks below the flags and interface legend."""
        groups: dict[str, GroupEntry] = {}
        lines = iter(rows(output, "Multicast Routing Table"))
        for line in lines:
            if re.fullmatch(r"Interface state: *Interface, State", line):
                break
            if not re.fullmatch(r"(?:Flags: *)?\S - .+|Timers: *Uptime/Expires", line):
                raise ValueError(f"Unexpected multicast legend row: {line}")
        else:
            raise ValueError("Missing multicast interface legend")
        block: list[str] = []
        for line in lines:
            if line.startswith("(") and block:
                _route(groups, block)
                block = []
            block.append(line)
        if not block:
            raise ValueError("No IPv6 multicast routes found")
        _route(groups, block)
        return {"groups": groups}
