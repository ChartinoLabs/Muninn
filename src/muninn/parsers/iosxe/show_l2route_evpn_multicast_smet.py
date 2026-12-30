"""Parse IOS-XE 'show l2route evpn multicast smet' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, interface, present, wrapped_rows
from muninn.parsers.iosxe._l2route import TOPOLOGY, EthernetTag, route_cells, table
from muninn.parsers.iosxe.show_l2vpn_evpn_multicast import Membership, Origin
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import Evi, GroupAddress, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_multicast_smet import (
        ShowL2routeEvpnMulticastSmetResultWithNulls,
    )


class ShowL2routeEvpnMulticastSmetResult(TypedDict):
    """SMET routes by EVI, Ethernet tag, group, origin, and source."""

    evis: dict[
        Evi,
        dict[
            EthernetTag,
            dict[GroupAddress, dict[Origin, dict[SourceAddress, Membership]]],
        ],
    ]


def _row(line: str, starts: list[int]) -> tuple[str, str, str, str, str, Membership]:
    try:
        evi, tag, origin, group, mode, value = route_cells(line, starts)
        if not evi.isdecimal() or not tag.isdecimal():
            raise ValueError
        ip_address(group)
        if INTERFACE_NAME_RE.fullmatch(origin):
            origin = interface(origin)
        else:
            ip_address(origin)
        match = re.fullmatch(r"\(([^)]+)\)(\S+)", value)
        if not match:
            raise ValueError
        if match[1] != "*":
            ip_address(match[1])
        entry = Membership()
        if present(mode):
            entry["filter"] = mode
        if present(match[2]):
            entry["version"] = match[2]
    except ValueError as exc:
        raise ValueError(f"Invalid SMET route: {line}") from exc
    return evi, tag, group, origin, match[1], entry


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn multicast smet {TOPOLOGY}"
    r"(?: group (?P<group>[a-f0-9:.]+)"
    r"(?: (?P<locality>local|remote)"
    rf"| local interface (?P<interface>{INTERFACE_ARGUMENT})"
    r"(?: service-instance (?P<service_instance>\d+))?"
    r"| remote originator (?P<originator>[a-f0-9:.]+))?)?",
    doc_template=(
        "show l2route evpn multicast smet topology <topology> [group <group>"
        " [<locality> | local interface <interface> [service-instance"
        " <service-instance>] | remote originator <originator>]]"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn multicast smet")
class ShowL2routeEvpnMulticastSmetParser(
    BaseParser[
        ShowL2routeEvpnMulticastSmetResult,
        "ShowL2routeEvpnMulticastSmetResultWithNulls",
    ]
):
    """Parse selective multicast Ethernet tag routes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnMulticastSmetResult:
        """Read selective multicast Ethernet tag routes."""
        result = ShowL2routeEvpnMulticastSmetResult(evis={})
        rows = table(output, "EVI ETAG Origin Group Filter Source(s)", cls.command)
        for line, starts in wrapped_rows(rows, 3, 4):
            evi, tag, group, origin, source, entry = _row(line, starts)
            origins = (
                result["evis"]
                .setdefault(evi, {})
                .setdefault(tag, {})
                .setdefault(group, {})
            )
            add(origins.setdefault(origin, {}), source, entry, line)
        return result
