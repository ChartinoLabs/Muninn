"""Parse IOS-XE show platform dhcpsnooping client stats <mac-address> output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import cli_lines, counter_value, is_placeholder, sparse_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_dhcpsnooping_client_stats import (
        ShowPlatformDhcpSnoopingClientStatsResultWithNulls,
    )


class PacketEvent(TypedDict):
    """One packet handler action in trace order."""

    timestamp: str
    destination_mac: NotRequired[str]
    destination_ip: NotRequired[str]
    vlan: NotRequired[int]
    message: str
    handler: str
    action: str


class ShowPlatformDhcpSnoopingClientStatsResult(TypedDict):
    """Packet history for the reported client."""

    client_mac: str
    packet_trace: list[PacketEvent]


_COLUMNS = "Timestamp Destination MAC Destination Ip VLAN Message Handler:Action"
_LEGEND = re.compile(r"(?:DHCPSN|DHCPD|L2FWD|FWD|<MessageType>\([BU]\)):.+")
_HEADER = re.compile(rf"Packet Trace for client MAC ({MAC_ADDRESS}):")
_EVENT = re.compile(
    r"(\d+/\d+/\d+ \d+:\d+:\d+\.\d+)\s+"
    rf"({MAC_ADDRESS}|{PLACEHOLDER})\s+({IPV4_ADDRESS}|{PLACEHOLDER})\s+"
    rf"({NUMBER})\s+(\S+)\s+([^:\s]+):(\S+)"
)


def _event(line: str) -> PacketEvent:
    match = _EVENT.fullmatch(sparse_row(line, (24, 41, 57, 62, 78)))
    if not match:
        raise ValueError(f"Invalid packet trace: {line}")
    timestamp, mac, ip, vlan, message, handler, action = match.groups()
    event = PacketEvent(
        timestamp=timestamp, message=message, handler=handler, action=action
    )
    if not is_placeholder(mac):
        event["destination_mac"] = mac
    if not is_placeholder(ip):
        event["destination_ip"] = ip
    if (number := counter_value(vlan, line)) is not None:
        event["vlan"] = number
    return event


@register(
    OS.CISCO_IOSXE,
    rf"show platform dhcpsnooping client stats (?P<mac_address>{MAC_ADDRESS})",
    doc_template="show platform dhcpsnooping client stats <mac-address>",
)
class ShowPlatformDhcpSnoopingClientStatsParser(
    BaseParser[
        ShowPlatformDhcpSnoopingClientStatsResult,
        "ShowPlatformDhcpSnoopingClientStatsResultWithNulls",
    ]
):
    """Parse show platform dhcpsnooping client stats <mac-address>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.DHCP}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformDhcpSnoopingClientStatsResult:
        """Extract the reported values."""
        client = None
        events: list[PacketEvent] = []
        for line in cli_lines(output):
            if client is None:
                if _LEGEND.fullmatch(line):
                    continue
                if not (match := _HEADER.fullmatch(line)):
                    raise ValueError(f"Expected client MAC: {line}")
                client = match[1]
            elif (
                SEPARATOR_DASH_SPACE_RE.fullmatch(line)
                or " ".join(line.split()) == _COLUMNS
            ):
                continue
            else:
                events.append(_event(line))
        if not client or not events:
            raise ValueError("Missing DHCP packet trace")
        return ShowPlatformDhcpSnoopingClientStatsResult(
            client_mac=client, packet_trace=events
        )
