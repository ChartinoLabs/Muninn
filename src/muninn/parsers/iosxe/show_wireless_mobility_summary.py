"""Parse show wireless mobility summary on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import add, read_fields
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.parsers.iosxe._wireless import WORDS, aligned_row, fields, heading, table
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_mobility_summary import (
        ShowWirelessMobilitySummaryResultWithNulls,
    )


ControllerIp = Annotated[str, SchemaDoc("Mobility controller IP address.")]


class Controller(TypedDict, total=False):
    """Mobility domain member."""

    public_ip: str
    mac_address: str
    group_name: str
    multicast_ipv4: str
    multicast_ipv6: str
    status: str
    pmtu: int


class ShowWirelessMobilitySummaryResult(TypedDict, total=False):
    """Management settings and controllers in the mobility domain."""

    wireless_management_vlan: int
    wireless_management_ip_address: str
    wireless_management_ipv6_address: str
    mobility_control_message_dscp_value: int
    mobility_keepalive_interval: int
    mobility_keepalive_count: int
    mobility_group_name: str
    mobility_multicast_ipv4_address: str
    mobility_multicast_ipv6_address: str
    mobility_mac_address: str
    mobility_domain_identifier: str
    controllers: dict[ControllerIp, Controller]


_CONTROLLERS = "Controllers configured in the Mobility Domain:"
_KEEPALIVE = rf"Mobility Keepalive Interval/Count:\s*({NUMBER})/({NUMBER})"
_LABELS = {
    "Wireless Management VLAN": "wireless_management_vlan",
    "Wireless Management IP Address": "wireless_management_ip_address",
    "Wireless Management IPv6 Address": "wireless_management_ipv6_address",
    "Mobility Control Message DSCP Value": "mobility_control_message_dscp_value",
    "Interval": "mobility_keepalive_interval",
    "Count": "mobility_keepalive_count",
    "Mobility Group Name": "mobility_group_name",
    "Mobility Multicast Ipv4 address": "mobility_multicast_ipv4_address",
    "Mobility Multicast Ipv6 address": "mobility_multicast_ipv6_address",
    "Mobility MAC Address": "mobility_mac_address",
    "Mobility Domain Identifier": "mobility_domain_identifier",
}
_NUMBERS = {
    "wireless_management_vlan",
    "mobility_control_message_dscp_value",
    "mobility_keepalive_interval",
    "mobility_keepalive_count",
}
_ROW = (
    rf"({IP_ADDRESS})\s+(?P<public_ip>{IP_ADDRESS}|{MISSING})\s+"
    rf"(?P<mac_address>{MAC_ADDRESS}|{MISSING})\s+(?P<group_name>.+?)\s+"
    rf"(?P<multicast_ipv4>{IPV4_ADDRESS}|{MISSING})\s+"
    rf"(?P<multicast_ipv6>{IP_ADDRESS}|{MISSING})\s+"
    rf"(?P<status>.+?)\s+(?P<pmtu>{NUMBER})"
)


@register(OS.CISCO_IOSXE, "show wireless mobility summary")
class ShowWirelessMobilitySummaryParser(
    BaseParser[
        ShowWirelessMobilitySummaryResult, "ShowWirelessMobilitySummaryResultWithNulls"
    ]
):
    """Parse show wireless mobility summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessMobilitySummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        lines.expect("Mobility Summary")
        settings = []
        while lines.next_line and lines.next_line != _CONTROLLERS:
            if row := lines.take(_KEEPALIVE):
                settings.extend((f"Interval: {row[1]}", f"Count: {row[2]}"))
            else:
                settings.append(lines.rows.popleft())
        result = cast(
            ShowWirelessMobilitySummaryResult,
            read_fields(settings, _LABELS, _NUMBERS, strict=True),
        )
        if lines.take(_CONTROLLERS):
            columns = lines.next_line
            header = heading(
                lines,
                "IP Public Ip MAC Address Group Name Multicast IPv4 "
                "Multicast IPv6 Status PMTU",
            )
            result["controllers"] = {}
            for line in table(lines, header):
                row = aligned_row(
                    _ROW,
                    line,
                    columns,
                    "Public",
                    "MAC",
                    "Group",
                    "Multicast IPv4",
                    "Multicast IPv6",
                    "Status",
                    "PMTU",
                    token_pattern=WORDS,
                )
                add(
                    result["controllers"],
                    row[1],
                    cast(Controller, fields(row, "pmtu")),
                    line,
                )
        if not result:
            raise ValueError("Missing mobility settings")
        return result
