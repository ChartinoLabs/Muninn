"""Parse show wireless interface summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import aligned_row, fields, heading
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_interface_summary import (
        ShowWirelessInterfaceSummaryResultWithNulls,
    )


class WirelessInterface(TypedDict, total=False):
    """Wireless interface addressing."""

    interface_type: str
    vlan_id: int
    ip_address: str
    ip_netmask: str
    nat_ip_address: str
    mac_address: str
    ipv6_addresses: list[str]


class ShowWirelessInterfaceSummaryResult(TypedDict):
    """Wireless interfaces by canonical name."""

    interfaces: dict[InterfaceName, WirelessInterface]


_COLUMNS = "Interface Name Interface Type VLAN ID IP Address IP Netmask "
_NAT = _COLUMNS + "NAT-IP Address MAC Address"
_PLAIN = _COLUMNS + "MAC Address"
_PREFIX = (
    rf"({INTERFACE_NAME})\s+(?P<interface_type>{CELL})\s+(?P<vlan_id>{NUMBER})\s+"
    rf"(?P<ip_address>{IPV4_ADDRESS}|{MISSING})\s+"
    rf"(?P<ip_netmask>{IPV4_ADDRESS}|{MISSING})\s+"
)
_NAT_IP = rf"(?P<nat_ip_address>{IPV4_ADDRESS}|{MISSING})\s+"
_MAC = rf"(?P<mac_address>{MAC_ADDRESS}|{MISSING})"


@register(OS.CISCO_IOSXE, "show wireless interface summary")
class ShowWirelessInterfaceSummaryParser(
    BaseParser[
        ShowWirelessInterfaceSummaryResult,
        "ShowWirelessInterfaceSummaryResultWithNulls",
    ]
):
    """Parse show wireless interface summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowWirelessInterfaceSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        lines.take("Wireless Interface Summary")
        columns = lines.next_line
        header = heading(lines, _NAT, _PLAIN)
        pattern = _PREFIX + (_NAT_IP if header == _NAT else "") + _MAC
        interfaces: dict[str, WirelessInterface] = {}
        while lines.next_line:
            row = lines.client(pattern) or aligned_row(
                pattern,
                lines.rows.popleft(),
                columns,
                "Interface Type",
                "VLAN",
                "IP Address",
                "IP Netmask",
                *(("NAT-IP",) if header == _NAT else ()),
                "MAC Address",
            )
            entry = cast(WirelessInterface, fields(row, "vlan_id"))
            while address := lines.take(r"[\da-fA-F]*:[\da-fA-F:]+/\d+"):
                entry.setdefault("ipv6_addresses", []).append(address[0])
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            add(interfaces, name, entry, row[0])
        if not interfaces:
            raise ValueError("Missing wireless interfaces")
        return ShowWirelessInterfaceSummaryResult(interfaces=interfaces)
