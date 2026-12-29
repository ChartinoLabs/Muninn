"""Parse Fortinet FortiOS 'get system arp' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    match_row,
    number,
)
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_system_arp import GetSystemArpResultWithNulls

IpAddress = Annotated[str, SchemaDoc("IP address in the ARP table.")]


class ArpEntry(TypedDict, total=False):
    """ARP age and MAC address."""

    age_minutes: int
    hardware_address: str


class GetSystemArpResult(TypedDict):
    """ARP table by interface and IP address."""

    interfaces: dict[InterfaceName, dict[IpAddress, ArpEntry]]


def _columns(header: str, row: str) -> tuple[str, str, str, str]:
    if len(row.split()) == 3:
        # The last column starts one space earlier in the captured rows.
        mac_start = header.index("Hardware")
        ip, middle, interface = row.split()
        if not re.fullmatch(IPV4_ADDRESS, ip):
            raise ValueError(f"Invalid ARP address: {row}")
        if row.index(middle, len(ip)) >= mac_start:
            return ip, "", middle, interface
        if row.rindex(interface) >= header.index("Interface") - 1:
            return ip, middle, "", interface
    match = match_row(rf"({IPV4_ADDRESS})\s+(\S+)\s+(\S+)\s+(\S+)", row)
    return match[1], match[2], match[3], match[4]


@register(OS.FORTINET_FORTIOS, "get system arp")
class GetSystemArpParser(BaseParser[GetSystemArpResult, "GetSystemArpResultWithNulls"]):
    """Parse 'get system arp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> GetSystemArpResult:
        """Read ARP entries by interface and address."""
        rows = lines(output)
        if (
            len(rows) < 2
            or rows[0].split() != "Address Age(min) Hardware Addr Interface".split()
        ):
            raise ValueError(f"Missing ARP table: {rows[:1]}")
        result = GetSystemArpResult(interfaces={})
        for row in rows[1:]:
            address, age, mac, interface = _columns(rows[0], row)
            if not populated(interface):
                raise ValueError(f"Missing ARP interface: {row}")
            entry = ArpEntry()
            if populated(age):
                entry["age_minutes"] = number(age, row)
            if populated(mac):
                if not re.fullmatch(MAC_ADDRESS_COLON, mac):
                    raise ValueError(f"Invalid hardware address: {row}")
                entry["hardware_address"] = mac
            insert(result["interfaces"].setdefault(interface, {}), address, entry, row)
        return result
