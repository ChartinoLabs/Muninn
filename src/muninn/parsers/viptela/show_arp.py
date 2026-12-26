"""Parse the Viptela ARP table."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._sdwan import insert, read_cells, read_row
from muninn.parsers.iosxe._sdwan_tables import table
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_ip_route import VpnId

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_arp import ShowArpResultWithNulls


class ArpEntry(TypedDict):
    """Address resolution and timers for a neighbor."""

    mac_address: NotRequired[str]
    state: str
    idle_timer: NotRequired[str]
    uptime: NotRequired[str]


class ShowArpResult(TypedDict):
    """ARP entries by VPN, interface, and IP address."""

    vpns: dict[VpnId, dict[InterfaceName, dict[NeighborAddress, ArpEntry]]]


_FIELDS = {
    "mac_address": "token",
    "state": "token",
    "idle_timer": "token",
    "uptime": "token",
}


@register(OS.CISCO_VIPTELA, "show arp")
class ShowArpParser(BaseParser[ShowArpResult, "ShowArpResultWithNulls"]):
    """Read both single-line and wrapped ARP headings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpResult:
        """Group ARP entries by the printed identifiers."""
        header, rows = table(output, "VPN (?:IF )?NAME IP MAC STATE IDLE TIMER UPTIME")
        header = header.replace("IF NAME", "NAME")
        result = ShowArpResult(vpns={})
        while rows:
            rows[0] = rows[0].strip()
            row = read_row(rows, rf"(\d+)\s+(\S+)\s+({IPV4_ADDRESS})\s+(?P<cells>.+)")
            name = canonical_interface_name(row[2], os=OS.CISCO_VIPTELA)
            entries = result["vpns"].setdefault(row[1], {}).setdefault(name, {})
            fields = read_cells(row, header.strip(), _FIELDS)
            if "state" not in fields:
                raise ValueError(f"Missing ARP state: {row[0]}")
            insert(entries, row[3], cast(ArpEntry, fields), row[0])
        return result
