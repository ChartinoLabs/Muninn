"""Parse 'ip arp print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier
from ._print_table import address_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_arp_print import IpArpPrintResultWithNulls


class ArpEntry(TypedDict):
    """Hardware address and reachability information for one host."""

    flags: NotRequired[list[str]]
    mac_address: NotRequired[str]
    interface: NotRequired[str]
    published: NotRequired[bool]
    status: NotRequired[str]


class IpArpPrintResult(TypedDict):
    """ARP entries by address, grouped by VRF when printed."""

    entries: NotRequired[dict[NeighborAddress, ArpEntry]]
    vrfs: NotRequired[dict[VrfName, dict[NeighborAddress, ArpEntry]]]


@register(OS.MIKROTIK_ROUTEROS, "ip arp print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip arp print terse")
@register(OS.MIKROTIK_ROUTEROS, "ip arp print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip arp print")
class IpArpPrintParser(BaseParser[IpArpPrintResult, "IpArpPrintResultWithNulls"]):
    """Read ARP entries by address, grouped by VRF when printed."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> IpArpPrintResult:
        """Parse 'ip arp print' output."""
        result = IpArpPrintResult()
        heading = "# ADDRESS MAC-ADDRESS INTERFACE"
        for line, fields in address_rows(output, heading, heading + " STATUS"):
            address = identifier(fields, "address", line)
            if not IPV4_ADDRESS_RE.fullmatch(address):
                raise ValueError(f"Invalid ARP address: {line}")
            vrf = fields.pop("vrf", None)
            if populated(vrf):
                entries = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                entries = result.setdefault("entries", {})
            add(entries, address, entry(ArpEntry, fields, line), line)
        if not result:
            raise ValueError("No ARP entries found")
        return result
