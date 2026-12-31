"""Parse ArubaOS 'show arp' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._arubaos_fields import insert, interface, lines, table
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_arp import ShowArpResultWithNulls


class ArpEntry(TypedDict, total=False):
    """Protocol, hardware address, and age of a binding."""

    protocol: str
    hardware_address: str
    age_minutes: int | str


class ShowArpResult(TypedDict):
    """Printed ARP total and bindings by address and interface."""

    total_entries: NotRequired[int]
    entries: dict[NeighborAddress, dict[InterfaceName, ArpEntry]]


_COLUMNS = ["Protocol", "IP Address", "Hardware Address", "Interface", "Age (min)"]
_ROW = re.compile(
    rf"\s*(\S+)\s+({IPV4_ADDRESS})\s+(not set|\S+)\s+(\S+)(?:\s+(not set|\S+))?"
)


def _add_row(result: ShowArpResult, row: str, age_start: int) -> None:
    match = _ROW.fullmatch(row)
    if not match or (match[5] is None and match.start(4) >= age_start):
        raise ValueError(f"Invalid ARP row: {row}")
    protocol, address, mac, name, age = match.groups()
    entry = ArpEntry()
    if populated(protocol):
        entry["protocol"] = protocol
    if populated(mac):
        if not MAC_ADDRESS_COLON_RE.fullmatch(mac) and not mac.isalpha():
            raise ValueError(f"Invalid hardware address: {row}")
        entry["hardware_address"] = mac
    if populated(age):
        entry["age_minutes"] = int(age) if age.isdecimal() else age
    insert(result["entries"].setdefault(address, {}), interface(name), entry, row)


@register(OS.ARUBA_ARUBAOS, "show arp")
class ShowArpParser(BaseParser[ShowArpResult, "ShowArpResultWithNulls"]):
    """Parse 'show arp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpResult:
        """Read the total independently of the number of printed rows."""
        rows = lines(output, cls.command)
        if rows and rows[0].startswith("Codes: "):
            rows.pop(0)
        result = ShowArpResult(entries={})
        if rows and (match := re.fullmatch(r"Total ARP entries:\s+(.+)", rows[0])):
            if populated(match[1]):
                if not match[1].isdecimal():
                    raise ValueError(f"Invalid ARP total: {rows[0]}")
                result["total_entries"] = int(match[1])
            rows.pop(0)
        columns, data = table(rows, "IPV4 ARP Table")
        if columns != _COLUMNS:
            raise ValueError(f"Unexpected ARP columns: {rows[2]}")
        for row in data:
            _add_row(result, row, rows[2].index("Age (min)"))
        return result
