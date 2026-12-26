"""Parse Junos 'show arp' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    insert,
    interface_name,
    match_row,
    output_lines,
    table_rows,
)
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_arp import ShowArpResultWithNulls


ArpAddress = Annotated[str, SchemaDoc("IPv4 address in the ARP table.")]


class ArpEntry(TypedDict):
    """Neighbor with its resolved name and logical interface."""

    mac_address: str
    name: NotRequired[str]
    interface: str
    flags: NotRequired[str]


class ShowArpResult(TypedDict):
    """ARP entries by address and the printed total."""

    arp_entries: dict[ArpAddress, ArpEntry]
    total_entries: NotRequired[int]


_ROW = re.compile(
    rf"({MAC_ADDRESS_COLON})\s+({IPV4_ADDRESS})\s+(\S+)(?:\s+(\S+))?(?:\s+(\S+))?"
)


def _rows(lines: list[str], width: int) -> list[str]:
    """Join a wrapped name to the following interface and flags."""
    rows: list[str] = []
    for line in lines:
        if rows and len(line.split()) <= 2 and not line.startswith("Total entries:"):
            previous = _ROW.fullmatch(rows[-1])
            if previous and previous[4] is None and len(previous[3]) >= width:
                rows[-1] += " " + line
                continue
        rows.append(line)
    return rows


@register(OS.JUNIPER_JUNOS, "show arp")
class ShowArpParser(BaseParser[ShowArpResult, "ShowArpResultWithNulls"]):
    """Parse the ARP table with name resolution."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpResult:
        """Read neighbors and the optional total."""
        lines = output_lines(output, cls.command)
        result = ShowArpResult(arp_entries={})
        rows = table_rows(lines, "MAC Address Address Name Interface Flags")
        width = lines[0].index("Interface") - lines[0].index("Name")
        for line in _rows(rows, width):
            if "total_entries" in result:
                raise ValueError(f"Unexpected row after ARP total: {line}")
            if total := re.fullmatch(rf"Total entries:\s*({NUMBER})", line):
                if populated(total[1]):
                    result["total_entries"] = int(total[1])
                continue
            row = match_row(_ROW, line)
            mac, address, name, interface, flags = row.groups()
            if row.start(3) - row.end(2) >= width and flags is None:
                name, interface, flags = None, name, interface
            if not populated(interface):
                raise ValueError(f"Missing ARP interface: {line}")
            entry = ArpEntry(
                mac_address=mac.lower(),
                interface=interface_name(interface),
            )
            if populated(name):
                entry["name"] = name
            if populated(flags):
                entry["flags"] = flags
            insert(result["arp_entries"], address, entry, line)
        if not result["arp_entries"] and result.get("total_entries") != 0:
            raise ValueError("Missing ARP entries")
        return result
