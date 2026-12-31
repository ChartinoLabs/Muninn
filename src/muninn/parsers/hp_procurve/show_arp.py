"""Parse HP ProCurve 'show arp' output."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import insert, lines, port, table
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_arp import ShowArpResultWithNulls


MacAddress = Annotated[str, SchemaDoc("MAC address of the ARP binding.")]


class ArpEntry(TypedDict):
    """ARP type and optional port."""

    type: str
    port: NotRequired[str]


class ShowArpResult(TypedDict):
    """ARP entries by IP address and MAC address."""

    entries: dict[NeighborAddress, dict[MacAddress, ArpEntry]]


@register(OS.HP_PROCURVE, "show arp")
class ShowArpParser(BaseParser[ShowArpResult, "ShowArpResultWithNulls"]):
    """Parse 'show arp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpResult:
        """Read the output of 'show arp'."""
        rows = lines(output, cls.command, "IP ARP table")
        result = ShowArpResult(entries={})
        for row, cells in table(rows, "IP Address MAC Address Type Port"):
            address, mac, kind, name = cells
            if (
                not IPV4_ADDRESS_RE.fullmatch(address)
                or not re.fullmatch(r"[\da-fA-F]{6}-[\da-fA-F]{6}", mac)
                or not populated(kind)
            ):
                raise ValueError(f"Invalid ARP entry: {row}")
            entry = ArpEntry(type=kind)
            if populated(name):
                entry["port"] = port(name, row)
            insert(result["entries"].setdefault(address, {}), mac, entry, row)
        return result
