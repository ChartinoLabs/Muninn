"""Parse HP Comware 'display arp' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import (
    cells,
    columns,
    insert,
    lines,
    port,
    table,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_arp import DisplayArpResultWithNulls


MacAddress = Annotated[str, SchemaDoc("MAC address of the binding.")]


class ArpEntry(TypedDict, total=False):
    """ARP binding columns."""

    vlan: int
    interface: str
    aging: int | str
    type: str


class DisplayArpResult(TypedDict):
    """ARP bindings by IP and MAC address."""

    entries: dict[NeighborAddress, dict[MacAddress, ArpEntry]]


_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+([\da-fA-F]{{4}}(?:-[\da-fA-F]{{4}}){{2}})"
    r"\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)"
)


@register(OS.HP_COMWARE, "display arp")
class DisplayArpParser(BaseParser[DisplayArpResult, "DisplayArpResultWithNulls"]):
    """Parse 'display arp'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> DisplayArpResult:
        """Parse the output of 'display arp'."""
        rows = lines(output)
        if rows[0].startswith("Type:"):
            rows.pop(0)
        entries: dict[str, dict[str, ArpEntry]] = {}
        for row in table(rows, "IP address MAC address VLAN Interface Aging Type"):
            match = _ROW.fullmatch(row)
            if match:
                address, mac, vlan, name, age, kind = match.groups()
            else:
                starts = [
                    rows[0].index(label)
                    for label in ("IP", "MAC", "VLAN", "Interface", "Aging", "Type")
                ]
                address, mac, vlan, name, age, kind = columns(row, starts)
                if not re.fullmatch(IPV4_ADDRESS, address) or not re.fullmatch(
                    r"[\da-fA-F]{4}(?:-[\da-fA-F]{4}){2}", mac
                ):
                    raise ValueError(f"Invalid ARP row: {row}")
            entry = cast(
                ArpEntry, cells(row, ("vlan", "type"), (vlan, kind), numbers=("vlan",))
            )
            if populated(name):
                entry["interface"] = port(name, row)
            if populated(age):
                entry["aging"] = int(age) if age.isdecimal() else age
            insert(entries.setdefault(address, {}), mac, entry, row)
        return {"entries": entries}
