"""Parse HP ProCurve 'show mac-address' output."""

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
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_mac_address import ShowMacAddressResultWithNulls


MacAddress = Annotated[str, SchemaDoc("MAC address learned on the port.")]


class MacEntry(TypedDict):
    """Forwarding port."""

    port: NotRequired[str]


class ShowMacAddressResult(TypedDict, total=False):
    """Forwarding entries with or without a VLAN column."""

    vlans: dict[VlanId, dict[MacAddress, MacEntry]]
    entries: dict[MacAddress, MacEntry]


@register(OS.HP_PROCURVE, "show mac-address")
class ShowMacAddressParser(
    BaseParser[ShowMacAddressResult, "ShowMacAddressResultWithNulls"]
):
    """Parse 'show mac-address'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressResult:
        """Read the output of 'show mac-address'."""
        rows = lines(output, cls.command, "Status and Counters - Port Address Table")
        result = ShowMacAddressResult()
        for row, cells in table(rows, "MAC Address Port VLAN", "MAC Address Port"):
            mac, name, *vlan = cells
            if not re.fullmatch(r"[\da-fA-F]{6}-[\da-fA-F]{6}", mac):
                raise ValueError(f"Invalid MAC address: {row}")
            if vlan and populated(vlan[0]):
                if not vlan[0].isdecimal():
                    raise ValueError(f"Invalid VLAN: {row}")
                entries = result.setdefault("vlans", {}).setdefault(vlan[0], {})
            else:
                entries = result.setdefault("entries", {})
            entry = MacEntry()
            if populated(name):
                entry["port"] = port(name, row)
            insert(entries, mac, entry, row)
        return result
