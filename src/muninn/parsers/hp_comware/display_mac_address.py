"""Parse HP Comware 'display mac-address' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import (
    columns,
    insert,
    lines,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_mac_address import (
        DisplayMacAddressResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("MAC address in the VLAN.")]


class MacEntry(TypedDict, total=False):
    """Forwarding state and aging information."""

    state: str
    port_index: str
    aging_time_seconds: int | str


class DisplayMacAddressResult(TypedDict):
    """MAC entries by VLAN and MAC address."""

    vlans: dict[VlanId, dict[MacAddress, MacEntry]]


_ROW = re.compile(
    r"([\da-fA-F]{4}(?:-[\da-fA-F]{4}){2})\s+(\d+)\s+(.+?)\s+(\S+)\s+(\S+)"
)


@register(OS.HP_COMWARE, "display mac-address")
class DisplayMacAddressParser(
    BaseParser[DisplayMacAddressResult, "DisplayMacAddressResultWithNulls"]
):
    """Parse 'display mac-address'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayMacAddressResult:
        """Parse the output of 'display mac-address'."""
        vlans: dict[str, dict[str, MacEntry]] = {}
        rows = lines(output)
        data = table(rows, "MAC ADDR VLAN ID STATE PORT INDEX AGING TIME(s)")
        starts = [
            rows[0].index(label) for label in ("MAC", "VLAN", "STATE", "PORT", "AGING")
        ]
        for row in data:
            mac, vlan, state, name, age = columns(row, starts)
            if (
                not re.fullmatch(r"[\da-fA-F]{4}(?:-[\da-fA-F]{4}){2}", mac)
                or not vlan.isdecimal()
                or " " in name
            ):
                match = _ROW.fullmatch(row)
                if not match:
                    raise ValueError(f"Invalid MAC row: {row}")
                mac, vlan, state, name, age = match.groups()
            entry = MacEntry()
            if populated(state):
                entry["state"] = state
            if populated(name):
                entry["port_index"] = port(name, row)
            if populated(age):
                entry["aging_time_seconds"] = int(age) if age.isdecimal() else age
            insert(vlans.setdefault(vlan, {}), mac, entry, row)
        return {"vlans": vlans}
