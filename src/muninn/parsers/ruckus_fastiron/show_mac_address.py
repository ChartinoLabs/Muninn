"""Parse Ruckus FastIron 'show mac-address' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    columns,
    insert,
    lines,
    port,
    take,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_mac_address import (
        ShowMacAddressResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("MAC address in the VLAN.")]


class MacEntry(TypedDict):
    """Port, age, and type as reported in the forwarding table."""

    port: NotRequired[str]
    age: NotRequired[int | str]
    type: NotRequired[str]


class ShowMacAddressResult(TypedDict):
    """Forwarding entries by VLAN and MAC address."""

    total_active_entries: int
    vlans: dict[VlanId, dict[MacAddress, MacEntry]]


def _entry(row: str, heading: str) -> tuple[str, str, MacEntry]:
    values = row.split()
    if "Age" in heading:
        if (
            len(values) == 4
            and values[3].isdecimal()
            and len(row) <= heading.index("Type")
        ):
            values.append("")
        mac, name, age, vlan, kind = (
            values
            if len(values) == 5
            else columns(row, heading.replace("MAC Address", "MAC-Address"))
        )
    else:
        mac, name, kind, vlan = values if len(values) == 4 else columns(row, heading)
        age = None
    if not re.fullmatch(MAC_ADDRESS, mac) or not vlan.isdecimal():
        raise ValueError(f"Invalid MAC entry: {row}")
    entry = MacEntry()
    if populated(name):
        entry["port"] = port(name, row)
    if populated(age):
        entry["age"] = int(age) if age.isdecimal() else age
    if populated(kind):
        entry["type"] = kind
    return vlan, mac, entry


@register(OS.RUCKUS_FASTIRON, "show mac-address")
class ShowMacAddressParser(
    BaseParser[ShowMacAddressResult, "ShowMacAddressResultWithNulls"]
):
    """Parse 'show mac-address'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressResult:
        """Parse the output of 'show mac-address'."""
        rows = lines(output, cls.command)
        total = take(rows, r"Total active entries from all ports = (\d+)")
        header = take(
            rows,
            r"MAC Address\s+Port\s+Age\s+VLAN\s+Type|MAC-Address\s+Port\s+Type\s+VLAN",
        )
        vlans: dict[str, dict[str, MacEntry]] = {}
        for row in rows:
            if row == header[0]:
                continue
            vlan, mac, entry = _entry(row, header[0])
            insert(vlans.setdefault(vlan, {}), mac, entry, row)
        if not vlans:
            raise ValueError("Missing MAC entries")
        return {"total_active_entries": int(total[1]), "vlans": vlans}
