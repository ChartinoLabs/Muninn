"""Parse Alcatel-Lucent AOS 'show mac-address-table' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    cells,
    columns,
    flag_meaning,
    insert,
    lines,
    mac_legend,
    number,
    port,
    reported,
    table,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_mac_address_table import (
        ShowMacAddressTableResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("MAC address in the forwarding table.")]
VlanOrServiceId = Annotated[str, SchemaDoc("VLAN or service ID.")]


class MacEntry(TypedDict, total=False):
    """Forwarding entry with the meaning of any legend marker."""

    domain: str
    type: str
    protocol: str
    operation: str
    flag: str


class ShowMacAddressTableResult(TypedDict):
    """Forwarding entries by VLAN or service ID, MAC address, and interface."""

    entries: dict[VlanOrServiceId, dict[MacAddress, dict[InterfaceName, MacEntry]]]
    total_valid_mac_addresses: NotRequired[int]


_VLAN = "Vlan Mac Address Type Protocol Operation Interface"
_DOMAIN = "Domain Vlan/SrvcId[ISId/vnId] Mac Address Type Operation Interface"
_ID = (
    "ID = ISID/Vnid/vplsid Domain Vlan/SrvcId[:ID] Mac Address Type Operation Interface"
)
_TOTAL = re.compile(r"Total number of Valid MAC addresses above\s*=\s*(.+)")
_ADDRESS = re.compile(rf"([*&#])?(\d+(?::\d+)?) ([*&#])?({MAC_ADDRESS_COLON})")


def _entry(
    row: str, heading: str, flags: dict[str, str], cuts: list[int]
) -> tuple[str, str, str, MacEntry]:
    # Attach a spaced marker to its identifier without moving later columns.
    aligned = re.sub(r"([*&#])(\s+)", r"\2\1", row)
    parts = columns(aligned, cuts)
    if len(parts) != 6:
        raise ValueError(f"Invalid MAC entry: {row}")
    if heading == _VLAN:
        vlan, address, *values, name = parts
        fields = cells(row, ("type", "protocol", "operation"), values)
    else:
        domain, vlan, address, kind, operation, name = parts
        fields = cells(row, ("domain", "type", "operation"), [domain, kind, operation])
    match = _ADDRESS.fullmatch(f"{vlan} {address}")
    if not match or (heading != _ID and ":" in vlan):
        raise ValueError(f"Invalid MAC entry: {row}")
    first, index, second, mac = match.groups()
    entry = cast(MacEntry, fields)
    if first and second:
        raise ValueError(f"Multiple MAC flags: {row}")
    if marker := first or second:
        entry["flag"] = flag_meaning(flags, marker, row)
    return index, mac, port(name, row), entry


@register(OS.ALCATEL_AOS, "show mac-address-table")
class ShowMacAddressTableParser(
    BaseParser[ShowMacAddressTableResult, "ShowMacAddressTableResultWithNulls"]
):
    """Parse 'show mac-address-table'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableResult:
        """Parse the output of 'show mac-address-table'."""
        flags, rows = mac_legend(lines(output, cls.command, aligned=True))
        result = ShowMacAddressTableResult(entries={})
        for index, row in enumerate(rows):
            if total := _TOTAL.fullmatch(row.strip()):
                if index != len(rows) - 1:
                    raise ValueError(
                        f"Unexpected row after MAC total: {rows[index + 1]}"
                    )
                if reported(total[1]):
                    result["total_valid_mac_addresses"] = number(total[1], row)
                rows.pop()
                break
        heading, cuts, data = table(rows, _VLAN, _DOMAIN, _ID)
        for row in data:
            index, mac, name, entry = _entry(row, heading, flags, cuts)
            ports = result["entries"].setdefault(index, {}).setdefault(mac, {})
            insert(ports, name, entry, row)
        return result
