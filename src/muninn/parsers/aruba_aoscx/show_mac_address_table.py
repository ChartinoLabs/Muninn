"""Parse Aruba AOS-CX 'show mac-address-table' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    field_rows,
    insert,
    interface,
    lines,
    number,
    quantity,
    split_at,
    table,
    words,
)
from muninn.patterns import MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_mac_address_table import (
        ShowMacAddressTableResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("MAC address learned on the VLAN.")]


class MacEntry(TypedDict):
    """MAC address type and forwarding port."""

    type: NotRequired[str]
    port: NotRequired[str]


class ShowMacAddressTableResult(TypedDict):
    """CLI address count and entries by VLAN and MAC address."""

    mac_age_time_seconds: NotRequired[int]
    number_of_mac_addresses: NotRequired[int]
    vlans: dict[VlanId, dict[MacAddress, MacEntry]]


_HEADER = re.compile(r"MAC Address\s+VLAN\s+Type\s+Port")


@register(OS.ARUBA_AOSCX, "show mac-address-table")
class ShowMacAddressTableParser(
    BaseParser[ShowMacAddressTableResult, "ShowMacAddressTableResultWithNulls"]
):
    """Parse 'show mac-address-table'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableResult:
        """Read the printed totals and group MAC entries by VLAN."""
        summary, rows = split_at(lines(output, cls.command), _HEADER)
        labels = {"MAC age-time": "age", "Number of MAC addresses": "count"}
        result = ShowMacAddressTableResult(vlans={})
        for key, value, row in field_rows(summary, labels):
            if key == "count":
                result["number_of_mac_addresses"] = number(value, row)
            elif (age := quantity(value, " seconds", row)) is not None:
                result["mac_age_time_seconds"] = age
        for row in table(rows, "MAC Address VLAN Type Port"):
            mac, vlan, kind, port = words(
                row, rows[0].replace("MAC Address", "MAC_Address")
            )
            if not MAC_ADDRESS_COLON_RE.fullmatch(mac) or not vlan.isdecimal():
                raise ValueError(f"Invalid MAC address row: {row}")
            entry = MacEntry()
            if populated(kind):
                entry["type"] = kind
            if populated(port):
                entry["port"] = interface(port)
            insert(result["vlans"].setdefault(vlan, {}), mac, entry, row)
        return result
