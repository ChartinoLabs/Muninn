"""Parse IOS-XE show mac address-table count vlan <vlan>."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mac_address_table import count_lines, counts
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mac_address_table_count_vlan import (
        ShowMacAddressTableCountVlanResultWithNulls,
    )


class VlanMacCount(TypedDict, total=False):
    """Per-VLAN MAC address counts."""

    dynamic_address_count: int
    static_address_count: int
    total_mac_addresses: int


class ShowMacAddressTableCountVlanResult(TypedDict):
    """Counts by VLAN and optional available address space."""

    vlans: dict[VlanId, VlanMacCount]
    total_mac_address_space_available: NotRequired[int]


_LABELS = {
    "Dynamic Address Count": "dynamic_address_count",
    "Static Address Count": "static_address_count",
    "Total Mac Addresses": "total_mac_addresses",
}


@register(
    OS.CISCO_IOSXE,
    r"show mac address-table count vlan (?P<vlan>\d+)",
    doc_template="show mac address-table count vlan <vlan>",
)
class ShowMacAddressTableCountVlanParser(
    BaseParser[
        ShowMacAddressTableCountVlanResult,
        "ShowMacAddressTableCountVlanResultWithNulls",
    ]
):
    """Parse MAC counts by VLAN."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableCountVlanResult:
        """Keep counters in their printed VLAN scope."""
        entries: dict[str, list[str]] = {}
        current = None
        lines, space = count_lines(
            command_body(output, r"show mac address-table count vlan \d+")
        )
        for line in lines:
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if match := re.fullmatch(r"Mac Entries for Vlan (\d+):", line):
                if match[1] in entries:
                    raise ValueError(f"Duplicate VLAN: {line}")
                current = entries[match[1]] = []
            elif current is not None:
                current.append(line)
            else:
                raise ValueError(f"Unexpected MAC count row: {line}")
        if not entries or not all(entries.values()):
            raise ValueError("Missing VLAN MAC address counts")
        result = ShowMacAddressTableCountVlanResult(
            vlans={
                vlan: cast(VlanMacCount, counts(rows, _LABELS))
                for vlan, rows in entries.items()
            }
        )
        if space is not None:
            result["total_mac_address_space_available"] = space
        return result
