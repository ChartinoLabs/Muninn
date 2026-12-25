"""Parse IOS-XE show mac address-table count summary."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mac_address_table import count_lines, counts
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mac_address_table_count_summary import (
        ShowMacAddressTableCountSummaryResultWithNulls,
    )


class ShowMacAddressTableCountSummaryResult(TypedDict, total=False):
    """Summary counters and available address space."""

    total_dynamic_address_count: int
    total_static_address_count: int
    total_mac_address_in_use: int
    total_mac_address_space_available: int


_LABELS = {
    "Total Dynamic Address Count": "total_dynamic_address_count",
    "Total Static Address Count": "total_static_address_count",
    "Total Mac Address In Use": "total_mac_address_in_use",
}


@register(OS.CISCO_IOSXE, "show mac address-table count summary")
class ShowMacAddressTableCountSummaryParser(
    BaseParser[
        ShowMacAddressTableCountSummaryResult,
        "ShowMacAddressTableCountSummaryResultWithNulls",
    ]
):
    """Parse the MAC address count summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableCountSummaryResult:
        """Read the reported totals without deriving missing counts."""
        lines, space = count_lines(command_body(output, cls.command))
        result = counts(lines, _LABELS)
        if space is not None:
            result["total_mac_address_space_available"] = space
        if not result:
            raise ValueError("No MAC address counts found")
        return cast(ShowMacAddressTableCountSummaryResult, result)
