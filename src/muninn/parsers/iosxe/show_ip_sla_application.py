"""Parse IOS-XE show ip sla application output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_sla_application import (
        ShowIpSlaApplicationResultWithNulls,
    )


class ShowIpSlaApplicationResult(TypedDict):
    """IP SLA capabilities, limits, and entry counts."""

    version: str
    supported_operation_types: list[str]
    supported_features: list[str]
    low_memory_water_mark: NotRequired[int]
    estimated_system_max_entries: NotRequired[int]
    estimated_configurable_operations: NotRequired[int]
    entries_configured: NotRequired[int]
    active_entries: NotRequired[int]
    pending_entries: NotRequired[int]
    inactive_entries: NotRequired[int]
    last_change: NotRequired[str]


_COUNTS = {
    "IP SLAs low memory water mark": "low_memory_water_mark",
    "Estimated system max number of entries": "estimated_system_max_entries",
    "Estimated number of configurable operations": "estimated_configurable_operations",
    "Number of Entries configured": "entries_configured",
    "Number of active Entries": "active_entries",
    "Number of pending Entries": "pending_entries",
    "Number of inactive Entries": "inactive_entries",
}


def _items(lines: Lines) -> list[str]:
    items = []
    while row := lines.take(r"[^:]+"):
        items.extend(value.strip() for value in row[0].split(",") if value.strip())
    return items


@register(OS.CISCO_IOSXE, "show ip sla application")
class ShowIpSlaApplicationParser(
    BaseParser[ShowIpSlaApplicationResult, "ShowIpSlaApplicationResultWithNulls"]
):
    """Read IP SLA application capabilities and counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.TRACKING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpSlaApplicationResult:
        """Parse show ip sla application output."""
        rows = cli_lines(output, aligned=True)
        for row in rows:
            if (
                ":" not in row
                and not row[0].isspace()
                and row != "IP Service Level Agreements"
            ):
                raise ValueError(f"Unexpected IP SLA row: {row}")
        lines = Lines("\n".join(rows))
        lines.expect("IP Service Level Agreements")
        version = lines.expect(r"Version: (.+)")
        lines.expect("Supported Operation Types:")
        operations = _items(lines)
        lines.expect("Supported Features:")
        result = ShowIpSlaApplicationResult(
            version=version[1],
            supported_operation_types=operations,
            supported_features=_items(lines),
        )
        for label, key in _COUNTS.items():
            if (value := lines.number(label + r"\s*:\s*(.+)")) is not None:
                cast(dict, result)[key] = value
        if timestamp := lines.value(r"Time of last change in whole IP SLAs: (.+)"):
            result["last_change"] = timestamp
        lines.finish()
        return result
