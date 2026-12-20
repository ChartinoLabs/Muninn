"""Parse IOS-XE show ip dhcp snooping database output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_snooping_database import (
        ShowIpDhcpSnoopingDatabaseResultWithNulls,
    )


class ShowIpDhcpSnoopingDatabaseResult(TypedDict, total=False):
    """Database agent state and operation counts."""

    write_delay_timer_seconds: int
    abort_timer_seconds: int
    agent_running: str
    delay_timer_expiry: str
    abort_timer_expiry: str
    last_failed_reason: str
    total_attempts: int
    startup_failures: int
    successful_transfers: int
    failed_transfers: int
    successful_reads: int
    failed_reads: int
    successful_writes: int
    failed_writes: int
    media_failures: int


_PAIRS = {
    "Total Attempts": "Startup Failures",
    "Successful Transfers": "Failed Transfers",
    "Successful Reads": "Failed Reads",
    "Successful Writes": "Failed Writes",
}


def _field(label: str) -> str:
    return label.lower().replace(" ", "_")


@register(OS.CISCO_IOSXE, r"show ip dhcp snooping database")
class ShowIpDhcpSnoopingDatabaseParser(
    BaseParser[
        ShowIpDhcpSnoopingDatabaseResult, "ShowIpDhcpSnoopingDatabaseResultWithNulls"
    ]
):
    """Parse show ip dhcp snooping database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingDatabaseResult:
        """Extract show ip dhcp snooping database data."""
        result: dict[str, str | int] = {}
        for raw in output.splitlines():
            label, sep, value = raw.partition(":")
            label = label.strip()
            value = value.strip()
            if not sep or not value or value.lower() in {"none", "n/a", "-"}:
                continue
            if label in {"Write delay Timer", "Abort Timer"}:
                amount, unit = value.split()
                if unit != "seconds":
                    raise ValueError(f"Invalid timer unit: {raw}")
                result[_field(label) + "_seconds"] = int(amount)
            elif label in {
                "Agent Running",
                "Delay Timer Expiry",
                "Abort Timer Expiry",
                "Last Failed Reason",
            }:
                result[_field(label)] = value
            elif label in _PAIRS:
                first, second = re.split(rf"\s+{_PAIRS[label]}\s*:\s*", value)
                result[_field(label)] = int(first)
                result[_field(_PAIRS[label])] = int(second)
            elif label == "Media Failures":
                result["media_failures"] = int(value)
        if not result:
            raise ValueError("Missing snooping database statistics")
        return cast(ShowIpDhcpSnoopingDatabaseResult, result)
