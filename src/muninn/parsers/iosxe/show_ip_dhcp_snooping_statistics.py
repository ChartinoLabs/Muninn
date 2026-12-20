"""Parser for 'show ip dhcp snooping statistics' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_snooping_statistics import (
        ShowIpDhcpSnoopingStatisticsResultWithNulls,
    )


class ShowIpDhcpSnoopingStatisticsResult(TypedDict):
    """Schema for 'show ip dhcp snooping statistics' parsed output."""

    packets_forwarded: NotRequired[int]
    packets_dropped: NotRequired[int]
    packets_dropped_from_untrusted_ports: NotRequired[int]


@register(OS.CISCO_IOSXE, "show ip dhcp snooping statistics")
class ShowIpDhcpSnoopingStatisticsParser(
    BaseParser[
        ShowIpDhcpSnoopingStatisticsResult,
        "ShowIpDhcpSnoopingStatisticsResultWithNulls",
    ]
):
    """Parser for 'show ip dhcp snooping statistics' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.DHCP,
            ParserTag.SWITCHING,
        }
    )

    _STAT_PATTERN = re.compile(r"^(?P<key>[\w\s]+?)\s*=\s*(?P<value>\d+)$")

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingStatisticsResult:
        """Parse 'show ip dhcp snooping statistics' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed DHCP snooping statistics counters.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        result: dict[str, int] = {}

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            match = cls._STAT_PATTERN.match(line)
            if match:
                key = match.group("key").strip().lower().replace(" ", "_")
                result[key] = int(match.group("value"))

        if not result:
            msg = "No DHCP snooping statistics found in output"
            raise ValueError(msg)

        stats = ShowIpDhcpSnoopingStatisticsResult()
        if "packets_forwarded" in result:
            stats["packets_forwarded"] = result["packets_forwarded"]
        if "packets_dropped" in result:
            stats["packets_dropped"] = result["packets_dropped"]
        if "packets_dropped_from_untrusted_ports" in result:
            stats["packets_dropped_from_untrusted_ports"] = result[
                "packets_dropped_from_untrusted_ports"
            ]
        return stats
