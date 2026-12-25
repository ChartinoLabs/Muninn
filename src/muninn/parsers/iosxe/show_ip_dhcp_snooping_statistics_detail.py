"""Parse IOS-XE show ip dhcp snooping statistics detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import check_new, cli_lines, count
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_snooping_statistics_detail import (
        ShowIpDhcpSnoopingStatisticsDetailResultWithNulls,
    )

DropReason = Annotated[str, SchemaDoc("Printed reason for dropping a packet.")]


class ShowIpDhcpSnoopingStatisticsDetailResult(TypedDict):
    """Processed packet count and drop counts by reason."""

    packets_processed_by_dhcp_snooping: NotRequired[int]
    packets_dropped_because: NotRequired[dict[DropReason, int]]


@register(OS.CISCO_IOSXE, "show ip dhcp snooping statistics detail")
class ShowIpDhcpSnoopingStatisticsDetailParser(
    BaseParser[
        ShowIpDhcpSnoopingStatisticsDetailResult,
        "ShowIpDhcpSnoopingStatisticsDetailResultWithNulls",
    ]
):
    """Parse show ip dhcp snooping statistics detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingStatisticsDetailResult:
        """Retain the CLI wording for each drop reason."""
        result = ShowIpDhcpSnoopingStatisticsDetailResult()
        for raw in cli_lines(output, cls.command):
            line = raw.strip()
            if not line:
                continue
            if line == "Packets Dropped Because":
                result.setdefault("packets_dropped_because", {})
                continue
            row = re.fullmatch(r"([^=]+?)\s*=\s*(.*)", line)
            if not row:
                raise ValueError(f"Invalid DHCP snooping statistic: {line}")
            if (
                row[1] != "Packets Processed by DHCP Snooping"
                and "packets_dropped_because" not in result
            ):
                raise ValueError(f"Unexpected DHCP snooping statistic: {line}")
            number = count(row[2], line)
            if number is None:
                continue
            if row[1] == "Packets Processed by DHCP Snooping":
                check_new(result, "packets_processed_by_dhcp_snooping", line)
                result["packets_processed_by_dhcp_snooping"] = number
            else:
                drops = result["packets_dropped_because"]
                check_new(drops, row[1], line)
                drops[row[1]] = number
        if "packets_processed_by_dhcp_snooping" not in result and not result.get(
            "packets_dropped_because"
        ):
            raise ValueError("Missing DHCP snooping statistics")
        return result
