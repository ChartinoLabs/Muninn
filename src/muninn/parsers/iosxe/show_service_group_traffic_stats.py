"""Parse IOS-XE show service-group traffic-stats output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import ServiceGroup
from ._fields import add
from ._mpls import MplsLines
from ._security import NUMBER, report_rows
from ._service_instance import Statistics, count_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_service_group_traffic_stats import (
        ShowServiceGroupTrafficStatsResultWithNulls,
    )


class ShowServiceGroupTrafficStatsResult(TypedDict):
    """Packet and byte counts by service group."""

    groups: dict[ServiceGroup, Statistics]


@register(
    OS.CISCO_IOSXE,
    r"show service-group traffic-stats group (?P<group>\d+)",
    doc_template="show service-group traffic-stats group <group>",
)
@register(OS.CISCO_IOSXE, "show service-group traffic-stats")
class ShowServiceGroupTrafficStatsParser(
    BaseParser[
        ShowServiceGroupTrafficStatsResult,
        "ShowServiceGroupTrafficStatsResultWithNulls",
    ]
):
    """Parse show service-group traffic-stats."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServiceGroupTrafficStatsResult:
        """Read show service-group traffic-stats output."""
        rows = report_rows(output, r"show service-group traffic-stats(?: group \d+)?")
        lines = MplsLines("\n".join(rows))
        lines.take("Traffic Statistics of service groups:")
        header = lines.raw
        lines.take(r"Group\s+Pkt?s In\s+Bytes In\s+Pkts Out\s+Bytes Out")
        ends = [m.end() for m in re.finditer(r"Group|In|Out", header)]
        result = ShowServiceGroupTrafficStatsResult(groups={})
        while lines.line:
            row = count_row(
                lines, rf"(\d+)\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}", ends
            )
            stats = Statistics()
            if row[2]:
                stats["packets_in"] = int(row[2])
            if row[3]:
                stats["bytes_in"] = int(row[3])
            if row[4]:
                stats["packets_out"] = int(row[4])
            if row[5]:
                stats["bytes_out"] = int(row[5])
            add(result["groups"], row[1], stats, row[0])
        if not result["groups"]:
            raise ValueError("Missing traffic statistics")
        return result
