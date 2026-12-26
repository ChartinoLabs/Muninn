"""Parse IOS-XE platform NAT translation statistics."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_nat_translations_statistics import (
        ShowPlatformNatTranslationsStatisticsResultWithNulls,
    )


class TcamUsage(TypedDict, total=False):
    """TCAM resource usage and printed utilization."""

    used: int
    total: int
    utilization_percent: float


class ShowPlatformNatTranslationsStatisticsResult(TypedDict):
    """NAT configuration, entry counts, and hardware usage."""

    nat_type: str
    netflow_type: NotRequired[str]
    flow_record: NotRequired[str]
    dynamic_nat_entries: NotRequired[int]
    static_nat_entries: NotRequired[int]
    total_nat_entries: NotRequired[int]
    tcam: NotRequired[TcamUsage]


def _tcam(usage: re.Match[str]) -> TcamUsage:
    tcam = TcamUsage()
    if not is_unset(usage[1]):
        tcam["used"] = int(usage[1])
    if not is_unset(usage[2]):
        tcam["total"] = int(usage[2])
    if not is_unset(usage[3]):
        # IOS-XE separates the fractional part, for example "/1 .95%".
        tcam["utilization_percent"] = float("".join(usage[3].split()))
    return tcam


@register(OS.CISCO_IOSXE, "show platform nat translations standby statistics")
@register(OS.CISCO_IOSXE, "show platform nat translations active statistics")
class ShowPlatformNatTranslationsStatisticsParser(
    BaseParser[
        ShowPlatformNatTranslationsStatisticsResult,
        "ShowPlatformNatTranslationsStatisticsResultWithNulls",
    ]
):
    """Parse platform NAT translation statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformNatTranslationsStatisticsResult:
        """Read NAT translation statistics from the CLI output."""
        lines = Lines(
            output, r"show platform nat translations (?:active|standby) statistics"
        )
        nat_type = lines.expect(r"NAT Type\s*:\s*(.+)")[1]
        result = ShowPlatformNatTranslationsStatisticsResult(nat_type=nat_type)
        if (netflow := lines.value(r"Netflow Type\s*:\s*(.*)")) and not is_unset(
            netflow
        ):
            result["netflow_type"] = netflow
        if (record := lines.value(r"Flow Record\s*:\s*(.*)")) and not is_unset(record):
            result["flow_record"] = record
        for label in ("Dynamic", "Static", "Total"):
            row = lines.take(rf"{label} NAT entries\s*:\s*({NUMBER})\s+entries")
            if row and not is_unset(row[1]):
                cast(dict, result)[label.lower() + "_nat_entries"] = int(row[1])
        if usage := lines.take(
            rf"Total HW Resource \(TCAM\):\s*({NUMBER})\s+of\s+({NUMBER})\s*/\s*"
            rf"(\d+\s*\.\d+|{MISSING})% utilization"
        ):
            result["tcam"] = _tcam(usage)
        lines.finish()
        return result
