"""Parser for 'show sdwan app-fwd cflowd statistics' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._sdwan import read_properties, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_app_fwd_cflowd_statistics import (
        ShowSdwanAppFwdCflowdStatisticsResultWithNulls,
    )


class ShowSdwanAppFwdCflowdStatisticsResult(TypedDict):
    """Packet and flow counters."""

    data_packets: NotRequired[int]
    template_packets: NotRequired[int]
    total_packets: NotRequired[int]
    flow_refresh: NotRequired[int]
    flow_ageout: NotRequired[int]
    flow_end_detected: NotRequired[int]
    flow_end_forced: NotRequired[int]
    flow_rate_limit_drop: NotRequired[int]


_FIELDS = {
    "data_packets": "number",
    "template_packets": "number",
    "total-packets": "number",
    "flow-refresh": "number",
    "flow-ageout": "number",
    "flow-end-detected": "number",
    "flow-end-forced": "number",
    "flow-rate-limit-drop": "number",
}


@register(OS.CISCO_IOSXE, "show sdwan app-fwd cflowd statistics")
class ShowSdwanAppFwdCflowdStatisticsParser(
    BaseParser[
        ShowSdwanAppFwdCflowdStatisticsResult,
        "ShowSdwanAppFwdCflowdStatisticsResultWithNulls",
    ]
):
    """Read app-fwd cflowd statistics output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppFwdCflowdStatisticsResult:
        """Parse app-fwd cflowd statistics records."""
        rows = read_rows(output, "sdwan app-fwd cflowd statistics")
        counts = read_properties(rows, _FIELDS, colon=True)
        if rows:
            raise ValueError(f"Unexpected cflowd counter: {rows[0]}")
        if not counts:
            raise ValueError("No cflowd counters found")
        return cast(ShowSdwanAppFwdCflowdStatisticsResult, counts)
