"""Parse IOS-XE show sdwan appqoe ad-statistics output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import counters
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_ad_statistics import (
        ShowSdwanAppqoeAdStatisticsResultWithNulls,
    )


class EdgeStatistics(TypedDict):
    """Negotiation counters on the edge."""

    ad_negotiation_start: NotRequired[int]
    ad_negotiation_done: NotRequired[int]
    rcvd_syn_ack_without_ad_options: NotRequired[int]
    aoim_sync_needed: NotRequired[int]


class CoreStatistics(TypedDict):
    """Negotiation counters on the core."""

    ad_negotiation_start: NotRequired[int]
    ad_negotiation_done: NotRequired[int]
    rcvd_ack_without_ad_options: NotRequired[int]
    aoim_sync_needed: NotRequired[int]


class ShowSdwanAppqoeAdStatisticsResult(TypedDict):
    """Auto-discovery counters and negotiation results by role."""

    auto_discovery_option_length_mismatch: NotRequired[int]
    auto_discovery_option_version_mismatch: NotRequired[int]
    tcp_option_length_mismatch: NotRequired[int]
    ad_role_set_to_none: NotRequired[int]
    edge: NotRequired[EdgeStatistics]
    core: NotRequired[CoreStatistics]


@register(OS.CISCO_IOSXE, "show sdwan appqoe ad-statistics")
class ShowSdwanAppqoeAdStatisticsParser(
    BaseParser[
        ShowSdwanAppqoeAdStatisticsResult, "ShowSdwanAppqoeAdStatisticsResultWithNulls"
    ]
):
    """Parse show sdwan appqoe ad-statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeAdStatisticsResult:
        """Read show sdwan appqoe ad-statistics output."""
        lines = Lines(output, cls.command)
        global_rows, edge, core = [], [], []
        for line in lines.rows:
            if line.startswith("[Edge] "):
                edge.append(line)
            elif line.startswith("[Core] "):
                core.append(line)
            else:
                global_rows.append(line)
        result = (
            cast(
                ShowSdwanAppqoeAdStatisticsResult,
                counters(global_rows, ShowSdwanAppqoeAdStatisticsResult),
            )
            if global_rows
            else ShowSdwanAppqoeAdStatisticsResult()
        )
        if edge:
            result["edge"] = cast(
                EdgeStatistics, counters(edge, EdgeStatistics, prefix="[Edge] ")
            )
        if core:
            result["core"] = cast(
                CoreStatistics, counters(core, CoreStatistics, prefix="[Core] ")
            )
        return result
