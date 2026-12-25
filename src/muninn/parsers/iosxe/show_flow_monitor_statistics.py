"""Parse IOS-XE show flow monitor <name> statistics output."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._command_output import command_body
from .show_flow_monitor_cache import CacheSummary, _summary

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_monitor_statistics import (
        ShowFlowMonitorStatisticsResultWithNulls,
    )


class ShowFlowMonitorStatisticsResult(CacheSummary):
    """Cache statistics without a flow listing."""


@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) statistics",
    doc_template="show flow monitor <name> statistics",
)
class ShowFlowMonitorStatisticsParser(
    BaseParser[
        ShowFlowMonitorStatisticsResult, "ShowFlowMonitorStatisticsResultWithNulls"
    ]
):
    """Parse monitor statistics, including idle monitors."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowMonitorStatisticsResult:
        """Read only the summary reported by the statistics command."""
        body = command_body(output, r"show flow monitor \S+ statistics")
        return _summary([line.strip() for line in body.splitlines()], strict=True)
