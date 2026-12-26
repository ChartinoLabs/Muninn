"""Parse IOS-XE show performance-measurement responder summary output."""

from typing import TYPE_CHECKING, ClassVar, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._performance_measurement_responder import Counters, counters
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_performance_measurement_responder_summary import (
        ShowPerformanceMeasurementResponderSummaryResultWithNulls,
    )


class ShowPerformanceMeasurementResponderSummaryResult(Counters, total=False):
    """Responder totals and rates across interfaces."""

    total_interfaces: int
    current_rate_pps: int
    rate_high_water_mark_pps: int


@register(OS.CISCO_IOSXE, "show performance-measurement responder summary")
class ShowPerformanceMeasurementResponderSummaryParser(
    BaseParser[
        ShowPerformanceMeasurementResponderSummaryResult,
        "ShowPerformanceMeasurementResponderSummaryResultWithNulls",
    ]
):
    """Parse show performance-measurement responder summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowPerformanceMeasurementResponderSummaryResult:
        """Read the reported performance-measurement responder summary data."""
        return cast(
            ShowPerformanceMeasurementResponderSummaryResult,
            counters(cli_lines(output), summary=True),
        )
