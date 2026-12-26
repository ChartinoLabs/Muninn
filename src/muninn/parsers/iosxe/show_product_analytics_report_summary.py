"""Parse IOS-XE policy versions by product analytics report ID."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, is_placeholder
from ._switching import table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_product_analytics_report_summary import (
        ShowProductAnalyticsReportSummaryResultWithNulls,
    )


ReportId = Annotated[str, SchemaDoc("Product analytics report ID.")]


class Report(TypedDict):
    """Policy version for one report."""

    policy_version: NotRequired[str]


class ShowProductAnalyticsReportSummaryResult(TypedDict):
    """Product analytics reports by ID."""

    reports: dict[ReportId, Report]


_HEADINGS = ("Product Analytics Engine Reports", "Report ID Policy Version")
_ROW = re.compile(rf"(\d+)(?:\s+({CELL}))?")


@register(OS.CISCO_IOSXE, "show product-analytics report summary")
class ShowProductAnalyticsReportSummaryParser(
    BaseParser[
        ShowProductAnalyticsReportSummaryResult,
        "ShowProductAnalyticsReportSummaryResultWithNulls",
    ]
):
    """Parse policy versions by product analytics report ID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProductAnalyticsReportSummaryResult:
        """Keep policy version strings intact."""
        reports: dict[str, Report] = {}
        for row in table_rows(output, _HEADINGS, _ROW):
            entry = Report()
            if row[2] and not is_placeholder(row[2]):
                entry["policy_version"] = row[2]
            add(reports, row[1], entry, row[0])
        if not reports:
            raise ValueError("No product analytics reports")
        return ShowProductAnalyticsReportSummaryResult(reports=reports)
