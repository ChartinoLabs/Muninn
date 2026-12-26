"""Parse IOS-XE KPI names and computation times by report."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._switching import table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_product_analytics_kpi_summary import (
        ShowProductAnalyticsKpiSummaryResultWithNulls,
    )


ReportId = Annotated[str, SchemaDoc("Product analytics report ID.")]
KpiName = Annotated[str, SchemaDoc("KPI name.")]


class ShowProductAnalyticsKpiSummaryResult(TypedDict):
    """KPI times by report ID and KPI name."""

    reports: dict[ReportId, dict[KpiName, str]]


_HEADINGS = ("Product Analytics Engine KPIs", "Time Report ID KPI Name")
_ROW = re.compile(r"(\d+/\d+/\d+ \d+:\d+:\d+)\s+(\d+)\s+(\S+)")


@register(OS.CISCO_IOSXE, "show product-analytics kpi summary")
class ShowProductAnalyticsKpiSummaryParser(
    BaseParser[
        ShowProductAnalyticsKpiSummaryResult,
        "ShowProductAnalyticsKpiSummaryResultWithNulls",
    ]
):
    """Parse KPI names and computation times by report."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProductAnalyticsKpiSummaryResult:
        """Keep distinct KPIs that share a report ID."""
        reports: dict[str, dict[str, str]] = {}
        for row in table_rows(output, _HEADINGS, _ROW):
            time, report, kpi = row.groups()
            add(reports.setdefault(report, {}), kpi, time, row[0])
        if not reports:
            raise ValueError("No KPI summary rows")
        return ShowProductAnalyticsKpiSummaryResult(reports=reports)
