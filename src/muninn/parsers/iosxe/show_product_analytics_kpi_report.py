"""Parse IOS-XE KPI computation times and inventory records."""

import json
import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder, named_blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_product_analytics_kpi_report import (
        ShowProductAnalyticsKpiReportResultWithNulls,
    )


ReportId = Annotated[str, SchemaDoc("Product analytics report ID.")]
KpiName = Annotated[str, SchemaDoc("KPI name.")]
RecordId = Annotated[str, SchemaDoc("Singleton ID or device name in the KPI value.")]


class KpiRecord(TypedDict):
    """Software or chassis inventory values in the embedded JSON."""

    software_version: NotRequired[str]
    epoch: NotRequired[int]
    hw_type: NotRequired[str]
    part_number: NotRequired[str]
    serial_number: NotRequired[str]


class Report(TypedDict):
    """Computation timestamp and KPI values by name."""

    computed_at: NotRequired[str]
    kpis: dict[KpiName, dict[RecordId, KpiRecord]]


class ShowProductAnalyticsKpiReportResult(TypedDict):
    """Product analytics reports by ID."""

    reports: dict[ReportId, Report]


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for name, value in pairs:
        add(fields, name, value, name)
    return fields


def _record(data: dict[str, object]) -> tuple[str, KpiRecord]:
    name = data.get("dev_name")
    if isinstance(name, str) and not is_placeholder(name):
        key = name
        del data["dev_name"]
    elif type(data.get("singleton_id")) is int:
        key = str(data.pop("singleton_id"))
    else:
        raise ValueError("Missing KPI record identifier")
    fields = {}
    for name, value in data.items():
        if name not in KpiRecord.__annotations__:
            raise ValueError(f"Unexpected KPI field: {name}")
        if isinstance(value, str) and is_placeholder(value):
            continue
        if type(value) is not (int if name == "epoch" else str):
            raise ValueError(f"Invalid KPI field: {name}")
        fields[name] = value
    return key, cast(KpiRecord, fields)


def _records(lines: list[str]) -> dict[str, KpiRecord]:
    if not lines or not (match := re.fullmatch(r"KPI Value\s*:\s*(.*)", lines[0])):
        raise ValueError(f"Expected a KPI value: {lines}")
    records: dict[str, KpiRecord] = {}
    try:
        values = json.loads(
            match[1] + "".join(lines[1:]), object_pairs_hook=_unique_fields
        )
        if not isinstance(values, list):
            raise ValueError("Expected a JSON array")
        for value in values:
            if not isinstance(value, dict):
                raise ValueError("Expected a KPI record")
            key, record = _record(value)
            add(records, key, record, key)
    except ValueError as exc:
        raise ValueError(f"Invalid KPI value: {lines}") from exc
    return records


def _report(lines: list[str]) -> Report:
    report = Report(kpis={})
    if lines and (time := re.fullmatch(r"Computed at\s*:\s*(.*)", lines[0])):
        if not is_placeholder(time[1]):
            report["computed_at"] = time[1]
        lines = lines[1:]
    kpis = named_blocks(lines, re.compile(r"KPI Name\s*:\s*(\S+)"))
    report["kpis"] = {name: _records(rows) for name, rows in kpis.items()}
    return report


@register(
    OS.CISCO_IOSXE,
    r"show product-analytics kpi report (?P<report_id>\d+)",
    doc_template="show product-analytics kpi report <report-id>",
)
class ShowProductAnalyticsKpiReportParser(
    BaseParser[
        ShowProductAnalyticsKpiReportResult,
        "ShowProductAnalyticsKpiReportResultWithNulls",
    ]
):
    """Parse KPI computation times and inventory records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProductAnalyticsKpiReportResult:
        """Decode the JSON by its printed identifiers, independent of the KPI name."""
        lines = cli_lines(output)
        if lines and lines[0] == "Product Analytics Engine KPIs":
            lines.pop(0)
        reports = named_blocks(lines, re.compile(r"Report ID\s*:\s*(\d+)"))
        return ShowProductAnalyticsKpiReportResult(
            reports={key: _report(rows) for key, rows in reports.items()}
        )
