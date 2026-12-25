"""Parser for 'show system cpu' on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._tables import add_entry, reported, table_lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_system_cpu import ShowSystemCpuResultWithNulls


TaskName = Annotated[str, SchemaDoc("CPU task name.")]


class CpuUsage(TypedDict):
    """CPU measurements, with approximation flags for values marked with a tilde."""

    cpu_time_usec: NotRequired[int]
    cpu_usage_percent: NotRequired[float]
    cpu_usage_approximate: NotRequired[bool]
    capacity_usage_percent: NotRequired[float]
    capacity_usage_approximate: NotRequired[bool]


class ShowSystemCpuResult(TypedDict):
    """CPU utilization by task and the reported summary measurements."""

    sample_period_seconds: int
    tasks: dict[TaskName, CpuUsage]
    total: CpuUsage
    idle: CpuUsage
    usage: CpuUsage
    busiest_core_utilization: NotRequired[CpuUsage]


_TITLE = re.compile(r"CPU Utilization \(Sample period: (\d+) seconds?\)")
_TIME = re.compile(r"\d{1,3}(?:,\d{3})+|\d+")
_PERCENT = re.compile(r"~?\d+(?:\.\d+)?%")
_SUMMARY = {"Total", "Idle", "Usage", "Busiest Core Utilization"}


def _measurement(line: str) -> tuple[str, CpuUsage]:
    # Measurements are right aligned in three 16-character columns.
    name = line[:31].strip()
    values = ["", "", ""]
    for match in re.finditer(r"(?i:not set)\b|\S+", line[31:]):
        column = match.start() // 16
        if column >= len(values) or values[column]:
            raise ValueError(f"Invalid CPU utilization row: {line}")
        values[column] = match[0]
    time, usage, capacity = values
    if not name or not any(values):
        raise ValueError(f"Invalid CPU utilization row: {line}")
    entry = CpuUsage()
    if reported(time):
        if not _TIME.fullmatch(time):
            raise ValueError(f"Invalid CPU time: {line}")
        entry["cpu_time_usec"] = int(time.replace(",", ""))
    _percentages(entry, usage, capacity, line)
    return name, entry


def _percentages(entry: CpuUsage, usage: str, capacity: str, line: str) -> None:
    for value in (usage, capacity):
        if reported(value) and not _PERCENT.fullmatch(value):
            raise ValueError(f"Invalid CPU percentage: {line}")
    if reported(usage):
        entry["cpu_usage_percent"] = float(usage.lstrip("~")[:-1])
        if usage.startswith("~"):
            entry["cpu_usage_approximate"] = True
    if reported(capacity):
        entry["capacity_usage_percent"] = float(capacity.lstrip("~")[:-1])
        if capacity.startswith("~"):
            entry["capacity_usage_approximate"] = True


@register(OS.NOKIA_SROS, "show system cpu")
class ShowSystemCpuParser(
    BaseParser[ShowSystemCpuResult, "ShowSystemCpuResultWithNulls"]
):
    """Parse CPU utilization and capacity usage for the sample period."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemCpuResult:
        """Parse 'show system cpu' output."""
        lines = table_lines(output, "Name CPU Time CPU Usage Capacity", "(uSec) Usage")
        title = next(lines, "")
        match = _TITLE.fullmatch(title)
        if not match:
            raise ValueError(f"Invalid CPU utilization title: {title}")
        tasks: dict[str, CpuUsage] = {}
        summary: dict[str, CpuUsage] = {}
        for line in lines:
            name, entry = _measurement(line)
            if name in _SUMMARY:
                add_entry(summary, name, entry, line)
            else:
                add_entry(tasks, name, entry, line)
        if not tasks or not {"Total", "Idle", "Usage"} <= summary.keys():
            raise ValueError("Incomplete CPU utilization table")
        result: ShowSystemCpuResult = {
            "sample_period_seconds": int(match[1]),
            "tasks": tasks,
            "total": summary["Total"],
            "idle": summary["Idle"],
            "usage": summary["Usage"],
        }
        if "Busiest Core Utilization" in summary:
            result["busiest_core_utilization"] = summary["Busiest Core Utilization"]
        return result
