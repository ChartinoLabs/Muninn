"""Parse Cisco ASA ``show cpu usage detailed``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import MISSING, is_unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_cpu_usage_detailed import (
        ShowCpuUsageDetailedResultWithNulls,
    )

CoreId = Annotated[str, SchemaDoc("CPU core number.")]


class CoreUsage(TypedDict, total=False):
    """Per-core breakdown."""

    total: float
    data_path: float
    control_point: float


class CoreEntry(TypedDict):
    """Per-core time windows."""

    five_seconds: CoreUsage
    one_minute: CoreUsage
    five_minutes: CoreUsage


class CpuUsage(TypedDict, total=False):
    """CPU utilization by time window."""

    five_seconds_pct: float
    one_minute_pct: float
    five_minutes_pct: float


class ShowCpuUsageDetailedResult(TypedDict):
    """Core breakdown and aggregate utilization."""

    cores: dict[CoreId, CoreEntry]
    control_point_elapsed: NotRequired[CpuUsage]
    external_processes: NotRequired[CpuUsage]
    total_cpu: NotRequired[CpuUsage]


_USAGE = rf"(\d+(?:\.\d+)?|{MISSING})"
_WINDOW = rf"\s+{_USAGE}\s+\(\s*{_USAGE}\s+\+\s+{_USAGE}\)"
_CORE = re.compile(r"Core\s+(\d+)" + 3 * _WINDOW)
_TOTAL = re.compile(
    rf"5 seconds = {_USAGE}%; 1 minute: {_USAGE}%; 5 minutes: {_USAGE}%"
)
_ELAPSED = "Current control point elapsed versus the maximum control point elapsed for:"
_HEADINGS = {
    _ELAPSED: "control_point_elapsed",
    "CPU utilization of external processes for:": "external_processes",
    "Total CPU utilization for:": "total_cpu",
}


def _window(row: re.Match[str], start: int) -> CoreUsage:
    usage = CoreUsage()
    for i, key in enumerate(("total", "data_path", "control_point"), start):
        if not is_unset(row[i]):
            cast(dict, usage)[key] = float(row[i])
    return usage


def _aggregate(row: re.Match[str]) -> CpuUsage:
    keys = ("five_seconds_pct", "one_minute_pct", "five_minutes_pct")
    return cast(
        CpuUsage,
        {
            key: float(value)
            for key, value in zip(keys, row.groups(), strict=True)
            if not is_unset(value)
        },
    )


@register(OS.CISCO_ASA, "show cpu usage detailed")
class ShowCpuUsageDetailedParser(
    BaseParser[ShowCpuUsageDetailedResult, "ShowCpuUsageDetailedResultWithNulls"]
):
    """Parser for Cisco ASA ``show cpu usage detailed``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCpuUsageDetailedResult:
        """Parse ``show cpu usage detailed`` CLI output."""
        result = ShowCpuUsageDetailedResult(cores={})
        rows = iter(cli_lines(output))
        for line in rows:
            if (
                line
                == "Break down of per-core data path versus control point cpu usage:"
                or " ".join(line.split()) == "Core 5 sec 1 min 5 min"
            ):
                continue
            if key := _HEADINGS.get(line):
                values = next(rows, "")
                if key in result or not (m := _TOTAL.fullmatch(values)):
                    raise ValueError(f"Invalid CPU section: {line} {values}")
                cast(dict, result)[key] = _aggregate(m)
            elif (m := _CORE.fullmatch(line)) and m[1] not in result["cores"]:
                result["cores"][m[1]] = CoreEntry(
                    five_seconds=_window(m, 2),
                    one_minute=_window(m, 5),
                    five_minutes=_window(m, 8),
                )
            else:
                raise ValueError(f"Invalid CPU row: {line}")
        if not result["cores"]:
            raise ValueError("Missing CPU core data")
        return result
