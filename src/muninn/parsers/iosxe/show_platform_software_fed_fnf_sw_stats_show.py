"""Parse IOS-XE FNF software statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, table
from ._fields import add, is_placeholder
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_sw_stats_show import (
        ShowPlatformSoftwareFedFnfSwStatsShowResultWithNulls,
    )

Statistic = Annotated[str, SchemaDoc("Printed software statistic name.")]


class Reading(TypedDict):
    """Reported statistic number and value in the printed units."""

    number: NotRequired[int]
    value: NotRequired[int | str]
    seconds: NotRequired[int]
    ms: NotRequired[int]


class ShowPlatformSoftwareFedFnfSwStatsShowResult(TypedDict):
    """FNF counters, timers, and settings."""

    statistics: dict[Statistic, Reading]


_ROW = r"(?:(\d+):\s+)?(\w+|Flow region entry count):\s*(.*)"


def _reading(row: re.Match[str]) -> Reading:
    entry = Reading()
    if row[1]:
        entry["number"] = int(row[1])
    value = row[3]
    if is_placeholder(value):
        return entry
    if row[2] == "fnf_wdavc_auto_stale_flow_del_enable":
        entry["value"] = value
    elif duration := re.fullmatch(rf"{NUMBER}\s+(sec|millisec)", value):
        if duration[1] is None:
            return entry
        if duration[2] == "sec":
            entry["seconds"] = int(duration[1])
        else:
            entry["ms"] = int(duration[1])
    elif value.isdecimal():
        entry["value"] = int(value)
    else:
        raise ValueError(f"Invalid FNF statistic: {row[0]}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf sw-stats-show",
    doc_template="show platform software fed switch <switch> fnf sw-stats-show",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) fnf sw-stats-show",
    doc_template="show platform software fed <mode> fnf sw-stats-show",
)
class ShowPlatformSoftwareFedFnfSwStatsShowParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfSwStatsShowResult,
        "ShowPlatformSoftwareFedFnfSwStatsShowResultWithNulls",
    ]
):
    """Parse FNF software statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfSwStatsShowResult:
        """Read FNF software statistics."""
        lines = report(output)
        lines.take("FnF Software Statistics")
        lines.expect("Software Statistics:")
        result = ShowPlatformSoftwareFedFnfSwStatsShowResult(statistics={})
        for row in table(lines, _ROW):
            entry = _reading(row)
            if entry:
                add(result["statistics"], row[2], entry, row[0])
        return result
