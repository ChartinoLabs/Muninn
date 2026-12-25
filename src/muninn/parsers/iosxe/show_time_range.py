"""Parse IOS-XE show time-range output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_time_range import ShowTimeRangeResultWithNulls

TimeRangeName = Annotated[str, SchemaDoc("Time range name.")]


class TimeRange(TypedDict):
    """Schedules and references for one time range."""

    status: NotRequired[str]
    periodic: NotRequired[list[str]]
    absolute_start: NotRequired[str]
    used_in: NotRequired[list[str]]


class ShowTimeRangeResult(TypedDict):
    """Time ranges keyed by name."""

    time_ranges: dict[TimeRangeName, TimeRange]


def _time_range(status: str, rows: list[str]) -> TimeRange:
    entry = TimeRange()
    if has_value(status):
        entry["status"] = status
    for row in rows:
        if m := re.fullmatch(r"periodic (.+ \d+:\d+ to \d+:\d+)", row):
            entry.setdefault("periodic", []).append(m[1])
        elif m := re.fullmatch(r"absolute start (\d+:\d+ \d+ \S+ \d+)", row):
            if "absolute_start" in entry:
                raise ValueError(f"Duplicate start: {row}")
            entry["absolute_start"] = m[1]
        elif m := re.fullmatch(r"used in: (.+)", row):
            if has_value(m[1]):
                entry.setdefault("used_in", []).append(m[1])
        else:
            raise ValueError(f"Unexpected time range row: {row}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show time-range (?P<time_range_name>[^\s|]+)",
    doc_template="show time-range <time-range-name>",
)
class ShowTimeRangeParser(
    BaseParser[ShowTimeRangeResult, "ShowTimeRangeResultWithNulls"]
):
    """Parse show time-range output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTimeRangeResult:
        """Read the reported time-range data."""
        ranges: dict[str, TimeRange] = {}
        for header, rows in blocks(
            cli_lines(output), r"time-range entry: (\S+) \(([^)]+)\)"
        ):
            add(ranges, header[1], _time_range(header[2], rows), header[0])
        if not ranges:
            raise ValueError("Missing time range")
        return ShowTimeRangeResult(time_ranges=ranges)
