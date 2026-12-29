"""Parse HP Comware 'display clock' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import insert, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_clock import DisplayClockResultWithNulls


class Zone(TypedDict):
    """Configured zone and offset direction."""

    name: str
    operation: str
    offset: str


class SummerTime(TypedDict):
    """Summer time schedule and offset."""

    name: str
    start_time: str
    start_date: str
    end_time: str
    end_date: str
    offset: str


class DisplayClockResult(TypedDict):
    """Clock reading and any printed time zone settings."""

    time: str
    timezone: NotRequired[str]
    day_of_week: str
    date: str
    time_zone: NotRequired[Zone]
    summer_time: NotRequired[SummerTime]


_TIME = r"(\d+:\d+:\d+)"
_DATE = r"(\d+/\d+)"
_CLOCK = re.compile(rf"{_TIME}\s+(\S+)\s+(\S+)\s+(\d+/\d+/\d+)")
_ZONE = re.compile(rf"Time Zone\s*:\s*(\S+)\s+(\S+)\s+{_TIME}")
_SUMMER = re.compile(
    rf"Summer Time\s*:\s*(\S+)\s+{_TIME}\s+{_DATE}\s+{_TIME}\s+{_DATE}\s+{_TIME}"
)


@register(OS.HP_COMWARE, "display clock")
class DisplayClockParser(BaseParser[DisplayClockResult, "DisplayClockResultWithNulls"]):
    """Parse 'display clock'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayClockResult:
        """Parse the output of 'display clock'."""
        first, *rows = lines(output)
        match = _CLOCK.fullmatch(first)
        if not match:
            raise ValueError(f"Invalid clock: {first}")
        result = DisplayClockResult(time=match[1], day_of_week=match[3], date=match[4])
        if populated(match[2]):
            result["timezone"] = match[2]
        for row in rows:
            if zone := _ZONE.fullmatch(row):
                insert(
                    cast(dict, result),
                    "time_zone",
                    Zone(name=zone[1], operation=zone[2], offset=zone[3]),
                    row,
                )
            elif summer := _SUMMER.fullmatch(row):
                schedule = SummerTime(
                    name=summer[1],
                    start_time=summer[2],
                    start_date=summer[3],
                    end_time=summer[4],
                    end_date=summer[5],
                    offset=summer[6],
                )
                insert(cast(dict, result), "summer_time", schedule, row)
            else:
                raise ValueError(f"Invalid clock setting: {row}")
        return result
