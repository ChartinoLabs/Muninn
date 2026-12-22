"""Parse IOS XR show clock detail."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_clock_detail import ClockDetailWithNulls


class ClockDetail(TypedDict):
    """Local time, zone and source."""

    time: str
    timezone: str
    time_source: str


@register(OS.CISCO_IOSXR, r"show clock detail")
class ShowClockDetailParser(BaseParser[ClockDetail, "ClockDetailWithNulls"]):
    """Read the clock and its synchronization source."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ClockDetail:
        """Read the clock and its synchronization source."""
        clock = re.search(r"(?m)^[*.]?(\d+:\d+:\d+(?:\.\d+)?)\s+\S+\s+\w{3} ", output)
        info = re.search(r"Timezone:\s*(\S+)\s+Timesource:\s*(.+)", output)
        if not clock or not info:
            raise ValueError("Missing clock or time source")
        return {"time": clock[1], "timezone": info[1], "time_source": info[2].strip()}
