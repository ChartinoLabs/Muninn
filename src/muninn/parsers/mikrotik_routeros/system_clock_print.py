"""Parse 'system clock print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import labeled_entry

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.system_clock_print import (
        SystemClockPrintResultWithNulls,
    )


class SystemClockPrintResult(TypedDict):
    """RouterOS clock and time zone settings."""

    time: str
    date: str
    time_zone_autodetect: bool
    time_zone_name: str
    gmt_offset: NotRequired[str]
    dst_active: bool


@register(OS.MIKROTIK_ROUTEROS, "system clock print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "system clock print")
class SystemClockPrintParser(
    BaseParser[SystemClockPrintResult, "SystemClockPrintResultWithNulls"]
):
    """Read local time, UTC offset, and daylight saving state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> SystemClockPrintResult:
        """Parse 'system clock print' output."""
        return labeled_entry(output, SystemClockPrintResult)
