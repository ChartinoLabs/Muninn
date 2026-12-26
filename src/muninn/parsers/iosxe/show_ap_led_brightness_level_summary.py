"""Parse show ap led-brightness-level summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import ApName, fields, heading, match_row, table
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_led_brightness_level_summary import (
        ShowApLedBrightnessLevelSummaryResultWithNulls,
    )


class ApLed(TypedDict):
    """AP LED brightness setting."""

    led_brightness_level: NotRequired[int]


class ShowApLedBrightnessLevelSummaryResult(TypedDict):
    """LED settings by AP name."""

    aps: dict[ApName, ApLed]


@register(OS.CISCO_IOSXE, "show ap led-brightness-level summary")
class ShowApLedBrightnessLevelSummaryParser(
    BaseParser[
        ShowApLedBrightnessLevelSummaryResult,
        "ShowApLedBrightnessLevelSummaryResultWithNulls",
    ]
):
    """Parse show ap led-brightness-level summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApLedBrightnessLevelSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        header = heading(lines, "AP Name LED Brightness level")
        aps: dict[str, ApLed] = {}
        for line in table(lines, header):
            row = match_row(rf"(\S+)\s+(?P<led_brightness_level>{NUMBER})", line)
            entry = cast(ApLed, fields(row, "led_brightness_level"))
            add(aps, row[1], entry, line)
        return ShowApLedBrightnessLevelSummaryResult(aps=aps)
