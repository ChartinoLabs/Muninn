"""Parse IOS-XE 'show alarm settings' output."""

import re
from collections.abc import Iterator
from itertools import chain
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, is_unset, output_lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_alarm_settings import ShowAlarmSettingsResultWithNulls


AlarmName = Annotated[
    str, SchemaDoc("Alarm name, including the input number when shown.")
]


class AlarmSettings(TypedDict):
    """Settings for an individual alarm."""

    alarm: str
    relay: NotRequired[str]
    notifies: NotRequired[str]
    syslog: NotRequired[str]
    max_celsius: NotRequired[int]
    min_celsius: NotRequired[int]


class ShowAlarmSettingsResult(TypedDict):
    """Global settings and individual alarm configuration."""

    relay_mode: str
    logger_level: NotRequired[str]
    alarms: dict[AlarmName, AlarmSettings]


_THRESHOLDS = re.compile(
    rf"Thresholds\s+MAX:\s*(-?\d+C|{MISSING}C?)\s+MIN:\s*(-?\d+C|{MISSING}C?)"
)
_SETTING = re.compile(r"(Alarm|Relay|Notifies|Syslog)(?:\s+(.+))?")


def _add_setting(fields: dict[str, str | int], line: str) -> None:
    if match := _THRESHOLDS.fullmatch(line):
        if "max_celsius" in fields or "min_celsius" in fields:
            raise ValueError(f"Repeated thresholds: {line}")
        for key, value in zip(
            ("max_celsius", "min_celsius"), match.groups(), strict=True
        ):
            value = value.removesuffix("C")
            if not is_unset(value):
                fields[key] = int(value)
    elif match := _SETTING.fullmatch(line):
        key = match[1].lower()
        if key in fields:
            raise ValueError(f"Duplicate alarm setting: {line}")
        if match[2] and not is_unset(match[2]):
            fields[key] = match[2]
    elif line != "Threshold":
        raise ValueError(f"Invalid alarm setting: {line}")


def _alarms(lines: Iterator[str]) -> dict[str, AlarmSettings]:
    alarms: dict[str, AlarmSettings] = {}
    fields = None
    for raw in lines:
        line = raw.strip()
        if raw[0].isspace():
            if fields is None:
                raise ValueError(f"Missing alarm name: {line}")
            _add_setting(fields, line)
        else:
            if line in alarms:
                raise ValueError(f"Repeated alarm: {line}")
            fields = {}
            alarms[line] = cast(AlarmSettings, fields)
    for name, entry in alarms.items():
        if "alarm" not in entry:
            raise ValueError(f"Missing alarm setting for {name}")
    return alarms


@register(OS.CISCO_IOSXE, "show alarm settings")
class ShowAlarmSettingsParser(
    BaseParser[ShowAlarmSettingsResult, "ShowAlarmSettingsResultWithNulls"]
):
    """Parse 'show alarm settings' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ENVIRONMENT, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAlarmSettingsResult:
        """Separate global settings from the indented alarm blocks."""
        lines = iter(output_lines(output, "alarm settings"))
        first = next(lines, "").strip()
        if not (match := re.fullmatch(r"Alarm relay mode:\s*(.+)", first)):
            raise ValueError(f"Invalid alarm relay mode: {first}")
        result = ShowAlarmSettingsResult(relay_mode=match[1], alarms={})
        first_alarm = next(lines, "")
        if logger := re.fullmatch(r"Alarm logger level:\s*(.+)", first_alarm.strip()):
            if not is_unset(logger[1]):
                result["logger_level"] = logger[1]
        elif first_alarm:
            lines = chain([first_alarm], lines)
        result["alarms"] = _alarms(lines)
        return result
