"""Parser for 'show chassis alarms' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._chassis import PLACEHOLDER, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_alarms import (
        ShowChassisAlarmsResultWithNulls,
    )


class Alarm(TypedDict):
    """One active alarm in CLI order."""

    alarm_time: str
    alarm_class: str
    description: str


class ShowChassisAlarmsResult(TypedDict):
    """The reported alarm count and active alarms."""

    active_alarms: NotRequired[int]
    alarms: list[Alarm]


_ALARM = re.compile(r"(\d{4}-\d\d-\d\d\s+\d\d:\d\d:\d\d\s+\S+)\s+(\S+)\s+(.+)")


@register(OS.JUNIPER_JUNOS, "show chassis alarms")
class ShowChassisAlarmsParser(
    BaseParser[ShowChassisAlarmsResult, "ShowChassisAlarmsResultWithNulls"]
):
    """Parse 'show chassis alarms' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowChassisAlarmsResult:
        """Parse the CLI output."""
        rows = lines(output, cls.command)
        if not rows or not (
            count := re.fullmatch(
                rf"(\d+|{PLACEHOLDER}) alarms currently active", rows[0]
            )
        ):
            raise ValueError(f"Missing active alarm count: {rows[:1]}")
        alarms: list[Alarm] = []
        for row in rows[1:]:
            if " ".join(row.split()) == "Alarm time Class Description":
                continue
            match = _ALARM.fullmatch(row.strip())
            if not match:
                raise ValueError(f"Invalid alarm: {row}")
            alarm = Alarm(
                alarm_time=match[1], alarm_class=match[2], description=match[3]
            )
            if alarm in alarms:
                raise ValueError(f"Duplicate alarm: {row}")
            alarms.append(alarm)
        if not alarms:
            raise ValueError("Missing alarm rows")
        result = ShowChassisAlarmsResult(alarms=alarms)
        if present(count[1]):
            result["active_alarms"] = int(count[1])
        return result
