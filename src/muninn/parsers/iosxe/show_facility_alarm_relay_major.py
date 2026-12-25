"""Parse IOS-XE show facility-alarm relay major output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import table_rows
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_facility_alarm_relay_major import (
        ShowFacilityAlarmRelayMajorResultWithNulls,
    )


AlarmSource = Annotated[str, SchemaDoc("Interface or component reporting an alarm.")]
AlarmTime = Annotated[str, SchemaDoc("Alarm timestamp.")]


class Alarm(TypedDict):
    """One major relay alarm."""

    description: str
    relay: str


class ShowFacilityAlarmRelayMajorResult(TypedDict):
    """Alarms by source and time."""

    alarms: dict[AlarmSource, dict[AlarmTime, Alarm]]


@register(OS.CISCO_IOSXE, "show facility-alarm relay major")
class ShowFacilityAlarmRelayMajorParser(
    BaseParser[
        ShowFacilityAlarmRelayMajorResult, "ShowFacilityAlarmRelayMajorResultWithNulls"
    ]
):
    """Parse show facility-alarm relay major output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowFacilityAlarmRelayMajorResult:
        """Extract the reported values."""
        lines = cli_lines(output, aligned=True)
        if not lines or lines[0].split() != ["Source", "Description", "Relay", "Time"]:
            raise ValueError("Missing alarm heading")
        desc = lines[0].index("Description")
        alarms: dict[str, dict[str, Alarm]] = {}
        for line in table_rows(iter(lines[1:]), desc):
            # Long interface names can push the remaining columns right.
            first = line.split()[0]
            if INTERFACE_NAME_RE.fullmatch(first):
                source = canonical_interface_name(first, os=OS.CISCO_IOSXE)
                details = line.strip()[len(first) :].strip()
            else:
                source = line[:desc].strip()
                details = line[desc:].strip()
            match = re.fullmatch(r"(.+?)\s{2,}(\S+)\s{2,}(.+)", details)
            if not source or not match:
                raise ValueError(f"Invalid alarm: {line}")
            description, code, stamp = match.groups()
            add(
                alarms.setdefault(source, {}),
                stamp,
                Alarm(description=description, relay=code),
                line,
            )
        if not alarms:
            raise ValueError("Missing major relay alarms")
        return {"alarms": alarms}
