"""Parse IOS-XE 'show facility-alarm status' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_facility_alarm_status import (
        ShowFacilityAlarmStatusResultWithNulls,
    )


Source = Annotated[str, SchemaDoc("Alarm source or interface.")]
AlarmId = Annotated[str, SchemaDoc("Alarm index, or description in the relay layout.")]


class AlarmEntry(TypedDict):
    """An alarm reported by one source."""

    time: str
    severity: str
    description: str
    relay: NotRequired[str]


class ShowFacilityAlarmStatusResult(TypedDict):
    """Facility alarms grouped by source and alarm identifier."""

    alarms: dict[Source, dict[AlarmId, AlarmEntry]]


_TIME = r"(\S+\s+\d+\s+\d{4}\s+\d+:\d+:\d+)"
_INDEXED = re.compile(r"(.+?)\s+" + _TIME + r"\s+(\S+)\s+(.+?)\s+\[(\d+)\]")
_RELAY = re.compile(
    rf"({INTERFACE_NAME}|.+?(?=\s{{2,}}))\s+(\S+)\s+"
    r"(.+?)(?:\s{2,}(\S+))?\s+" + _TIME
)


def _alarm(line: str, indexed: bool) -> tuple[str, str, AlarmEntry]:
    if indexed and (match := _INDEXED.fullmatch(line)):
        source, time, severity, description, index = match.groups()
        return (
            source,
            index,
            AlarmEntry(time=time, severity=severity, description=description),
        )
    if not indexed and (match := _RELAY.fullmatch(line)):
        source, severity, description, relay, time = match.groups()
        entry = AlarmEntry(time=time, severity=severity, description=description)
        if relay and not is_unset(relay):
            entry["relay"] = relay
        return source, description, entry
    raise ValueError(f"Invalid facility alarm: {line}")


def _rows(lines: Iterator[str]) -> Iterator[str]:
    for raw in lines:
        line = raw.strip()
        if INTERFACE_NAME_RE.fullmatch(line):
            continuation = next(lines, "")
            if not continuation.startswith(" "):
                raise ValueError(f"Invalid facility alarm: {line}")
            line += continuation
        yield line


@register(OS.CISCO_IOSXE, "show facility-alarm status")
class ShowFacilityAlarmStatusParser(
    BaseParser[ShowFacilityAlarmStatusResult, "ShowFacilityAlarmStatusResultWithNulls"]
):
    """Parse 'show facility-alarm status' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ENVIRONMENT, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFacilityAlarmStatusResult:
        """Use the header to distinguish relay and indexed layouts."""
        alarms: dict[str, dict[str, AlarmEntry]] = {}
        lines = iter(output_lines(output, "facility-alarm status"))
        line = next(lines, "")
        header = " ".join(line.split())
        if header == "Source Time Severity Description [Index]":
            indexed = True
        elif header == "Source Severity Description Relay Time":
            indexed = False
        else:
            raise ValueError(f"Invalid facility alarm header: {line}")
        for line in _rows(lines):
            source, key, entry = _alarm(line, indexed)
            if INTERFACE_NAME_RE.fullmatch(source):
                source = canonical_interface_name(source, os=OS.CISCO_IOSXE)
            by_id = alarms.setdefault(source, {})
            if key in by_id:
                raise ValueError(f"Duplicate alarm: {line}")
            by_id[key] = entry
        if not alarms:
            raise ValueError("No facility alarms")
        return {"alarms": alarms}
