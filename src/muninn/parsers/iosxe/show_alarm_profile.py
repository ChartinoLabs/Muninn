"""Parse IOS-XE show alarm profile output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_alarm_profile import ShowAlarmProfileResultWithNulls


ProfileName = Annotated[str, SchemaDoc("Alarm profile name.")]


class AlarmProfile(TypedDict, total=False):
    """Assigned ports and alarm conditions per notification method."""

    interfaces: list[str]
    alarms: list[str]
    syslog: list[str]
    notifies: list[str]
    relay_major: list[str]


class ShowAlarmProfileResult(TypedDict):
    """Alarm profiles by name."""

    profiles: dict[ProfileName, AlarmProfile]


def _interfaces(value: str) -> list[str]:
    if not all(INTERFACE_NAME_RE.fullmatch(item) for item in value.split()):
        raise ValueError(f"Invalid interface list: {value}")
    return [canonical_interface_name(item, os=OS.CISCO_IOSXE) for item in value.split()]


def _profile(rows: list[str]) -> AlarmProfile:
    fields: dict[str, list[str]] = {}
    key = ""
    for line in rows:
        if key == "interfaces" and INTERFACE_NAME_RE.fullmatch(line.split()[0]):
            fields[key].extend(_interfaces(line))
            continue
        match = re.fullmatch(
            r"(Interfaces|Alarms|Syslog|Notifies|Relay Major)(?:\s+(.+))?", line
        )
        if not match:
            raise ValueError(f"Invalid profile row: {line}")
        key = match[1].lower().replace(" ", "_")
        value = match[2] or ""
        items = []
        if reported(value):
            if key == "interfaces":
                items = _interfaces(value)
            else:
                items = [item.strip() for item in value.split(",")]
        add(fields, key, items, line)
    return cast(AlarmProfile, fields)


@register(OS.CISCO_IOSXE, "show alarm profile")
class ShowAlarmProfileParser(
    BaseParser[ShowAlarmProfileResult, "ShowAlarmProfileResultWithNulls"]
):
    """Parse show alarm profile output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowAlarmProfileResult:
        """Extract the reported values."""
        profiles: dict[str, AlarmProfile] = {}
        for header, rows in blocks(cli_lines(output), r"alarm profile (\S+):"):
            if not rows:
                raise ValueError(f"Missing profile details: {header[0]}")
            add(profiles, header[1], _profile(rows), header[0])
        if not profiles:
            raise ValueError("Missing alarm profiles")
        return {"profiles": profiles}
