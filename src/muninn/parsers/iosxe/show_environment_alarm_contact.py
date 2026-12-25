"""Parse IOS-XE show environment alarm-contact output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._switching import reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_environment_alarm_contact import (
        ShowEnvironmentAlarmContactResultWithNulls,
    )


ContactNumber = Annotated[str, SchemaDoc("External alarm contact number.")]


class AlarmContact(TypedDict, total=False):
    """Settings and state of an external contact."""

    status: str
    description: str
    severity: str
    trigger: str


class ShowEnvironmentAlarmContactResult(TypedDict):
    """External alarms by contact number."""

    contacts: dict[ContactNumber, AlarmContact]


@register(OS.CISCO_IOSXE, "show environment alarm-contact")
class ShowEnvironmentAlarmContactParser(
    BaseParser[
        ShowEnvironmentAlarmContactResult, "ShowEnvironmentAlarmContactResultWithNulls"
    ]
):
    """Parse show environment alarm-contact output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowEnvironmentAlarmContactResult:
        """Extract the reported values."""
        contacts: dict[str, AlarmContact] = {}
        for header, rows in blocks(cli_lines(output), r"ALARM CONTACT (\d+)"):
            fields: dict[str, str] = {}
            for row in rows:
                match = re.fullmatch(
                    r"(Status|Description|Severity|Trigger):\s*(.*)", row
                )
                if not match:
                    raise ValueError(f"Invalid alarm contact field: {row}")
                add(fields, match[1].lower(), match[2], row)
            if not fields:
                raise ValueError(f"Missing contact details: {header[0]}")
            entry = {key: value for key, value in fields.items() if reported(value)}
            add(contacts, header[1], cast(AlarmContact, entry), header[0])
        if not contacts:
            raise ValueError("Missing alarm contacts")
        return {"contacts": contacts}
