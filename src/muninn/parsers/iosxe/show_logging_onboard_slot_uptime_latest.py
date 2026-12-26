"""Parse 'show logging onboard slot <slot> uptime latest' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._logging_onboard import table_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_slot_uptime_latest import (
        ShowLoggingOnboardSlotUptimeLatestResultWithNulls,
    )

Slot = Annotated[str, SchemaDoc("Slot identifier.")]


class SlotReset(TypedDict):
    """Latest reset and power-on time."""

    reset_reason: NotRequired[str]
    power_on: NotRequired[str]


class ShowLoggingOnboardSlotUptimeLatestResult(TypedDict):
    """Latest power-on information by slot."""

    slots: dict[Slot, SlotReset]


@register(
    OS.CISCO_IOSXE,
    r"show logging onboard slot (?P<slot>\S+) uptime latest",
    doc_template="show logging onboard slot <slot> uptime latest",
)
class ShowLoggingOnboardSlotUptimeLatestParser(
    BaseParser[
        ShowLoggingOnboardSlotUptimeLatestResult,
        "ShowLoggingOnboardSlotUptimeLatestResultWithNulls",
    ]
):
    """Read the latest slot reset table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardSlotUptimeLatestResult:
        """Parse each slot's reset reason and timestamp."""
        slots: dict[str, SlotReset] = {}
        for line in table_rows(output, "Slot Reset reason Power On"):
            row = re.fullmatch(
                rf"(\S+)\s+(?:(\S.*?)\s+)?(\d+/\d+/\d+ \d+:\d+:\d+|{MISSING})", line
            )
            if not row:
                raise ValueError(f"Invalid slot reset: {line}")
            entry = SlotReset()
            if not is_unset(row[3]):
                entry["power_on"] = row[3]
            if row[2] and not is_unset(row[2]):
                entry["reset_reason"] = row[2]
            add(slots, row[1], entry, line)
        return {"slots": slots}
