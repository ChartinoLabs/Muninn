"""Parser for 'show sdwan reboot history' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._sdwan import PLACEHOLDERS, read_heading, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_reboot_history import (
        ShowSdwanRebootHistoryResultWithNulls,
    )


class Reboot(TypedDict):
    """Time and reason for a reboot."""

    reboot_date_time: str
    reboot_reason: NotRequired[str]


class ShowSdwanRebootHistoryResult(TypedDict):
    """Reboots in CLI order."""

    history: list[Reboot]


@register(OS.CISCO_VIPTELA, "show reboot history")
@register(OS.CISCO_IOSXE, "show sdwan reboot history")
class ShowSdwanRebootHistoryParser(
    BaseParser[ShowSdwanRebootHistoryResult, "ShowSdwanRebootHistoryResultWithNulls"]
):
    """Read reboot history output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanRebootHistoryResult:
        """Parse reboot history records."""
        rows = read_rows(output, r"(?:sdwan )?reboot history")
        read_heading(rows, "REBOOT DATE TIME REBOOT REASON")
        events: list[Reboot] = []
        while rows:
            row = read_row(rows, r"(\d{4}-\d\d-\d\dT\S+)(?:\s+(.+))?")
            event = Reboot(reboot_date_time=row[1])
            if row[2] and row[2].lower() not in PLACEHOLDERS:
                event["reboot_reason"] = row[2]
            events.append(event)
        return ShowSdwanRebootHistoryResult(history=events)
