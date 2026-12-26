"""IOS-XE diagnostic event history."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines, has_value
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_diagnostic_events import (
        ShowDiagnosticEventsResultWithNulls,
    )


class DiagnosticEvent(TypedDict):
    """One timestamped event on a card."""

    time_stamp: str
    et: NotRequired[str]
    card: NotRequired[str]
    event_message: NotRequired[str]


class ShowDiagnosticEventsResult(TypedDict):
    """Events in CLI order, including repeated messages."""

    events: list[DiagnosticEvent]


@register(OS.CISCO_IOSXE, "show diagnostic events")
class ShowDiagnosticEventsParser(
    BaseParser[ShowDiagnosticEventsResult, "ShowDiagnosticEventsResultWithNulls"]
):
    """Parse the diagnostic event log."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDiagnosticEventsResult:
        """Retain the full event message and timestamp."""
        lines = Lines(output, cls.command)
        lines.expect(r"Time Stamp\s+ET\s+\[Card\]\s+Event Message")
        lines.expect(r"-+\s+-+\s+-+\s+-+")
        events: list[DiagnosticEvent] = []
        while lines.rows:
            row = lines.expect(
                rf"(\d+/\d+ \d+:\d+:\d+\.\d+)\s+({PLACEHOLDER}|[^\s\[]*)"
                r"(?:\s*\[([^\]]*)\]|\s{6,})(?:\s+(.*))?"
            )
            event = DiagnosticEvent(time_stamp=row[1])
            if has_value(row[2]):
                event["et"] = row[2]
            if row[3] and has_value(row[3].strip()):
                event["card"] = row[3].strip()
            if row[4] and has_value(row[4]):
                event["event_message"] = row[4]
            events.append(event)
        if not events:
            raise ValueError("Missing diagnostic events")
        return {"events": events}
