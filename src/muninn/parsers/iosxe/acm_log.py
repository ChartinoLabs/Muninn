"""Parse acm log on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, is_reported
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.acm_log import AcmLogResultWithNulls


class LogEntry(TypedDict):
    """One ACM operation."""

    event: str
    result: str
    username: NotRequired[str]
    time: str
    target_config: NotRequired[str]


class AcmLogResult(TypedDict):
    """ACM events indexed by printed serial number."""

    events: dict[SequenceNumber, LogEntry]


@register(OS.CISCO_IOSXE, "acm log")
class AcmLogParser(BaseParser[AcmLogResult, "AcmLogResultWithNulls"]):
    """Parse acm log on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> AcmLogResult:
        """Read log entries with or without a username."""
        lines = Lines(output, cls.command)
        lines.expect(
            r"Sno\s+Event\s+Result\s+Username\s+Time\(M/D H:M:S\)\s+Target-config"
        )
        lines.expect(r"[~ ]+")
        events: dict[str, LogEntry] = {}
        while lines.rows:
            row = lines.expect(
                r"(\d+)\s+(\S+)\s+(\S+)\s+(?:(\S+)\s+)?"
                r"(\d+/\d+ \d+:\d+:\d+)(?:\s+(.+))?"
            )
            entry = LogEntry(event=row[2], result=row[3], time=row[5])
            if row[6] and is_reported(row[6]):
                entry["target_config"] = row[6]
            if row[4] and is_reported(row[4]):
                entry["username"] = row[4]
            add(events, row[1], entry, row[0])
        if not events:
            raise ValueError("Missing ACM log entries")
        return {"events": events}
