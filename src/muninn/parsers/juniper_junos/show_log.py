"""Parse Junos 'show log <filename>' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    match_row,
    output_lines,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_log import ShowLogResultWithNulls


class LogEntry(TypedDict):
    """A timestamped message with its origin."""

    timestamp: str
    hostname: str
    process: str
    pid: NotRequired[int]
    message: str


class ShowLogResult(TypedDict):
    """Log messages in file order."""

    messages: list[LogEntry]


_ROW = re.compile(
    r"(\w{3}\s+\d+\s+\d+:\d\d:\d\d)\s+(\S+)\s+"
    rf"([^\s\[:]+)(?:\[({NUMBER})\])?:\s+(.+)"
)


@register(
    OS.JUNIPER_JUNOS,
    r"show log (?P<filename>[^\s|]+)",
    doc_template="show log <filename>",
)
class ShowLogParser(BaseParser[ShowLogResult, "ShowLogResultWithNulls"]):
    """Parse timestamped Junos log files."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ShowLogResult:
        """Separate the syslog prefix from the complete message text."""
        messages = []
        for line in output_lines(output, r"show log \S+"):
            row = match_row(_ROW, line)
            entry = LogEntry(
                timestamp=row[1], hostname=row[2], process=row[3], message=row[5]
            )
            if populated(row[4]):
                entry["pid"] = int(row[4])
            messages.append(entry)
        return {"messages": messages}
