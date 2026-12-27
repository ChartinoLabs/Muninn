"""Parse 'log print detail' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import entry, lines, pairs

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.log_print_detail import (
        LogPrintDetailResultWithNulls,
    )


class LogEntry(TypedDict):
    """One timestamped log message and its topics."""

    time: str
    topics: list[str]
    message: str


class LogPrintDetailResult(TypedDict):
    """Log messages, including events with the same timestamp."""

    entries: list[LogEntry]


@register(OS.MIKROTIK_ROUTEROS, "log print detail without-paging")
@register(OS.MIKROTIK_ROUTEROS, "log print detail")
class LogPrintDetailParser(
    BaseParser[LogPrintDetailResult, "LogPrintDetailResultWithNulls"]
):
    """Read log events in printed order."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> LogPrintDetailResult:
        """Parse 'log print detail' output."""
        entries = [entry(LogEntry, pairs(line.strip()), line) for line in lines(output)]
        if not entries:
            raise ValueError("No log entries found")
        return {"entries": entries}
