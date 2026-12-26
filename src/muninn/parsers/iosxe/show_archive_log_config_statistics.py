"""Parse IOS-XE show archive log config statistics output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import counter_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_archive_log_config_statistics import (
        ShowArchiveLogConfigStatisticsResultWithNulls,
    )


class SessionInfo(TypedDict):
    """Configuration session tracking statistics."""

    sessions_tracked: NotRequired[int]
    memory_held_bytes: NotRequired[int]
    total_memory_allocated_bytes: NotRequired[int]
    total_memory_freed_bytes: NotRequired[int]


class LogQueueInfo(TypedDict):
    """Log queue statistics."""

    entries: NotRequired[int]
    memory_held_bytes: NotRequired[int]
    total_memory_allocated_bytes: NotRequired[int]
    total_memory_freed_bytes: NotRequired[int]


class ShowArchiveLogConfigStatisticsResult(TypedDict):
    """Configuration archive memory and counts."""

    session_info: NotRequired[SessionInfo]
    log_queue_info: NotRequired[LogQueueInfo]


_SESSION = {
    "Number of sessions being tracked": "sessions_tracked",
    "Memory being held": "memory_held_bytes",
    "Total memory allocated for session tracking": "total_memory_allocated_bytes",
    "Total memory freed from session tracking": "total_memory_freed_bytes",
}
_QUEUE = {
    "Number of entries in the log-queue": "entries",
    "Memory being held by the log-queue": "memory_held_bytes",
    "Total memory allocated for log entries": "total_memory_allocated_bytes",
    "Total memory freed from log entries": "total_memory_freed_bytes",
}


def _section(lines: Lines, labels: dict[str, str]) -> dict[str, int]:
    rows = []
    while row := lines.take(r"[^:]+:\s*.+"):
        rows.append(row[0].removesuffix(" bytes"))
    if not rows:
        raise ValueError(f"Missing counters: {lines.next_line}")
    return counter_fields(rows, labels)


@register(OS.CISCO_IOSXE, "show archive log config statistics")
class ShowArchiveLogConfigStatisticsParser(
    BaseParser[
        ShowArchiveLogConfigStatisticsResult,
        "ShowArchiveLogConfigStatisticsResultWithNulls",
    ]
):
    """Parse show archive log config statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowArchiveLogConfigStatisticsResult:
        """Read the CLI output."""
        lines = Lines(output, "show archive log config statistics")
        result = ShowArchiveLogConfigStatisticsResult()
        if lines.take("Config Log Session Info:"):
            result["session_info"] = cast(SessionInfo, _section(lines, _SESSION))
        if lines.take("Config Log log-queue Info:"):
            result["log_queue_info"] = cast(LogQueueInfo, _section(lines, _QUEUE))
        lines.finish()
        return result
