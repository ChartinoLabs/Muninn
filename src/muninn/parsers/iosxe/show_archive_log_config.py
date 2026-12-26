"""Parse IOS-XE show archive log config output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_archive_log_config import (
        ShowArchiveLogConfigResultWithNulls,
    )


LogIndex = Annotated[str, SchemaDoc("Configuration log index.")]


class LogEntry(TypedDict):
    """Configuration command and originating session."""

    session: NotRequired[str]
    user: NotRequired[str]
    line: NotRequired[str]
    logged_command: str


class ShowArchiveLogConfigResult(TypedDict):
    """Configuration log entries by index."""

    entries: dict[LogIndex, LogEntry]


@register(OS.CISCO_IOSXE, "show archive log config all")
class ShowArchiveLogConfigParser(
    BaseParser[ShowArchiveLogConfigResult, "ShowArchiveLogConfigResultWithNulls"]
):
    """Parse show archive log config on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowArchiveLogConfigResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        lines.expect(r"idx\s+sess\s+user@line\s+Logged command")
        result = ShowArchiveLogConfigResult(entries={})
        while lines.next_line:
            row = lines.expect(rf"(\d+)\s+(?:{NUMBER}\s+)?(\S*)@(\S*)\s+\|(.+)")
            entry = LogEntry(logged_command=row[5])
            if row[2]:
                entry["session"] = row[2]
            if has_value(row[3]):
                entry["user"] = row[3]
            if has_value(row[4]):
                entry["line"] = row[4]
            add(result["entries"], row[1], entry, row[0])
        if not result["entries"]:
            raise ValueError("Missing configuration log entries")
        return result
