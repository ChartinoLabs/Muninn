"""Parse 'show logging onboard switch <switch> clilog' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._logging_onboard import table_rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_switch_clilog import (
        ShowLoggingOnboardSwitchClilogResultWithNulls,
    )


class CommandEntry(TypedDict):
    """Command and count in a single log entry."""

    count: NotRequired[int]
    command: str


class ShowLoggingOnboardSwitchClilogResult(TypedDict):
    """Ordered log entries, including repeated commands."""

    summary: list[CommandEntry]


@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) clilog",
    doc_template="show logging onboard switch <switch> clilog",
)
class ShowLoggingOnboardSwitchClilogParser(
    BaseParser[
        ShowLoggingOnboardSwitchClilogResult,
        "ShowLoggingOnboardSwitchClilogResultWithNulls",
    ]
):
    """Read the switch CLI log summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardSwitchClilogResult:
        """Keep repeated commands in their original order."""
        rows = table_rows(output, "CLI LOGGING SUMMARY INFORMATION", "COUNT COMMAND")
        summary: list[CommandEntry] = []
        for line in rows:
            row = re.fullmatch(rf"({NUMBER})\s+(.+)", line)
            if not row:
                raise ValueError(f"Invalid command log entry: {line}")
            entry = CommandEntry(command=row[2])
            if not is_unset(row[1]):
                entry["count"] = int(row[1])
            summary.append(entry)
        return {"summary": summary}
