"""Parse the IOS-XE onboard CLI logging summary."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.tags import ParserTag

from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_rp_clilog import (
        ShowLoggingOnboardRpClilogResultWithNulls,
    )


class CommandEntry(TypedDict):
    """One command and its printed execution count."""

    command: str
    count: NotRequired[int]


class ShowLoggingOnboardRpClilogResult(TypedDict):
    """Command history in printed order, including repeated commands."""

    summary: list[CommandEntry]


_COMMAND = r"show logging onboard rp (?P<rp>[^\s|]+) clilog"


@register(OS.CISCO_IOSXE, _COMMAND, doc_template="show logging onboard rp <rp> clilog")
class ShowLoggingOnboardRpClilogParser(
    BaseParser[
        ShowLoggingOnboardRpClilogResult, "ShowLoggingOnboardRpClilogResultWithNulls"
    ]
):
    """Read the command summary without aggregating separate rows."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardRpClilogResult:
        """Keep even identical successive command entries."""
        lines = Lines(output, _COMMAND)
        lines.expect(SEPARATOR_DASH)
        lines.expect("CLI LOGGING SUMMARY INFORMATION")
        lines.expect(SEPARATOR_DASH)
        lines.expect(r"COUNT\s+COMMAND")
        lines.expect(SEPARATOR_DASH)
        summary: list[CommandEntry] = []
        while row := lines.take(rf"{NUMBER}\s+(.+)"):
            entry: CommandEntry = {"command": row[2]}
            if row[1]:
                entry["count"] = int(row[1])
            summary.append(entry)
        lines.expect(SEPARATOR_DASH)
        lines.finish()
        if not summary:
            raise ValueError("Missing CLI logging summary")
        return {"summary": summary}
