"""Parse show archive config incremental-diffs <file> on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import report_rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_archive_config_incremental_diffs import (
        ShowArchiveConfigIncrementalDiffsResultWithNulls,
    )


class ShowArchiveConfigIncrementalDiffsResult(TypedDict):
    """List of incremental configuration commands."""

    commands: list[str]


@register(
    OS.CISCO_IOSXE,
    r"show archive config incremental-diffs (?P<file>[^\s|]+)",
    doc_template="show archive config incremental-diffs <file>",
)
class ShowArchiveConfigIncrementalDiffsParser(
    BaseParser[
        ShowArchiveConfigIncrementalDiffsResult,
        "ShowArchiveConfigIncrementalDiffsResultWithNulls",
    ]
):
    """Parse show archive config incremental-diffs <file> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowArchiveConfigIncrementalDiffsResult:
        """Keep command order and subcommand indentation."""
        rows = report_rows(output, r"show archive config incremental-diffs \S+")
        header = rows.popleft().strip()
        if header != "!List of Commands:" or not rows:
            raise ValueError(f"Expected incremental commands: {header}")
        return {"commands": [line.rstrip() for line in rows]}
