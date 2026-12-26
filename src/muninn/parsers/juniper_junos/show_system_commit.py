"""Parse Junos 'show system commit' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._output import (
    insert,
    match_row,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_commit import (
        ShowSystemCommitResultWithNulls,
    )


Revision = Annotated[str, SchemaDoc("Printed commit rollback index.")]


class CommitEntry(TypedDict):
    """Commit time, user, and access method."""

    timestamp: str
    user: str
    via: str


class ShowSystemCommitResult(TypedDict):
    """Configuration commit history by rollback index."""

    commits: dict[Revision, CommitEntry]


_COMMIT = re.compile(
    r"(\d+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \S+)\s+by\s+(\S+)\s+via\s+(.+)"
)


@register(OS.JUNIPER_JUNOS, "show system commit")
class ShowSystemCommitParser(
    BaseParser[ShowSystemCommitResult, "ShowSystemCommitResultWithNulls"]
):
    """Parse Junos commit history."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemCommitResult:
        """Index each configuration revision by its printed number."""
        commits: dict[str, CommitEntry] = {}
        for line in output_lines(output, cls.command):
            row = match_row(_COMMIT, line)
            insert(
                commits,
                row[1],
                CommitEntry(timestamp=row[2], user=row[3], via=row[4]),
                line,
            )
        return {"commits": commits}
