"""Parse IOS-XE platform software access list summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_access_list_f0_summary import (
        ShowPlatformSoftwareAccessListF0SummaryResultWithNulls,
    )


AccessListName = Annotated[str, SchemaDoc("Access list name.")]


class AccessList(TypedDict):
    """Access list index and download counters."""

    index: NotRequired[int]
    num_ref: NotRequired[int]
    downloaded_aces: NotRequired[int]


class ShowPlatformSoftwareAccessListF0SummaryResult(TypedDict):
    """Access lists on the forwarding processor."""

    access_lists: dict[AccessListName, AccessList]


_ROW = re.compile(rf"(\S+)\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})")


@register(
    OS.CISCO_IOSXE,
    r"show platform software access-list (?P<switch>[^\s|]+)"
    r" (?P<mode>[^\s|]+) F0 summary",
    doc_template="show platform software access-list <switch> <mode> F0 summary",
)
@register(OS.CISCO_IOSXE, "show platform software access-list F0 summary")
class ShowPlatformSoftwareAccessListF0SummaryParser(
    BaseParser[
        ShowPlatformSoftwareAccessListF0SummaryResult,
        "ShowPlatformSoftwareAccessListF0SummaryResultWithNulls",
    ]
):
    """Parse platform software access list summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareAccessListF0SummaryResult:
        """Read software access list summaries from the CLI output."""
        lines = Lines(
            output, r"show platform software access-list (?:\S+ \S+ )?F0 summary"
        )
        heading = lines.expect(r"Access-list\s+(Index)\s+(Num Ref)\s+(Dwnld ACEs)")
        starts = [0, heading.start(1), heading.start(2), heading.start(3)]
        lines.expect("-+")
        entries: dict[str, AccessList] = {}
        while lines.rows:
            line = lines.rows.popleft()
            if re.fullmatch(r"\S+", line) and lines.rows:
                line += " " + lines.rows.popleft()
            row = match_columns(_ROW, line, starts)
            entry = AccessList()
            if not is_unset(row[2]):
                entry["index"] = int(row[2])
            if not is_unset(row[3]):
                entry["num_ref"] = int(row[3])
            if not is_unset(row[4]):
                entry["downloaded_aces"] = int(row[4])
            add(entries, row[1], entry, line)
        if not entries:
            raise ValueError("Missing access lists")
        return ShowPlatformSoftwareAccessListF0SummaryResult(access_lists=entries)
