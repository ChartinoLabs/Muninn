"""Parse IOS-XE access list summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._platform_access_list import access_list_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_access_list_summary import (
        ShowPlatformSoftwareAccessListSummaryResultWithNulls,
    )


AccessListName = Annotated[str, SchemaDoc("Access list name or number.")]


class AccessList(TypedDict, total=False):
    """Index and reference and entry counts."""

    index: int
    num_ref: int
    num_aces: int


class ShowPlatformSoftwareAccessListSummaryResult(TypedDict):
    """Access lists by name."""

    access_lists: dict[AccessListName, AccessList]


_ROW = re.compile(rf"(\S+)\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})")


@register(
    OS.CISCO_IOSXE,
    r"show platform software access-list (?P<processor>\S+) (?P<role>\S+) summary",
    doc_template="show platform software access-list <processor> <role> summary",
)
class ShowPlatformSoftwareAccessListSummaryParser(
    BaseParser[
        ShowPlatformSoftwareAccessListSummaryResult,
        "ShowPlatformSoftwareAccessListSummaryResultWithNulls",
    ]
):
    """Read access list summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareAccessListSummaryResult:
        """Parse access list summaries."""
        entries: dict[str, AccessList] = {}
        for row in access_list_rows(
            output, r"\S+ \S+ summary", r"(Num Ref)\s+(Num ACEs)", _ROW
        ):
            entry = AccessList()
            if not is_placeholder(row[2]):
                entry["index"] = int(row[2])
            if not is_placeholder(row[3]):
                entry["num_ref"] = int(row[3])
            if not is_placeholder(row[4]):
                entry["num_aces"] = int(row[4])
            add(entries, row[1], entry, row[0])
        if not entries:
            raise ValueError("Missing access list rows")
        return ShowPlatformSoftwareAccessListSummaryResult(access_lists=entries)
