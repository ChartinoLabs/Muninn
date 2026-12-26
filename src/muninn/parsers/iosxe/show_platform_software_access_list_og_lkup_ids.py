"""Parse IOS-XE access list object group lookup IDs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._platform_access_list import access_list_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_access_list_og_lkup_ids import (
        ShowPlatformSoftwareAccessListOgLkupIdsResultWithNulls,
    )


AccessListName = Annotated[str, SchemaDoc("Access list name or number.")]


class AccessList(TypedDict, total=False):
    """Index and source and destination lookup IDs."""

    index: int
    src_lkup_id: str
    dst_lkup_id: str


class ShowPlatformSoftwareAccessListOgLkupIdsResult(TypedDict):
    """Access lists by name."""

    access_lists: dict[AccessListName, AccessList]


_LOOKUP = rf"(?:0x[0-9a-fA-F]+|{PLACEHOLDER})"
_ROW = re.compile(rf"(\S+)\s+({NUMBER})\s+({_LOOKUP})\s+({_LOOKUP})")


@register(
    OS.CISCO_IOSXE,
    r"show platform software access-list (?P<location>\S+) "
    r"(?P<switch>\S+) fp (?P<role>\S+) og-lkup-ids",
    doc_template="show platform software access-list <location> "
    "<switch> fp <role> og-lkup-ids",
)
class ShowPlatformSoftwareAccessListOgLkupIdsParser(
    BaseParser[
        ShowPlatformSoftwareAccessListOgLkupIdsResult,
        "ShowPlatformSoftwareAccessListOgLkupIdsResultWithNulls",
    ]
):
    """Read access list object group lookup IDs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareAccessListOgLkupIdsResult:
        """Parse access list object group lookup IDs."""
        entries: dict[str, AccessList] = {}
        for row in access_list_rows(
            output,
            r"\S+ \S+ fp \S+ og-lkup-ids",
            r"(src lkup id)\s+(dst lkup id)",
            _ROW,
        ):
            entry = AccessList()
            if not is_placeholder(row[2]):
                entry["index"] = int(row[2])
            if not is_placeholder(row[3]):
                entry["src_lkup_id"] = row[3]
            if not is_placeholder(row[4]):
                entry["dst_lkup_id"] = row[4]
            add(entries, row[1], entry, row[0])
        if not entries:
            raise ValueError("Missing access list rows")
        return ShowPlatformSoftwareAccessListOgLkupIdsResult(access_lists=entries)
