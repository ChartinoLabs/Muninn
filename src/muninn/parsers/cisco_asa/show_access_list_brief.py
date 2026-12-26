"""Parse Cisco ASA ``show access-list brief``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_access_list_brief import (
        ShowAccessListBriefResultWithNulls,
    )


class BriefEntry(TypedDict):
    """Summary and unlabeled hexadecimal words in printed order."""

    elements: int
    name_hash: str
    entries: list[list[str]]


class ShowAccessListBriefResult(TypedDict):
    """Brief access list summaries."""

    access_lists: dict[Annotated[str, SchemaDoc("Access list name.")], BriefEntry]


@register(OS.CISCO_ASA, "show access-list brief")
class ShowAccessListBriefParser(
    BaseParser[ShowAccessListBriefResult, "ShowAccessListBriefResultWithNulls"]
):
    """Parser for Cisco ASA ``show access-list brief``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ACL})

    @classmethod
    def parse(cls, output: str) -> ShowAccessListBriefResult:
        """Parse ``show access-list brief`` CLI output."""
        acls: dict[str, BriefEntry] = {}
        entry = None
        for line in cli_lines(output):
            if m := re.fullmatch(
                r"access-list (\S+); (\d+) elements; name hash: (0x\w+)", line
            ):
                if m[1] in acls:
                    raise ValueError(f"Repeated ACL: {line}")
                entry = acls[m[1]] = BriefEntry(
                    elements=int(m[2]), name_hash=m[3], entries=[]
                )
            elif entry and re.fullmatch(
                r"(?:[a-fA-F0-9]{8}\s+){3}[a-fA-F0-9]{8}", line
            ):
                entry["entries"].append(line.split())
            else:
                raise ValueError(f"Invalid brief ACL row: {line}")
        if not acls or any(not acl["entries"] for acl in acls.values()):
            raise ValueError("Missing brief ACL entries")
        return {"access_lists": acls}
