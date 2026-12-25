"""NX-OS standard and expanded community lists."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_community_list import (
        ShowIpCommunityListResultWithNulls,
    )

CommunityListName = Annotated[str, SchemaDoc("Community list name.")]


class CommunityEntry(TypedDict):
    """A sequence matching a quoted expression or individual communities."""

    action: str
    expression: NotRequired[str]
    communities: NotRequired[list[str]]


class CommunityList(TypedDict):
    """One named community list."""

    type: str
    entries: dict[SequenceNumber, CommunityEntry]


class ShowIpCommunityListResult(TypedDict):
    """Community lists by name."""

    community_lists: dict[CommunityListName, CommunityList]


_HEADER = re.compile(r"(\S+) Community List (\S+)")
_RULE = re.compile(r'(\d+)\s+(\S+)\s+(?:"(.+)"|([^"]+))')


@register(OS.CISCO_NXOS, "show ip community-list")
class ShowIpCommunityListParser(
    BaseParser[ShowIpCommunityListResult, "ShowIpCommunityListResultWithNulls"]
):
    """Parse NX-OS community lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpCommunityListResult:
        """Preserve community names and AS numbers as printed."""
        lists: dict[str, CommunityList] = {}
        current: CommunityList | None = None
        for line in lines(output, cls.command):
            if match := _HEADER.fullmatch(line):
                current = CommunityList(type=match[1], entries={})
                insert(lists, match[2], current, line)
            elif current is not None and (match := _RULE.fullmatch(line)):
                rule = CommunityEntry(action=match[2])
                if match[3]:
                    rule["expression"] = match[3]
                elif not placeholder(match[4]):
                    rule["communities"] = match[4].split()
                insert(current["entries"], match[1], rule, line)
            else:
                raise ValueError(f"Invalid community list row: {line}")
        return {"community_lists": lists}
