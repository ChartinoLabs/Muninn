"""Parse OneAccess OneOS 'show ip as-path-access-list' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines
from muninn.parsers.oneaccess_oneos._oneos_fields import blocks, insert, require
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_ip_as_path_access_list import (
        ShowIpAsPathAccessListResultWithNulls,
    )

ListName = Annotated[str, SchemaDoc("AS path access list name.")]


class Rule(TypedDict):
    """AS path filter."""

    action: str
    expression: str


class ShowIpAsPathAccessListResult(TypedDict):
    """AS path expressions in evaluation order."""

    access_lists: dict[ListName, list[Rule]]


@register(OS.ONEACCESS_ONEOS, "show ip as-path-access-list")
class ShowIpAsPathAccessListParser(
    BaseParser[ShowIpAsPathAccessListResult, "ShowIpAsPathAccessListResultWithNulls"]
):
    """Parse 'show ip as-path-access-list'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ACL})

    @classmethod
    def parse(cls, output: str) -> ShowIpAsPathAccessListResult:
        """Read AS path expressions in evaluation order."""
        lists: dict[str, list[Rule]] = {}
        data = cli_lines(output, cls.command)
        for head, rows in blocks(data, r"AS path access list (\S+)"):
            rules: list[Rule] = []
            for row in rows:
                match = require(r"\s+(permit|deny)\s+(.+)", row)
                rules.append(Rule(action=match[1], expression=match[2]))
            if not rules:
                raise ValueError(f"Empty list: {head[0]}")
            insert(lists, head[1], rules, head[0])
        return {"access_lists": lists}
