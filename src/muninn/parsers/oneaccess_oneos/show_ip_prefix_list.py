"""Parse OneAccess OneOS 'show ip prefix-list' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    blocks,
    insert,
    lines,
    present,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_ip_prefix_list import (
        ShowIpPrefixListResultWithNulls,
    )

ListName = Annotated[str, SchemaDoc("Prefix list name.")]
Protocol = Annotated[str, SchemaDoc("Routing protocol.")]


class Rule(TypedDict):
    """Prefix match and maximum prefix length."""

    action: str
    prefix: str
    le: NotRequired[int]


class PrefixList(TypedDict):
    """Named prefix list."""

    total_entries: NotRequired[int]
    description: NotRequired[str]
    entries: dict[SequenceNumber, Rule]


class ShowIpPrefixListResult(TypedDict):
    """Prefix lists by protocol, name, and sequence."""

    protocols: dict[Protocol, dict[ListName, PrefixList]]


@register(OS.ONEACCESS_ONEOS, "show ip prefix-list")
class ShowIpPrefixListParser(
    BaseParser[ShowIpPrefixListResult, "ShowIpPrefixListResultWithNulls"]
):
    """Parse 'show ip prefix-list'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ACL, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpPrefixListResult:
        """Read prefix lists by protocol, name, and sequence."""
        result = ShowIpPrefixListResult(protocols={})
        for head, rows in blocks(
            lines(output, cls.command),
            rf"(\S+): ip prefix-list (\S+): ({COUNT}) entr(?:y|ies)",
        ):
            entry = PrefixList(entries={})
            if present(head[3]):
                entry["total_entries"] = int(head[3])
            insert(result["protocols"].setdefault(head[1], {}), head[2], entry, head[0])
            if rows and rows[0].startswith("Description:"):
                description = rows.pop(0).partition(":")[2].strip()
                if present(description):
                    entry["description"] = description
            for row in rows:
                m = require(rf"seq (\d+) (\S+) (\S+)(?: le ({COUNT}))?", row)
                rule = Rule(action=m[2], prefix=m[3])
                if present(m[4]):
                    rule["le"] = int(m[4])
                insert(entry["entries"], m[1], rule, row)
        return result
