"""NX-OS IP prefix lists."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_prefix_list import ShowIpPrefixListResultWithNulls

PrefixListName = Annotated[str, SchemaDoc("Prefix list name.")]


class PrefixEntry(TypedDict):
    """A prefix and its optional length constraints."""

    action: str
    prefix: str
    ge: NotRequired[int]
    le: NotRequired[int]
    eq: NotRequired[int]


class PrefixList(TypedDict):
    """Reported entry count and rules by sequence number."""

    entry_count: NotRequired[int]
    entries: dict[SequenceNumber, PrefixEntry]


class ShowIpPrefixListResult(TypedDict):
    """Prefix lists by address family and name."""

    address_families: dict[AddressFamily, dict[PrefixListName, PrefixList]]


_HEADER = re.compile(r"(\S+) prefix-list (\S+): (\S+) entr(?:y|ies)")
_RULE = re.compile(
    r"seq (\d+) (\S+) (\S+/\d+)(?:(?: ge (\S+))?(?: le (\S+))?| eq (\S+))"
)


def _rule(match: re.Match[str]) -> PrefixEntry:
    rule = PrefixEntry(action=match[2], prefix=match[3])
    bounds = counts(
        ("ge", "le", "eq"), [value or "" for value in match.groups()[3:]], match[0]
    )
    if "ge" in bounds:
        rule["ge"] = bounds["ge"]
    if "le" in bounds:
        rule["le"] = bounds["le"]
    if "eq" in bounds:
        rule["eq"] = bounds["eq"]
    return rule


@register(OS.CISCO_NXOS, "show ip prefix-list")
class ShowIpPrefixListParser(
    BaseParser[ShowIpPrefixListResult, "ShowIpPrefixListResultWithNulls"]
):
    """Parse NX-OS prefix lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpPrefixListResult:
        """Keep the printed count separate from the sequence numbers."""
        families: dict[str, dict[str, PrefixList]] = {}
        current: PrefixList | None = None
        for line in lines(output, cls.command):
            if match := _HEADER.fullmatch(line):
                current = PrefixList(entries={})
                fields = counts(("entry_count",), [match[3]], line)
                if "entry_count" in fields:
                    current["entry_count"] = fields["entry_count"]
                insert(families.setdefault(match[1], {}), match[2], current, line)
            elif current is not None and (match := _RULE.fullmatch(line)):
                insert(current["entries"], match[1], _rule(match), line)
            else:
                raise ValueError(f"Invalid prefix list row: {line}")
        return {"address_families": families}
