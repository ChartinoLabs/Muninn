"""Parse Brocade NetIron 'show ip route summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    heading,
    insert,
    lines,
    match,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_ip_route_summary import (
        ShowIpRouteSummaryResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Routing protocol or route source.")]
PrefixLength = Annotated[str, SchemaDoc("Prefix length including the slash.")]


class ShowIpRouteSummaryResult(TypedDict):
    """Route totals, protocol and prefix counts, and next-hop table size."""

    total_routes: NotRequired[int]
    protocols: dict[Protocol, int]
    prefixes: dict[PrefixLength, int]
    nexthop_entries: NotRequired[int]


@register(OS.BROCADE_NETIRON, "show ip route summary")
class ShowIpRouteSummaryParser(
    BaseParser[ShowIpRouteSummaryResult, "ShowIpRouteSummaryResultWithNulls"]
):
    """Parse 'show ip route summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRouteSummaryResult:
        """Parse the output of 'show ip route summary'."""
        rows = lines(output, cls.command)
        if len(rows) < 5:
            raise ValueError(f"Incomplete routing summary: {rows}")
        total = match(rf"IP Routing Table - (\d+|{MISSING}) entries", rows[0])
        nexthops = match(rf"Nexthop Table Entry - (\d+|{MISSING}) entries", rows[-1])
        result = ShowIpRouteSummaryResult(protocols={}, prefixes={})
        if populated(total[1]):
            result["total_routes"] = int(total[1])
        if populated(nexthops[1]):
            result["nexthop_entries"] = int(nexthops[1])
        protocols: dict[str, str] = {}
        for pair in rows[1].split(","):
            count, name = match(rf"(\d+|{MISSING})\s+(.+)", pair.strip()).groups()
            insert(protocols, name, count, rows[1])
        result["protocols"] = {k: int(v) for k, v in protocols.items() if populated(v)}
        prefixes: dict[str, str] = {}
        item = rf"(/\d+):\s*(\d+|{MISSING})"
        for row in heading(rows[2:-1], "Number of prefixes:"):
            match(rf"{item}(?:\s+{item})*", row)
            for length, count in re.findall(item, row):
                insert(prefixes, length, count, row)
        result["prefixes"] = {k: int(v) for k, v in prefixes.items() if populated(v)}
        return result
