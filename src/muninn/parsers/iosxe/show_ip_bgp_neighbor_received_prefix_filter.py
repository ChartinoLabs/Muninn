"""Parse IOS-XE show ip bgp neighbors received prefix-filter output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._security import IP_ADDRESS, NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_neighbor_received_prefix_filter import (
        ShowIpBgpNeighborReceivedPrefixFilterResultWithNulls,
    )


ListName = Annotated[str, SchemaDoc("Received IP prefix list name.")]


class Rule(TypedDict):
    """Action and prefix for a sequence number."""

    action: str
    prefix: str


class PrefixList(TypedDict):
    """Reported size and sequence entries."""

    total_entries: NotRequired[int]
    entries: dict[SequenceNumber, Rule]


class ShowIpBgpNeighborReceivedPrefixFilterResult(TypedDict):
    """Received prefix lists by address family and name."""

    address_families: dict[AddressFamily, dict[ListName, PrefixList]]


def _prefix_list(count: str | None, rows: list[str]) -> PrefixList:
    entry = PrefixList(entries={})
    if count:
        entry["total_entries"] = int(count)
    for line in rows:
        if not (row := re.fullmatch(rf"seq (\d+) (\S+) ({IP_ADDRESS}/\d+)", line)):
            raise ValueError(f"Invalid prefix filter: {line}")
        add(entry["entries"], row[1], Rule(action=row[2], prefix=row[3]), line)
    if count != "0" and not rows:
        raise ValueError("Missing prefix list entries")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show ip bgp neighbors (?P<neighbor>[\da-f:.]+) received prefix-filter",
    doc_template="show ip bgp neighbors <neighbor> received prefix-filter",
)
class ShowIpBgpNeighborReceivedPrefixFilterParser(
    BaseParser[
        ShowIpBgpNeighborReceivedPrefixFilterResult,
        "ShowIpBgpNeighborReceivedPrefixFilterResultWithNulls",
    ]
):
    """Read a neighbor's received prefix filters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpNeighborReceivedPrefixFilterResult:
        """Parse show ip bgp neighbors received prefix-filter output."""
        result = ShowIpBgpNeighborReceivedPrefixFilterResult(address_families={})
        for family, body in blocks(cli_lines(output), r"Address family: (.+)"):
            lists: dict[str, PrefixList] = {}
            add(result["address_families"], family[1], lists, family[0])
            for header, rows in blocks(
                body, rf"ip prefix-list (\S+): {NUMBER} entr(?:y|ies)"
            ):
                add(lists, header[1], _prefix_list(header[2], rows), header[0])
            if not lists:
                raise ValueError(f"Missing prefix lists: {family[0]}")
        if not result["address_families"]:
            raise ValueError("Missing address families")
        return result
