"""Parse IOS-XE static next-hop IP fast reroute tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import Lines, table_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_adjacency_nexthop_ipfrr import (
        ShowPlatformSoftwareAdjacencyNexthopIpfrrResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Next-hop protocol.")]
AdjacencyId = Annotated[
    str, SchemaDoc("Adjacency ID as printed, including hex digits.")
]


class NextHop(TypedDict, total=False):
    """Next-hop addressing and IP FRR flags."""

    primary: bool
    ifnum: int
    address: str
    adjacency_flag: Annotated[str, SchemaDoc("Adjacency marker following the address.")]
    index: int
    downloaded: int
    resolution: int
    interface: str


class ShowPlatformSoftwareAdjacencyNexthopIpfrrResult(TypedDict):
    """Next hops by protocol and adjacency ID, with resolution statistics."""

    protocols: dict[Protocol, dict[AdjacencyId, NextHop]]
    resolution_in_seconds: NotRequired[int]
    total_nexthop_adjacency_triggered: NotRequired[int]


_ROW = rf"(\*?)([^\s*]+)\s+(\S+)\s+(?:({NUMBER})\s+)?(\S+?)([+=-])(\s+.+)"
_COUNTERS = rf"({NUMBER})\s+({NUMBER})\s+({NUMBER})\s+({CELL})"


def _next_hop(row: re.Match[str], heading: str) -> NextHop:
    # The IPv6 address shifts all four trailing columns by the same amount.
    values = table_fields(row[7], heading)
    tail = re.fullmatch(_COUNTERS, " ".join(value or "-" for value in values))
    if not tail:
        raise ValueError(f"Invalid next-hop counters: {row[0]}")
    hop = NextHop(adjacency_flag=row[6])
    if row[1]:
        hop["primary"] = True
    if row[4] and not is_placeholder(row[4]):
        hop["ifnum"] = int(row[4])
    if not is_placeholder(row[5]):
        hop["address"] = row[5]
    if not is_placeholder(tail[1]):
        hop["index"] = int(tail[1])
    if not is_placeholder(tail[2]):
        hop["downloaded"] = int(tail[2])
    if not is_placeholder(tail[3]):
        hop["resolution"] = int(tail[3])
    if not is_placeholder(tail[4]):
        hop["interface"] = canonical_interface_name(tail[4], os=OS.CISCO_IOSXE)
    return hop


@register(OS.CISCO_IOSXE, "show platform software adjacency nexthop-ipfrr")
class ShowPlatformSoftwareAdjacencyNexthopIpfrrParser(
    BaseParser[
        ShowPlatformSoftwareAdjacencyNexthopIpfrrResult,
        "ShowPlatformSoftwareAdjacencyNexthopIpfrrResultWithNulls",
    ]
):
    """Read static next-hop IP fast reroute tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareAdjacencyNexthopIpfrrResult:
        """Parse static next-hop IP fast reroute tables."""
        lines = Lines(output, "show platform software adjacency nexthop-ipfrr")
        lines.expect("Static Nexthop IP Fast ReRoute:")
        lines.expect(r"Flags: \* Primary, - No Adjacency, = Incomplete Adjacency")
        lines.expect(r"\+ Adjacency, DL: Adjacency Downloaded")
        lines.expect("Res: Adjacency Resolution, Idx: IPFRR Adjacency Index")
        header = lines.expect(
            r"Protocol\s+Adj-ID\s+Ifnum\s+Address (\s*Idx\s+DL\s+Res\s+Interface)"
        )
        result = ShowPlatformSoftwareAdjacencyNexthopIpfrrResult(protocols={})
        while row := lines.take(_ROW):
            add(
                result["protocols"].setdefault(row[2], {}),
                row[3],
                _next_hop(row, header[1]),
                row[0],
            )
        delay = lines.number(r"Static nexthop resolution will be triggered in (.+) sec")
        if delay is not None:
            result["resolution_in_seconds"] = delay
        total = lines.number(r"Total nexthop adjacency triggered (.+)")
        if total is not None:
            result["total_nexthop_adjacency_triggered"] = total
        if lines.rows or not result["protocols"]:
            raise ValueError(f"Invalid next-hop table: {lines.next_line}")
        return result
