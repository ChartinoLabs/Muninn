"""Parse Fortinet FortiOS 'get router info bgp summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    match_row,
    number,
    read_row,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_router_info_bgp_summary import (
        GetRouterInfoBgpSummaryResultWithNulls,
    )


class Neighbor(TypedDict, total=False):
    """BGP peer counters and session state."""

    version: int
    remote_as: str
    messages_received: int
    messages_sent: int
    table_version: int
    in_queue: int
    out_queue: int
    up_down: str
    state: str
    prefixes_received: int


class GetRouterInfoBgpSummaryResult(TypedDict, total=False):
    """BGP summary and neighbors by address."""

    router_id: Required[str]
    local_as: Required[str]
    table_version: int
    as_path_entries: int
    community_entries: int
    neighbors: Required[dict[NeighborAddress, Neighbor]]
    total_neighbors: int


_COUNTS: dict[str, tuple[str, ...]] = {
    r"BGP table version is (\S+)": ("table_version",),
    r"(\S+) BGP AS-PATH entries": ("as_path_entries",),
    r"(\S+) BGP community entries": ("community_entries",),
}
_HEADER = "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd"
_COLUMNS = (
    "version",
    "remote_as",
    "messages_received",
    "messages_sent",
    "table_version",
    "in_queue",
    "out_queue",
    "up_down",
    "state",
)


def _neighbor(header: str, row: str) -> tuple[str, Neighbor]:
    parts = row.split(maxsplit=9)
    if 3 <= len(parts) < 10:
        # Numeric columns are right-aligned. Some rows start one space early.
        ends = [m.end() for m in re.finditer(r"\S+", header)]
        shift = row.index(parts[1], len(parts[0])) + len(parts[1]) - ends[1]
        cuts = [end + shift for end in ends[1:8]] + [ends[8] + shift + 1]
        if abs(shift) <= 1 and len(row) >= cuts[-1]:
            parts = [parts[0], parts[1]] + [
                row[a:b].strip()
                for a, b in zip(cuts, cuts[1:] + [len(row)], strict=True)
            ]
    if len(parts) != 10 or not re.fullmatch(IPV4_ADDRESS, parts[0]):
        raise ValueError(f"Invalid BGP summary row: {row}")
    peer = Neighbor()
    for key, value in zip(_COLUMNS, parts[1:], strict=True):
        if not populated(value):
            continue
        if key == "state" and value.isdecimal():
            peer["prefixes_received"] = int(value)
        elif Neighbor.__annotations__[key] is int:
            cast(dict, peer)[key] = number(value, row)
        else:
            cast(dict, peer)[key] = value
    return parts[0], peer


@register(OS.FORTINET_FORTIOS, "get router info bgp summary")
class GetRouterInfoBgpSummaryParser(
    BaseParser[GetRouterInfoBgpSummaryResult, "GetRouterInfoBgpSummaryResultWithNulls"]
):
    """Parse 'get router info bgp summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> GetRouterInfoBgpSummaryResult:
        """Distinguish prefix counts from session states."""
        rows = lines(output, unwrap=True)
        if len(rows) < 3:
            raise ValueError(f"Incomplete BGP summary: {rows}")
        router, local_as = match_row(
            r"BGP router identifier (\S+), local AS number (\S+)", rows[0]
        ).groups()
        result = GetRouterInfoBgpSummaryResult(
            router_id=router,
            local_as=local_as,
            neighbors={},
        )
        i = 1
        while i < len(rows) and read_row(
            cast(dict, result), GetRouterInfoBgpSummaryResult, _COUNTS, rows[i]
        ):
            i += 1
        if i == len(rows) or rows[i].split() != _HEADER.split():
            raise ValueError(f"Invalid BGP summary header: {rows[: i + 1]}")
        total = match_row(r"Total number of neighbors (\S+)", rows[-1])[1]
        if populated(total):
            result["total_neighbors"] = number(total, rows[-1])
        for row in rows[i + 1 : -1]:
            address, peer = _neighbor(rows[i], row)
            insert(result["neighbors"], address, peer, row)
        if not result["neighbors"] and result.get("total_neighbors") != 0:
            raise ValueError(f"Missing neighbors before {rows[-1]}")
        return result
