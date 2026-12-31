"""Parse OneAccess OneOS 'show ip bgp summary' output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    cells,
    insert,
    lines,
    present,
    read_fields,
    table,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_ip_bgp_summary import (
        ShowIpBgpSummaryResultWithNulls,
    )


class Neighbor(TypedDict):
    """BGP neighbor and session state."""

    version: NotRequired[int]
    remote_as: NotRequired[str]
    messages_received: NotRequired[int]
    messages_sent: NotRequired[int]
    table_version: NotRequired[int]
    in_queue: NotRequired[int]
    out_queue: NotRequired[int]
    up_down: NotRequired[str]
    state: NotRequired[str]
    prefixes_received: NotRequired[int]


class Summary(TypedDict):
    """BGP instance summary."""

    router_id: str
    local_as: str
    as_path_entries: NotRequired[int]
    community_entries: NotRequired[int]
    rib_entries: NotRequired[int]
    rib_memory_kib: NotRequired[int]
    peers: NotRequired[int]
    peer_memory_bytes: NotRequired[int]
    neighbors: dict[NeighborAddress, Neighbor]
    total_neighbors: NotRequired[int]


class ShowIpBgpSummaryResult(TypedDict):
    """BGP totals and neighbor counters per routing instance."""

    vrfs: NotRequired[dict[VrfName, Summary]]
    summary: NotRequired[Summary]


_HEADER = (
    rf"BGP router identifier ({IPV4_ADDRESS}), local AS number ([\d.]+),? vrf (\S+)"
)
_STATS = {
    r"(\S+) BGP AS-PATH entries": ("as_path_entries",),
    r"(\S+) BGP community entries": ("community_entries",),
    r"RIB entries (\S+), using (\S+) KiB of memory": ("rib_entries", "rib_memory_kib"),
    r"Peers (\S+), using (\S+) bytes of memory": ("peers", "peer_memory_bytes"),
    r"Total number of neighbors (\S+)": ("total_neighbors",),
}
_KEYS = (
    "version",
    "remote_as",
    "messages_received",
    "messages_sent",
    "table_version",
    "in_queue",
    "out_queue",
    "up_down",
)


def _neighbor(row: str, heading: str) -> tuple[str, Neighbor]:
    address, *values = row.split(maxsplit=9)
    if not IPV4_ADDRESS_RE.fullmatch(address) or len(values) < 7:
        raise ValueError(f"Invalid BGP neighbor: {row}")
    state = heading.index("State/PfxRcd")
    if len(values) == 9 and list(re.finditer(r"\S+", row))[8].start() < state:
        last = values.pop()
    else:
        # The two versions right-align counters at different positions.
        # Recover empty cells without shifting the remaining counters.
        cuts = (
            (16, 27, 35, 43, 52, 57, 62)
            if state == 73
            else (17, 23, 31, 39, 48, 53, 58)
        )
        bounds = (len(address), *cuts, state)
        values = [row[a:b].strip() for a, b in pairwise(bounds)]
        last = row[state:].strip()
        if any(" " in value for value in values):
            raise ValueError(f"Invalid BGP neighbor: {row}")
    entry = cells(
        row, _KEYS, values, {k: int for k in _KEYS if k not in ("remote_as", "up_down")}
    )
    if last.isdecimal():
        entry["prefixes_received"] = int(last)
    elif present(last):
        entry["state"] = last
    return address, cast(Neighbor, entry)


def _summary(header: re.Match[str], rows: list[str]) -> Summary:
    result: dict = {"router_id": header[1], "local_as": header[2], "neighbors": {}}
    numbers = {k: int for keys in _STATS.values() for k in keys}
    while rows and not rows[0].startswith("Neighbor "):
        read_fields(result, rows.pop(0), _STATS, numbers)
    heading = "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd"
    for row in table(rows, heading):
        if row.startswith("Total number"):
            read_fields(result, row, _STATS, numbers)
            continue
        address, entry = _neighbor(row, rows[0])
        insert(result["neighbors"], address, entry, row)
    if not result["neighbors"] and result.get("total_neighbors") != 0:
        raise ValueError(f"Missing BGP peers for {header[0]}")
    return cast(Summary, result)


@register(OS.ONEACCESS_ONEOS, "show ip bgp summary")
class ShowIpBgpSummaryParser(
    BaseParser[ShowIpBgpSummaryResult, "ShowIpBgpSummaryResultWithNulls"]
):
    """Parse 'show ip bgp summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpSummaryResult:
        """Read BGP totals and neighbor counters per routing instance."""
        result: dict = {}
        for header, rows in blocks(lines(output, cls.command), _HEADER):
            summary = _summary(header, rows)
            if present(header[3]):
                insert(result.setdefault("vrfs", {}), header[3], summary, header[0])
            else:
                insert(result, "summary", summary, header[0])
        return cast(ShowIpBgpSummaryResult, result)
