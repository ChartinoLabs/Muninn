"""Parse HP Comware 'display bgp peer ipv4' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import (
    cells,
    columns,
    insert,
    lines,
    table,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_bgp_peer_ipv4 import (
        DisplayBgpPeerIpv4ResultWithNulls,
    )


class Peer(TypedDict, total=False):
    """BGP session state and counters."""

    remote_as: str
    messages_received: int
    messages_sent: int
    out_queue: int
    prefixes_received: int
    up_down: str
    state: str


class DisplayBgpPeerIpv4Result(TypedDict):
    """Local BGP information, totals, and peer table."""

    local_router_id: NotRequired[str]
    local_as: NotRequired[str]
    total_peers: NotRequired[int]
    established_peers: NotRequired[int]
    peers: dict[NeighborAddress, Peer]


_COUNTERS = ("messages_received", "messages_sent", "out_queue", "prefixes_received")
_KEYS = ("remote_as", *_COUNTERS, "up_down", "state")
_SUMMARY = (
    (r"BGP local router ID:\s*(\S+)", ("local_router_id",)),
    (r"Local AS number:\s*(\S+)", ("local_as",)),
    (
        r"Total number of peers:\s*(\S+)\s+Peers in established state:\s*(\S+)",
        ("total_peers", "established_peers"),
    ),
)


def _summary(rows: list[str]) -> DisplayBgpPeerIpv4Result:
    result: dict = {"peers": {}}
    for pattern, keys in _SUMMARY:
        if rows and (match := re.fullmatch(pattern, rows[0])):
            result.update(
                cells(
                    rows.pop(0),
                    keys,
                    match.groups(),
                    numbers=("total_peers", "established_peers"),
                )
            )
    if rows and rows[0] == "* - Dynamically created peer":
        rows.pop(0)
    return cast(DisplayBgpPeerIpv4Result, result)


def _peer(row: str, header: str) -> tuple[str, Peer]:
    address, *values = row.split(maxsplit=7)
    if not re.fullmatch(IPV4_ADDRESS, address) or len(values) < 2:
        raise ValueError(f"Invalid BGP peer: {row}")
    # Counters are right-aligned. Sanitized peer addresses can shift the
    # whole group, so measure the remaining widths from the AS column.
    ends = [m.end() for m in re.finditer(r"\S+", header)][1:6]
    offset = row.index(values[0], len(address)) + len(values[0]) - ends[0]
    cuts = [end + offset for end in ends]
    state = header.index("State") + offset
    if (
        len(values) < 7
        or any(populated(value) and not value.isdecimal() for value in values[1:5])
        or row[cuts[-1] : state].isspace()
    ):
        values = columns(row, [len(address), *cuts, state])
        if any(" " in field for field in values[:-1]) or not any(values[-2:]):
            raise ValueError(f"Invalid BGP peer: {row}")
    return address, cast(Peer, cells(row, _KEYS, values, numbers=_COUNTERS))


@register(OS.HP_COMWARE, "display bgp peer ipv4")
class DisplayBgpPeerIpv4Parser(
    BaseParser[DisplayBgpPeerIpv4Result, "DisplayBgpPeerIpv4ResultWithNulls"]
):
    """Parse 'display bgp peer ipv4'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> DisplayBgpPeerIpv4Result:
        """Parse the output of 'display bgp peer ipv4'."""
        rows = lines(output)
        result = _summary(rows)
        for row in table(rows, "Peer AS MsgRcvd MsgSent OutQ PrefRcv Up/Down State"):
            address, entry = _peer(row, rows[0])
            insert(result["peers"], address, entry, row)
        return result
