"""Parse Huawei VRP 'display bgp peer' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.huawei_vrp._vrp_fields import insert, lines, paired_fields
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_bgp_peer import DisplayBgpPeerResultWithNulls


class Peer(TypedDict, total=False):
    """Session state and peer counters."""

    version: int
    remote_as: str
    messages_received: int
    messages_sent: int
    out_queue: int
    up_down: str
    state: str
    prefixes_received: int


class DisplayBgpPeerResult(TypedDict):
    """Local BGP information, peer counts and peer table."""

    local_router_id: NotRequired[str]
    local_as: NotRequired[str]
    total_peers: NotRequired[int]
    established_peers: NotRequired[int]
    dynamic_peers: NotRequired[int]
    peers: dict[NeighborAddress, Peer]


_LABELS = {
    "BGP local router ID": "local_router_id",
    "BGP Local router ID": "local_router_id",
    "Local AS number": "local_as",
    "local AS number": "local_as",
    "Total number of peers": "total_peers",
    "Peers in established state": "established_peers",
    "Total number of dynamic peers": "dynamic_peers",
}
_HEADER = "Peer V AS MsgRcvd MsgSent OutQ Up/Down State PrefRcv"
_KEYS = (
    "version",
    "remote_as",
    "messages_received",
    "messages_sent",
    "out_queue",
    "up_down",
    "state",
    "prefixes_received",
)


def _peer(peers: dict[str, Peer], row: str, heading: str) -> None:
    # Keep a parenthesized state reason in the same column.
    address, *values = re.split(r"\s+(?!\(|[^()]*\))", row)
    # A session without a prefix count can end in an overlong state.
    no_prefix = (
        len(values) == 7 and populated(values[-1]) and not values[-1].isdecimal()
    )
    if len(values) < len(_KEYS) and not no_prefix:
        # The version and all subsequent cells are right-aligned.
        ends = [m.end() for m in re.finditer(r"\S+", heading)][1:]
        if len(address) < ends[0] and len(row) > ends[4]:
            values = [
                row[a:b].strip()
                for a, b in zip([len(address), *ends[:-1]], ends, strict=True)
            ]
            if row[ends[-1] :].strip() or any(" " in v for v in values[:6]):
                raise ValueError(f"Invalid BGP peer: {row}")
    if not re.fullmatch(r"[\da-fA-F.:]+", address) or len(values) not in (7, 8):
        raise ValueError(f"Invalid BGP peer: {row}")
    entry: dict[str, str | int] = {}
    for key, value in zip(_KEYS[: len(values)], values, strict=True):
        if not populated(value):
            continue
        if key in ("remote_as", "up_down", "state"):
            entry[key] = value
        elif value.isdecimal():
            entry[key] = int(value)
        else:
            raise ValueError(f"Invalid peer counter: {row}")
    insert(peers, address, cast(Peer, entry), row)


@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) (?P<vrf_type>[^\s|]+) peer",
    doc_template="display bgp <address-family> <vrf-type> peer",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) vpn-instance (?P<vrf>[^\s|]+) peer",
    doc_template="display bgp <address-family> vpn-instance <vrf> peer",
)
@register(
    OS.HUAWEI_VRP,
    r"display bgp (?P<address_family>[^\s|]+) peer",
    doc_template="display bgp <address-family> peer",
)
@register(OS.HUAWEI_VRP, "display bgp peer")
class DisplayBgpPeerParser(
    BaseParser[DisplayBgpPeerResult, "DisplayBgpPeerResultWithNulls"]
):
    """Parse 'display bgp peer'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> DisplayBgpPeerResult:
        """Parse the output of 'display bgp peer'."""
        rows = lines(output, aligned=True)
        if rows[0].strip() == "Status codes: * - Dynamic":
            rows.pop(0)
        start = next(
            (i for i, row in enumerate(rows) if " ".join(row.split()) == _HEADER), None
        )
        if start is None:
            raise ValueError(f"Missing BGP peer heading: {rows}")
        result = cast(
            DisplayBgpPeerResult,
            paired_fields(
                [row.strip() for row in rows[:start]],
                _LABELS,
                numbers=("total_peers", "established_peers", "dynamic_peers"),
            ),
        )
        result["peers"] = {}
        for row in unwrap_names(rows[start + 1 :]):
            _peer(result["peers"], row.strip(), rows[start].strip())
        if not result["peers"] and result.get("total_peers") != 0:
            raise ValueError("Missing BGP peer rows")
        return result
