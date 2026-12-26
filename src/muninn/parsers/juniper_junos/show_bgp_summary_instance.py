"""Parser for 'show bgp summary instance' command on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._bgp_tables import (
    RIB,
    RibPrefixEntry,
    TableEntry,
    path_tables,
    rib_counts,
)
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    TableName,
    counters,
    insert_unique,
    output_lines,
    unwrap,
)
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_bgp_summary_instance import (
        ShowBgpSummaryInstanceResultWithNulls,
    )


class PeerEntry(TypedDict):
    """Schema for a single BGP peer."""

    peer_as: NotRequired[str]
    in_pkt: NotRequired[int]
    out_pkt: NotRequired[int]
    out_queue: NotRequired[int]
    flaps: NotRequired[int]
    last_up_down: NotRequired[str]
    state: NotRequired[str]
    ribs: NotRequired[dict[TableName, RibPrefixEntry]]


class ShowBgpSummaryInstanceResult(TypedDict):
    """Schema for 'show bgp summary instance' parsed output on Juniper Junos.

    Top-level summary fields from the header, plus per-table stats and
    per-peer neighbor entries keyed by peer address.
    """

    threading_mode: NotRequired[str]
    groups: NotRequired[int]
    peers: NotRequired[int]
    down_peers: NotRequired[int]
    tables: NotRequired[dict[TableName, TableEntry]]
    neighbors: NotRequired[dict[NeighborAddress, PeerEntry]]


# --- Header patterns ---
_THREADING_RE = re.compile(r"^Threading mode:\s+(.+)$")
_GROUPS_RE = re.compile(
    rf"Groups:\s+({COUNT})\s+Peers:\s+({COUNT})\s+Down peers:\s+({COUNT})"
)
_PEER_HEADER_RE = re.compile(r"^Peer\s+AS\s+InPkt\b")
_PEER_COLUMNS = (
    rf"(?P<as>\S+)\s+({COUNT})\s+({COUNT})\s+({COUNT})\s+({COUNT})\s+"
    r"(?P<updown>(?:\d+[wd](?:\d+d)?\s+)?\S+)(?:\s+(?P<state>.+))?"
)
_PEER_LINE_RE = re.compile(r"(?P<addr>\S+)\s+" + _PEER_COLUMNS)


def _parse_peers(lines: list[str]) -> dict[str, PeerEntry]:
    neighbors: dict[str, PeerEntry] = {}
    peer = None
    for line in unwrap(lines, r"[\da-fA-F.:]+", _PEER_COLUMNS):
        if m := _PEER_LINE_RE.fullmatch(line):
            peer = cast(
                PeerEntry,
                counters(("in_pkt", "out_pkt", "out_queue", "flaps"), m.groups()[2:6]),
            )
            if populated(m["state"]):
                peer["state"] = m["state"]
            if populated(m["as"]):
                peer["peer_as"] = m["as"]
            if populated(m["updown"]):
                peer["last_up_down"] = m["updown"]
            insert_unique(neighbors, m["addr"], peer, line)
        elif peer is not None and (m := RIB.fullmatch(line)):
            insert_unique(
                peer.setdefault("ribs", {}), m[1], rib_counts(m.groups()[1:]), line
            )
        else:
            raise ValueError(f"Invalid BGP peer row: {line}")
    return neighbors


@register(
    OS.JUNIPER_JUNOS,
    r"show bgp summary instance (?P<instance>[^\s|]+)",
    doc_template="show bgp summary instance <instance>",
)
class ShowBgpSummaryInstanceParser(
    BaseParser["ShowBgpSummaryInstanceResult", "ShowBgpSummaryInstanceResultWithNulls"]
):
    """Parser for 'show bgp summary instance' command on Juniper Junos.

    Parses threading mode, group/peer counts, routing table summaries,
    and per-peer BGP neighbor entries including RIB prefix statistics.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpSummaryInstanceResult:
        """Parse 'show bgp summary instance' output on Juniper Junos.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed BGP summary information.

        Raises:
            ValueError: If required fields (groups/peers header) cannot be parsed.
        """
        lines = output_lines(output)
        threading = _THREADING_RE.fullmatch(lines[0])
        if threading:
            lines.pop(0)
        if not lines or not (m := _GROUPS_RE.fullmatch(lines[0])):
            raise ValueError(f"Invalid BGP summary header: {lines[:1]}")
        result = cast(
            ShowBgpSummaryInstanceResult,
            counters(("groups", "peers", "down_peers"), m.groups()),
        )
        if threading:
            result["threading_mode"] = threading[1]
        start = next(
            (i for i, line in enumerate(lines) if _PEER_HEADER_RE.match(line)),
            len(lines),
        )
        if start > 1:
            result["tables"] = path_tables(lines[1:start])
        if start + 1 < len(lines) or result.get("peers") == 0:
            result["neighbors"] = _parse_peers(lines[start + 1 :])
        return result
