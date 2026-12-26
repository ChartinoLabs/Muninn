"""Parse IOS-XE L2TP tunnel tables and circuit sessions."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._bng import columns, totals
from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add
from ._l2vpn import match_columns
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2tp import ShowL2tpResultWithNulls

TunnelId = Annotated[str, SchemaDoc("Local tunnel ID.")]
SessionNumber = Annotated[str, SchemaDoc("Local session ID.")]


class L2tpTunnelEntry(TypedDict):
    """Schema for a single VPDN L2TP tunnel."""

    local_tunnel_id: int
    remote_tunnel_id: NotRequired[int]
    remote_name: NotRequired[str]
    state: NotRequired[str]
    remote_address: NotRequired[str]
    session_count: NotRequired[int]
    vpdn_group: NotRequired[str]


class L2tpSessionEntry(TypedDict):
    """Schema for a single VPDN L2TP session."""

    local_id: int
    remote_id: NotRequired[int]
    tunnel_id: NotRequired[int]
    vcid: NotRequired[str]
    circuit: NotRequired[str]
    state: NotRequired[str]
    last_change: NotRequired[str]
    unique_id: NotRequired[int]


class ShowL2tpResult(TypedDict):
    """L2TP summary with tunnel and circuit tables where printed."""

    total_tunnels: NotRequired[int]
    total_sessions: NotRequired[int]
    tunnels: NotRequired[dict[TunnelId, L2tpTunnelEntry]]
    sessions: NotRequired[dict[SessionNumber, L2tpSessionEntry]]


_TUNNEL = (
    rf"(?P<local_tunnel_id>\d+)\s+(?P<remote_tunnel_id>{NUMBER})\s+"
    rf"(?P<remote_name>{CELL})\s+(?P<state>{CELL})\s+"
    rf"(?P<remote_address>{IPV4_ADDRESS}|{PLACEHOLDER})\s+"
    rf"(?P<session_count>{NUMBER})\s+(?P<vpdn_group>{CELL})"
)
_SESSION = (
    rf"(?P<local_id>\d+)\s+(?P<remote_id>{NUMBER})\s+(?P<tunnel_id>{NUMBER})\s+"
    rf"(?:(?P<vcid>{NUMBER}),\s+)?(?P<circuit>{INTERFACE_NAME}|{PLACEHOLDER})\s+"
    rf"(?P<state>{CELL})\s+"
    rf"(?P<last_change>{CELL})\s+(?P<unique_id>{NUMBER})"
)


def _tunnels(lines: Lines, result: ShowL2tpResult, header: str) -> None:
    lines.expect(r"Count\s+VPDN Group")
    entries = result.setdefault("tunnels", {})
    starts = [
        header.index(label)
        for label in (
            "LocTunID",
            "RemTunID",
            "Remote Name",
            "State",
            "Remote Address",
            "Sessn",
            "L2TP",
        )
    ]
    while re.match(r"\d", lines.next_line):
        line = lines.rows.popleft()
        if "  " not in header and len(line.split()) == 6:
            line += " -"
        row = match_columns(re.compile(_TUNNEL), line, starts)
        entry = columns(
            row, numbers=("local_tunnel_id", "remote_tunnel_id", "session_count")
        )
        add(entries, row["local_tunnel_id"], cast(L2tpTunnelEntry, entry), row[0])


def _sessions(lines: Lines, result: ShowL2tpResult, header: str) -> None:
    lines.expect(r"Vcid,\s+Circuit")
    entries = result.setdefault("sessions", {})
    starts = [
        header.index(label)
        for label in (
            "LocID",
            "RemID",
            "TunID",
            "Username",
            "State",
            "Last Chg",
            "Uniq ID",
        )
    ]
    while re.match(r"\d", lines.next_line):
        line = lines.rows.popleft()
        # VCID and circuit share one column, delimited by the comma.
        positions = starts.copy()
        if "," in line:
            positions.insert(4, line.index(",") + 1)
        row = match_columns(re.compile(_SESSION), line, positions)
        entry = columns(
            row,
            numbers=("local_id", "remote_id", "tunnel_id", "unique_id"),
            interfaces=("circuit",),
        )
        add(entries, row["local_id"], cast(L2tpSessionEntry, entry), row[0])


@register(OS.CISCO_IOSXE, "show l2tp")
@register(OS.CISCO_IOSXE, "show l2tp tunnel")
@register(OS.CISCO_IOSXE, "show vpdn tunnel")
class ShowL2tpParser(BaseParser[ShowL2tpResult, "ShowL2tpResultWithNulls"]):
    """Parse L2TP tunnel and session tables keyed by local ID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2tpResult:
        """Read the summary and interleaved tunnel and session tables."""
        lines = Lines(output, r"show (?:l2tp(?: tunnel)?|vpdn tunnel)")
        result = cast(ShowL2tpResult, totals(lines, r"L2TP Tunnel(?: and Session)?"))
        while lines.rows:
            if header := lines.take(
                r"LocTunID\s+RemTunID\s+Remote Name\s+State"
                r"\s+Remote Address\s+Sessn\s+L2TP Class/"
            ):
                _tunnels(lines, result, header[0])
            elif header := lines.take(
                r"LocID\s+RemID\s+TunID\s+Username, Intf/\s+State\s+Last Chg\s+Uniq ID"
            ):
                _sessions(lines, result, header[0])
            else:
                raise ValueError(f"Unexpected L2TP row: {lines.next_line}")
        if not result.get("tunnels") and result.get("total_tunnels") != 0:
            raise ValueError("Missing L2TP tunnels")
        return result
