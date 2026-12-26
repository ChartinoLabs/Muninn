"""Parse IOS-XE show l2tp session packets output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._bng import columns, totals
from ._cli import NUMBER
from ._fields import add
from ._l2vpn import match_columns
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2tp_session_packets import (
        ShowL2tpSessionPacketsResultWithNulls,
    )

SessionId = Annotated[str, SchemaDoc("Local L2TP session ID.")]


class SessionPackets(TypedDict):
    """Packet and byte counters for one local session."""

    remote_id: NotRequired[int]
    tunnel_id: NotRequired[int]
    pkts_in: NotRequired[int]
    pkts_out: NotRequired[int]
    bytes_in: NotRequired[int]
    bytes_out: NotRequired[int]


class ShowL2tpSessionPacketsResult(TypedDict):
    """Session counters with the overall totals, including for a VCID lookup."""

    total_tunnels: NotRequired[int]
    total_sessions: NotRequired[int]
    sessions: dict[SessionId, SessionPackets]


_ROW = (
    rf"(\d+)\s+(?P<remote_id>{NUMBER})\s+(?P<tunnel_id>{NUMBER})\s+"
    rf"(?P<pkts_in>{NUMBER})\s+(?P<pkts_out>{NUMBER})\s+"
    rf"(?P<bytes_in>{NUMBER})\s+(?P<bytes_out>{NUMBER})"
)


@register(
    OS.CISCO_IOSXE,
    r"show l2tp session packets vcid (?P<vcid>\d+)",
    doc_template="show l2tp session packets vcid <vcid>",
)
@register(OS.CISCO_IOSXE, "show l2tp session packets")
class ShowL2tpSessionPacketsParser(
    BaseParser[ShowL2tpSessionPacketsResult, "ShowL2tpSessionPacketsResultWithNulls"]
):
    """Parse show l2tp session packets."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2tpSessionPacketsResult:
        """Read the reported entries."""
        lines = Lines(output, r"show l2tp session packets(?: vcid \d+)?")
        result = cast(ShowL2tpSessionPacketsResult, totals(lines, "L2TP Session"))
        header = lines.expect(
            r"LocID\s+RemID\s+TunID\s+Pkts-In\s+Pkts-Out\s+Bytes-In\s+Bytes-Out"
        )
        starts = [token.start() for token in re.finditer(r"\S+", header[0])]
        sessions: dict[str, SessionPackets] = {}
        while lines.rows:
            row = match_columns(re.compile(_ROW), lines.rows.popleft(), starts)
            entry = columns(row, numbers=tuple(row.groupdict()))
            add(sessions, row[1], cast(SessionPackets, entry), row[0])
        if not sessions and result.get("total_sessions") != 0:
            raise ValueError("Missing L2TP packet rows")
        result["sessions"] = sessions
        return result
