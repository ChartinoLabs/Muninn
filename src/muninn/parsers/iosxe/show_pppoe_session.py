"""Parse IOS-XE show pppoe session output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._bng import AlignedLines, columns
from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, counter_value
from ._l2vpn import match_columns
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pppoe_session import ShowPppoeSessionResultWithNulls

SessionId = Annotated[str, SchemaDoc("PPPoE session ID on the port.")]
SessionState = Annotated[
    str, SchemaDoc("PPPoE session state as printed in the summary.")
]


class PppoeSession(TypedDict):
    """Two physical rows describe each session."""

    uniq_id: NotRequired[str]
    rem_mac: NotRequired[str]
    loc_mac: NotRequired[str]
    vt: NotRequired[str]
    va: NotRequired[str]
    state: NotRequired[str]
    vlan: NotRequired[int]
    va_st: NotRequired[str]


class ShowPppoeSessionResult(TypedDict):
    """Summary counts and sessions by port and PPPoE SID."""

    client_sessions: NotRequired[int]
    sessions_in_state: NotRequired[dict[SessionState, int]]
    sessions_total: NotRequired[int]
    sessions: dict[InterfaceName, dict[SessionId, PppoeSession]]


_FIRST = (
    rf"\s*(?P<uniq_id>{NUMBER})\s+(\d+)\s+(?P<rem_mac>{MAC_ADDRESS}|{PLACEHOLDER})"
    rf"\s+({INTERFACE_NAME})\s+(?P<vt>{CELL})\s+(?P<va>{CELL})\s+(?P<state>{CELL})"
)
_SECOND = (
    rf"(?P<loc_mac>{MAC_ADDRESS}|{PLACEHOLDER})"
    rf"(?:\s+VLAN:\s+(?P<vlan>{NUMBER}))?(?:\s+(?P<va_st>{CELL}))?"
)


def _summary(lines: Lines) -> ShowPppoeSessionResult:
    result = ShowPppoeSessionResult(sessions={})
    if (count := lines.number(r"(.+) client session")) is not None:
        result["client_sessions"] = count
    while state := lines.take(rf"({NUMBER}) session\s+in (.+) State"):
        if (count := counter_value(state[1], state[0])) is None:
            continue
        add(
            result.setdefault("sessions_in_state", {}),
            state[2],
            count,
            state[0],
        )
    if (total := lines.number(r"(.+) session\s+total")) is not None:
        result["sessions_total"] = total
    return result


@register(OS.CISCO_IOSXE, "show pppoe session")
class ShowPppoeSessionParser(
    BaseParser[ShowPppoeSessionResult, "ShowPppoeSessionResultWithNulls"]
):
    """Parse show pppoe session."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPppoeSessionResult:
        """Read the reported entries."""
        lines = AlignedLines(output, "show pppoe session")
        result = _summary(lines)
        header = lines.expect(r"Uniq ID\s+PPPoE\s+RemMAC\s+Port\s+VT\s+VA\s+State")
        lines.expect(r"SID\s+LocMAC\s+VA-st\s+Type")
        starts = [
            header[0].index(label)
            for label in ("Uniq ID", "PPPoE", "RemMAC", "Port", "VT", "VA", "State")
        ]
        # The VT value is right aligned and can extend left of its label.
        starts[4] -= 2
        while lines.rows:
            first = match_columns(
                re.compile(_FIRST), lines.rows.popleft().rstrip(), starts
            )
            second = lines.expect(_SECOND)
            port = canonical_interface_name(first[4], os=OS.CISCO_IOSXE)
            entry = columns(first, interfaces=("vt", "va"))
            entry.update(columns(second, numbers=("vlan",)))
            add(
                result["sessions"].setdefault(port, {}),
                first[2],
                cast(PppoeSession, entry),
                first[0],
            )
        if not result["sessions"] and result.get("sessions_total") != 0:
            raise ValueError("Missing PPPoE session rows")
        return result
