"""Parse IOS-XR show rcmd ldp event session."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._igp_lines import MISSING, Lines
from ._rcmd import TIME, EventId, heading, rows

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_ldp_event_session import ResultWithNulls


class SessionEvent(TypedDict):
    """LDP session transition."""

    time: str
    type: str
    lsr_id: str
    interface: NotRequired[str]
    address: NotRequired[str]
    state: NotRequired[str]


class Result(TypedDict):
    """Session events by ID."""

    events: dict[EventId, SessionEvent]


@register(OS.CISCO_IOSXR, "show rcmd ldp event session")
class ShowRcmdLdpEventSessionParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd ldp event session."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        heading(lines, "Event ID|Time|Type|LSR ID|Interface|Address|State")
        result = Result(events={})
        pattern = (
            rf"(\d+)\s*\|\s*({TIME})\s*\|\s*([^|]+?)\s*\|\s*(\S+)\s*\|\s*"
            rf"({INTERFACE_NAME}|{MISSING})?\s*\|\s*([^\s|]*)\s*\|\s*([^|]*)"
        )
        for row in rows(lines, pattern):
            event = SessionEvent(time=row[2], type=row[3], lsr_id=row[4])
            if populated(row[5]):
                event["interface"] = canonical_interface_name(row[5], os=OS.CISCO_IOSXR)
            if populated(row[6]):
                event["address"] = row[6]
            if populated(row[7]):
                event["state"] = row[7]
            result["events"][row[1]] = event
        return result
