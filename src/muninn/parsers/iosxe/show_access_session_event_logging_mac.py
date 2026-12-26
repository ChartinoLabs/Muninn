"""Parse show access-session event-logging mac <mac> on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import sparse_row
from muninn.parsers.iosxe._security import Lines, is_reported
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_access_session_event_logging_mac import (
        ShowAccessSessionEventLoggingMacResultWithNulls,
    )


class SessionEvent(TypedDict):
    """Message between session components."""

    timestamp: str
    source: NotRequired[str]
    destination: NotRequired[str]
    message_type: NotRequired[str]
    result: NotRequired[str]


class ShowAccessSessionEventLoggingMacResult(TypedDict):
    """Access session and the events in its log."""

    client_mac: str
    state: str
    count: NotRequired[int]
    id: NotRequired[str]
    events: list[SessionEvent]


@register(
    OS.CISCO_IOSXE,
    rf"show access-session event-logging mac (?P<mac>{MAC_ADDRESS})",
    doc_template="show access-session event-logging mac <mac>",
)
class ShowAccessSessionEventLoggingMacParser(
    BaseParser[
        ShowAccessSessionEventLoggingMacResult,
        "ShowAccessSessionEventLoggingMacResultWithNulls",
    ]
):
    """Parse show access-session event-logging mac <mac> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA, ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ShowAccessSessionEventLoggingMacResult:
        """Read the session header and ordered messages."""
        lines = Lines(
            command_body(
                output, rf"show access-session event-logging mac {MAC_ADDRESS}"
            )
        )
        result = ShowAccessSessionEventLoggingMacResult(
            client_mac=lines.expect(rf"Client-Mac\s*:\s*({MAC_ADDRESS})")[1],
            state=lines.expect(r"State\s*:\s*(.+)")[1],
            events=[],
        )
        if (count := lines.number(r"Count\s*:\s*(.*)")) is not None:
            result["count"] = count
        if identifier := lines.value(r"Id\s*:\s*(\S+)"):
            result["id"] = identifier
        lines.expect(r"Timestamp\s+Src\s+Dest\s+Msg Type\s+Result")
        divider = lines.expect(r"-+(?:\s+-+){4}")[0]
        gaps = tuple(m.start() - 1 for m in re.finditer(r"(?<= )-", divider))
        while lines.rows:
            lines.rows[0] = sparse_row(lines.next_line, gaps)
            row = lines.expect(
                r"(\w+/\d+\s+[\d:]+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?"
            )
            event = SessionEvent(timestamp=row[1])
            if is_reported(row[2]):
                event["source"] = row[2]
            if is_reported(row[3]):
                event["destination"] = row[3]
            if is_reported(row[4]):
                event["message_type"] = row[4]
            if row[5] and is_reported(row[5]):
                event["result"] = row[5]
            result["events"].append(event)
        return result
