"""Parse IOS-XR show rcmd interface event."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._igp_lines import Lines
from ._rcmd import TIME, heading, rows

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_interface_event import ResultWithNulls


class Event(TypedDict):
    """Interface event and its protocol."""

    protocol: str
    interface: str
    event_type: str
    time: str
    address: NotRequired[str]


class Result(TypedDict):
    """Interface events by serial number."""

    events: dict[SequenceNumber, Event]


@register(OS.CISCO_IOSXR, "show rcmd interface event")
class ShowRcmdInterfaceEventParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd interface event."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        heading(lines, "S.No.|Protocol|Interface|Event Type|Time|Address")
        result = Result(events={})
        pattern = (
            rf"(\d+)\s*\|\s*(\S+)\s*\|\s*({INTERFACE_NAME})\s*\|\s*([^|]+?)\s*"
            rf"\|\s*({TIME})\s*\|\s*([^\s|]*)"
        )
        for row in rows(lines, pattern):
            event = result["events"][row[1]] = Event(
                protocol=row[2],
                interface=canonical_interface_name(row[3], os=OS.CISCO_IOSXR),
                event_type=row[4],
                time=row[5],
            )
            if populated(row[6]):
                event["address"] = row[6]
        return result
