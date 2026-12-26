"""Parse IOS-XE show connection name output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, is_placeholder
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_connection_name import (
        ShowConnectionNameResultWithNulls,
    )

ConnectionId = Annotated[str, SchemaDoc("Connection number.")]
SegmentId = Annotated[str, SchemaDoc("Segment number within a connection.")]


class Segment(TypedDict):
    """An interface and its state or TDM channel information."""

    interface: str
    state: NotRequired[str]
    channel: NotRequired[str]
    tdm_timeslots_in_use: NotRequired[str]
    total_timeslots: NotRequired[int]


class Connection(TypedDict):
    """Named connection with its switching elements and segments."""

    name: str
    description: NotRequired[str]
    current_state: NotRequired[str]
    segments: NotRequired[dict[SegmentId, Segment]]
    internal_switching_elements: NotRequired[str]


class ShowConnectionNameResult(TypedDict):
    """Connection details by connection number."""

    last_clearing_of_qfp_drops_statistics: NotRequired[str]
    connections: dict[ConnectionId, Connection]


def _segment(lines: Lines, row: re.Match[str]) -> Segment:
    entry = Segment(interface=canonical_interface_name(row[2], os=OS.CISCO_IOSXE))
    if row[3] and not is_placeholder(row[3]):
        if row[2].startswith("E1 "):
            entry["channel"] = row[3]
        else:
            entry["state"] = row[3]
    if slots := lines.take(
        rf"TDM timeslots in use:\s*({CELL})(?:\s+\({NUMBER} total\))?"
    ):
        if not is_placeholder(slots[1]):
            entry["tdm_timeslots_in_use"] = slots[1]
        if slots[2]:
            entry["total_timeslots"] = int(slots[2])
    return entry


def _connection(lines: Lines, name: str) -> Connection:
    entry = Connection(name=name)
    if description := lines.value(r"Description:\s*(.*)"):
        entry["description"] = description
    if state := lines.value(r"Current State:\s*(.*)"):
        entry["current_state"] = state
    pattern = rf"Segment (\d+):\s*(E1 \d+/\d+/\d+|{INTERFACE_NAME})(?:\s+(.+))?"
    while row := lines.take(pattern):
        add(entry.setdefault("segments", {}), row[1], _segment(lines, row), row[0])
    if elements := lines.value(r"Internal Switching Elements:\s*(.+)"):
        entry["internal_switching_elements"] = elements
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show connection name (?P<name>[^\s|]+)",
    doc_template="show connection name <name>",
)
@register(OS.CISCO_IOSXE, "show connection name")
class ShowConnectionNameParser(
    BaseParser[ShowConnectionNameResult, "ShowConnectionNameResultWithNulls"]
):
    """Parse show connection name."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowConnectionNameResult:
        """Read show connection name output."""
        lines = Lines(output, r"show connection name(?: \S+)?")
        result = ShowConnectionNameResult(connections={})
        if clearing := lines.value(r"Last clearing of QFP drops statistics\s*:\s*(.+)"):
            result["last_clearing_of_qfp_drops_statistics"] = clearing
        while lines.rows:
            header = lines.expect(r"Connection:\s*(\d+)\s+-\s+(\S+)")
            add(
                result["connections"],
                header[1],
                _connection(lines, header[2]),
                header[0],
            )
        if not result["connections"]:
            raise ValueError("Missing connection details")
        return result
