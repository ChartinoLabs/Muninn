"""Parse IOS-XR show rcmd isis <instance> event prefix [<prefix>]."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import IsisInstance
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import TIME, EventId, heading, instances

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_isis_event_prefix import ResultWithNulls


class Event(TypedDict):
    """One change to a prefix."""

    status: NotRequired[str]
    prefix: str
    trigger_time: str
    priority: str
    path_type: str
    change_type: str
    route: str
    cost: NotRequired[int]


class Result(TypedDict):
    """Prefix events by instance and event ID."""

    instances: dict[IsisInstance, dict[EventId, Event]]


def _table(lines: Lines) -> dict[str, Event]:
    lines.require("Individual Prefix Events")
    lines.require("Legend: # - threshold exceeded")
    heading(
        lines, "Event Id|Prefix|Trigger Time|Priority|Path-Type|Chg-Type|Route|Cost"
    )
    events: dict[str, Event] = {}
    while row := lines.take(
        rf"(#?)\s*(\d+)\s+(\S+/\d+)\s+({TIME})\s+(\S+)\s+(\S+)\s+(\S+)\s+"
        rf"(\S+)\s+{NUMBER}"
    ):
        check_new(events, row[2], row[0])
        event = events[row[2]] = Event(
            prefix=row[3],
            trigger_time=row[4],
            priority=row[5],
            path_type=row[6],
            change_type=row[7],
            route=row[8],
            **numbers(cost=row[9]),
        )
        if row[1]:
            event["status"] = row[1]
    if not events:
        raise ValueError(lines.line or "Missing prefix events")
    return events


@register(
    OS.CISCO_IOSXR,
    r"show rcmd isis (?P<instance>[^\s|]+) event prefix(?: "
    r"(?P<prefix>[\da-f:.]+/\d+))?",
    doc_template="show rcmd isis <instance> event prefix [<prefix>]",
)
class ShowRcmdIsisEventPrefixParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd isis <instance> event prefix [<prefix>]."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        names = instances(lines, r"ISIS process\s*:\s*(\S+)")
        return Result(instances={name: _table(lines) for name in names})
