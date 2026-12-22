"""Parse IOS-XR show isis [instance <instance>] spf-log."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_spf_log import ResultWithNulls

InstanceId = Annotated[str, SchemaDoc("IS-IS instance name or number.")]
LevelNumber = Annotated[str, SchemaDoc("IS-IS level number, such as `1` or `2`.")]
EventDate = Annotated[
    str, SchemaDoc("Date from the log heading, including the day of the week.")
]
EventTime = Annotated[str, SchemaDoc("Time of day including milliseconds.")]


class Event(TypedDict):
    """An IS-IS log event."""

    trigger_count: int
    triggers: list[str]
    calculation_type: str
    time_ms: int
    total_nodes: int
    first_trigger_lsp: NotRequired[str]


class Result(TypedDict):
    """Events by instance, level, topology, date and time."""

    instances: dict[
        InstanceId,
        dict[LevelNumber, dict[AddressFamily, dict[EventDate, dict[EventTime, Event]]]],
    ]


def _event(line: str) -> Event:
    _, kind, time, nodes, count, *items = line.split()
    event = Event(
        calculation_type=kind,
        time_ms=int(time),
        total_nodes=int(nodes),
        trigger_count=int(count),
        triggers=items,
    )
    if items and re.search(r"\.[\da-fA-F]+-[\da-fA-F]+$", items[0]):
        event["first_trigger_lsp"] = items.pop(0)
    if not items:
        raise ValueError(line)
    return event


@register(
    OS.CISCO_IOSXR,
    r"show isis(?: instance (?P<instance>\S+))? spf-log",
    doc_template="show isis [instance <instance>] spf-log",
)
class ShowIsisSpfLogParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show isis [instance <instance>] spf-log."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.ISIS}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(instances={})
        dates = None
        events = None
        event = None
        for raw in output.splitlines():
            line = raw.strip()
            if m := re.fullmatch(
                r"IS-IS (\S+) Level (\d+) (.+) Route Calculation Log", line
            ):
                dates = (
                    result["instances"]
                    .setdefault(m[1], {})
                    .setdefault(m[2], {})
                    .setdefault(m[3], {})
                )
                events = None
                event = None
            elif dates is not None and (m := re.fullmatch(r"--- (.+) ---", line)):
                events = dates.setdefault(m[1], {})
                event = None
            elif re.match(r"\d+:\d+:\d+\.\d+(?:\s|$)", line):
                timestamp = line.split()[0]
                if events is None or timestamp in events:
                    raise ValueError(line)
                event = _event(line)
                events[timestamp] = event
            elif event is not None and re.fullmatch(
                r"\s+[A-Z][A-Z0-9_-]*(?:\s+[A-Z0-9_-]+)*", raw.rstrip()
            ):
                event["triggers"].extend(line.split())
        if not result["instances"]:
            raise ValueError("Missing IS-IS log header")
        return result
