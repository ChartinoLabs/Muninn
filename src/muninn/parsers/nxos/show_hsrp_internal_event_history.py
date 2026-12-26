"""Parse NX-OS HSRP engine errors and debug events."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import lines
from muninn.parsers.nxos._routing import row_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hsrp_internal_event_history import (
        ShowHsrpInternalEventHistoryResultWithNulls,
    )


class Event(TypedDict):
    """An HSRP debug or error record with its original message."""

    number: int
    timestamp: str
    process: str
    event: str
    pid: NotRequired[int]
    context: NotRequired[str]
    message: str


class ShowHsrpInternalEventHistoryResult(TypedDict):
    """HSRP records in the order displayed."""

    events: list[Event]


_EVENT = re.compile(
    r"\[(?P<number>\d+)\] (?P<timestamp>\d{4} \S+ +\d+ \S+) "
    r"\[(?P<process>[^]]+)\] (?P<event>\S+)\s+\[(?P<pid>[^]]+)\]:"
    r"(?:\[(?P<context>[^]]+)\]:\s*)?(?P<message>.+)"
)


@register(OS.CISCO_NXOS, "show hsrp internal event-history errors")
@register(OS.CISCO_NXOS, "show hsrp internal event-history debugs")
class ShowHsrpInternalEventHistoryParser(
    BaseParser[
        ShowHsrpInternalEventHistoryResult,
        "ShowHsrpInternalEventHistoryResultWithNulls",
    ]
):
    """Parse HSRP engine errors and debug events."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.FHRP, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHsrpInternalEventHistoryResult:
        """Parse the CLI output."""
        events: list[Event] = []
        for row in lines(output, "show hsrp internal event-history (?:errors|debugs)"):
            if not (m := _EVENT.fullmatch(row)):
                raise ValueError(f"Invalid HSRP event: {row}")
            events.append(cast(Event, row_fields(m, number=int, pid=int)))
        if not events:
            raise ValueError("No HSRP events")
        return {"events": events}
