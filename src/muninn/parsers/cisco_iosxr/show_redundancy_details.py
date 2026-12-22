"""Parse IOS-XR redundancy roles plus reload and switch-over history."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_redundancy import (
    NodeLocation,
    RedundancyNode,
    parse_redundancy_nodes,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_redundancy_details import (
        ShowRedundancyDetailsResultWithNulls,
    )

EventName = Annotated[str, SchemaDoc("Event name before the timestamp.")]
NodeRole = Annotated[str, SchemaDoc("Node role, either `Active` or `Standby`.")]


class ShowRedundancyDetailsResult(TypedDict):
    """Roles as for show redundancy, plus history that only moves on events.

    ``events`` maps each reload and boot info line to the time it
    happened; the relative "... ago" part is left out because it moves on
    its own.
    """

    nodes: dict[NodeLocation, RedundancyNode]
    events: NotRequired[dict[EventName, str]]
    switchover_count: NotRequired[int]
    reload_reasons: NotRequired[dict[NodeRole, str]]


_DAY = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_EVENT = re.compile(rf"(?P<event>\S.*?) (?P<time>{_DAY} .*?\d{{4}}): .*\bago")
_SWITCHOVERS = re.compile(
    r"There ha(?:s|ve) been (?P<count>\d+) switch-overs? since reload"
)
_REASON = re.compile(r'(?P<node>Active|Standby) node reload "(?P<reason>[^"]*)"')


@register(OS.CISCO_IOSXR, "show redundancy details")
class ShowRedundancyDetailsParser(
    BaseParser[ShowRedundancyDetailsResult, "ShowRedundancyDetailsResultWithNulls"]
):
    """Read roles with the show redundancy parser, then the history lines."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyDetailsResult:
        """Parse roles, event times, the switch-over count and reload reasons."""
        result = ShowRedundancyDetailsResult(nodes=parse_redundancy_nodes(output))
        events: dict[str, str] = {}
        reasons: dict[str, str] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if match := _EVENT.fullmatch(line):
                events[match["event"]] = match["time"]
            elif match := _SWITCHOVERS.fullmatch(line):
                result["switchover_count"] = int(match["count"])
            elif match := _REASON.fullmatch(line):
                reasons[match["node"]] = match["reason"].strip()
        if events:
            result["events"] = events
        if reasons:
            result["reload_reasons"] = reasons
        return result
