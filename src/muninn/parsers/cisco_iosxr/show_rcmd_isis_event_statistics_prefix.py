"""Parse IOS-XR show rcmd isis <instance> event statistics prefix."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import IsisInstance, Prefix
from muninn.tags import ParserTag

from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import TIME, heading, instances, rows

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_isis_event_statistics_prefix import (
        ResultWithNulls,
    )


class LastEvent(TypedDict):
    """Values marked with an asterisk in the table."""

    trigger_time: str
    route: str
    cost: NotRequired[int]
    change_type: str
    priority: str


class Statistics(TypedDict):
    """Counts by operation and priority, with the latest event."""

    add: NotRequired[int]
    modify: NotRequired[int]
    delete: NotRequired[int]
    critical: NotRequired[int]
    high: NotRequired[int]
    medium: NotRequired[int]
    low: NotRequired[int]
    last_event: LastEvent


class Result(TypedDict):
    """Prefix statistics per IS-IS instance."""

    instances: dict[IsisInstance, dict[Prefix, Statistics]]


def _table(lines: Lines) -> dict[str, Statistics]:
    lines.require("Prefix Information")
    lines.require("Priority - Events processed under critical/high/medium/low")
    lines.require(r"\* - values from last event")
    heading(
        lines,
        "Prefix|*Trigger Time|Add/Mod/Del|Priority|*Route|*Cost|*Chg-Type|*Priority",
    )
    prefixes: dict[str, Statistics] = {}
    pattern = (
        rf"(\S+/\d+)\s+({TIME})\s+{NUMBER}/{NUMBER}/{NUMBER}\s+"
        rf"{NUMBER}/{NUMBER}/{NUMBER}/{NUMBER}\s+"
        rf"(\S+)\s+{NUMBER}\s+(\S+)\s+(\S+)"
    )
    for row in rows(lines, pattern, section=True):
        last = LastEvent(
            trigger_time=row[2],
            route=row[10],
            change_type=row[12],
            priority=row[13],
            **numbers(cost=row[11]),
        )
        prefixes[row[1]] = Statistics(
            **numbers(
                add=row[3],
                modify=row[4],
                delete=row[5],
                critical=row[6],
                high=row[7],
                medium=row[8],
                low=row[9],
            ),
            last_event=last,
        )
    return prefixes


@register(
    OS.CISCO_IOSXR,
    r"show rcmd isis (?P<instance>[^\s|]+) event statistics prefix",
    doc_template="show rcmd isis <instance> event statistics prefix",
)
class ShowRcmdIsisEventStatisticsPrefixParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd isis <instance> event statistics prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        names = instances(lines, r"ISIS process\s*:\s*(\S+)")
        return Result(instances={name: _table(lines) for name in names})
