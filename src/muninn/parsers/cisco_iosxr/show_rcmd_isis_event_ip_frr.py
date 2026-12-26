"""Parse IOS-XR show rcmd isis <instance> event ip-frr."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import IsisInstance
from muninn.tags import ParserTag

from ._igp_lines import MISSING, NUMBER, Lines, numbers
from ._rcmd import PERCENT, TIME, EventId, Priority, heading, instances, legend, rows

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_isis_event_ip_frr import ResultWithNulls


class Coverage(TypedDict):
    """Route count and weighted path coverage."""

    routes: int
    coverage_percent: NotRequired[float]


class Event(TypedDict):
    """IP-FRR computation for a referenced SPF run."""

    trigger_time: str
    spf_run: NotRequired[str]
    nodes: NotRequired[int]
    total: NotRequired[Coverage]
    priorities: NotRequired[dict[Priority, Coverage]]


class Result(TypedDict):
    """IP-FRR events by instance and ID."""

    instances: dict[IsisInstance, dict[EventId, Event]]


_COVERAGE = rf"\s+(?:{MISSING}|(\d+)\s*\(\s*{PERCENT}\))"
_ROW = rf"(\d+)\s+({TIME})\s+{NUMBER}\s+{NUMBER}" + _COVERAGE * 5


def _table(lines: Lines) -> dict[str, Event]:
    heading(lines, "Event ID|Trigger Time|SPF|Nodes|Total|Critical|High|Medium|Low")
    events: dict[str, Event] = {}
    for row in rows(lines, _ROW, section=True):
        event = events[row[1]] = Event(trigger_time=row[2], **numbers(nodes=row[4]))
        if row[3].isdecimal():
            event["spf_run"] = row[3]
        if row[5]:
            event["total"] = Coverage(routes=int(row[5]))
            if row[6]:
                event["total"]["coverage_percent"] = float(row[6])
        for i, priority in enumerate(("Critical", "High", "Medium", "Low")):
            start = 7 + i * 2
            if row[start]:
                coverage = event.setdefault("priorities", {})[priority] = Coverage(
                    routes=int(row[start])
                )
                if row[start + 1]:
                    coverage["coverage_percent"] = float(row[start + 1])
    return events


@register(
    OS.CISCO_IOSXR,
    r"show rcmd isis (?P<instance>[^\s|]+) event ip-frr",
    doc_template="show rcmd isis <instance> event ip-frr",
)
class ShowRcmdIsisEventIpFrrParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd isis <instance> event ip-frr."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        legend(
            lines,
            "Event ID",
            "Trigger Time",
            "SPF",
            "Nodes",
            "Total",
            "Percentage Values",
        )
        names = instances(lines, r"Reporting IP-FRR Events for ISIS Instance:\s*(\S+)")
        return Result(instances={name: _table(lines) for name in names})
