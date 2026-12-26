"""Parse IOS-XR show rcmd ldp event remote-lfa."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import PERCENT, TIME, EventId, heading, legend

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_ldp_event_remote_lfa import ResultWithNulls


class Snapshot(TypedDict):
    """Remote LFA snapshot and protected path coverage."""

    status: NotRequired[str]
    time: str
    total_nodes: NotRequired[int]
    converged_nodes: NotRequired[int]
    down_nodes: NotRequired[int]
    prefixes: NotRequired[int]
    paths: NotRequired[int]
    labels: NotRequired[int]
    coverage_percent: NotRequired[float]


class Result(TypedDict):
    """Remote LFA events by snapshot ID."""

    events: dict[EventId, Snapshot]


@register(OS.CISCO_IOSXR, "show rcmd ldp event remote-lfa")
class ShowRcmdLdpEventRemoteLfaParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd ldp event remote-lfa."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        legend(
            lines,
            "Event ID",
            "Time",
            "Remote Node",
            "Down Node Count",
            "Prefixes",
            "Paths",
            "Labels",
            "Coverage",
            "*",
        )
        heading(lines, "Event Id|Time|Remote Node|Prefixes|Paths|Labels|Coverage")
        result = Result(events={})
        pattern = (
            rf"([*#]?)\s*(\d+)\s+({TIME})\s+{NUMBER}\s*/\s*{NUMBER}\s*/\s*{NUMBER}"
            rf"\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}\s+{PERCENT}"
        )
        while lines.line:
            row = lines.require(pattern)
            check_new(result["events"], row[2], row[0])
            event = Snapshot(
                time=row[3],
                **numbers(
                    total_nodes=row[4],
                    converged_nodes=row[5],
                    down_nodes=row[6],
                    prefixes=row[7],
                    paths=row[8],
                    labels=row[9],
                ),
            )
            if row[10]:
                event["coverage_percent"] = float(row[10])
            if row[1]:
                event["status"] = row[1]
            result["events"][row[2]] = event
        if not result["events"]:
            raise ValueError("Missing remote LFA snapshots")
        return result
