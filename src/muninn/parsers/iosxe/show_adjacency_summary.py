"""Parse the IOS-XE adjacency summary."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.registry import register
from muninn.tags import ParserTag

from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_adjacency_summary import (
        ShowAdjacencySummaryResultWithNulls,
    )


class SummaryEvents(TypedDict):
    """Adjacency manager event queue."""

    epoch: int
    queue_events: int
    high_water_mark: int


class ShowAdjacencySummaryResult(TypedDict):
    """Adjacency database size, availability, and event processing."""

    adjacencies: int
    adjacency_bytes: int
    platform_extension_bytes: int
    complete: int
    incomplete: int
    database_epoch: NotRequired[int]
    rp_adjacency_component: NotRequired[str]
    summary_events: NotRequired[SummaryEvents]


@register(OS.CISCO_IOSXE, "show adjacency summary")
class ShowAdjacencySummaryParser(
    BaseParser[ShowAdjacencySummaryResult, "ShowAdjacencySummaryResultWithNulls"]
):
    """Parse the IOS-XE adjacency summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowAdjacencySummaryResult:
        """Keep the reported total and the two independent epochs."""
        lines = Lines(command_body(output, cls.command))
        total = lines.expect(r"Adjacency table has (\d+) adjacencies:")
        size = lines.expect(
            r"each adjacency consumes (\d+) bytes \((\d+) bytes platform extension\)"
        )
        result: ShowAdjacencySummaryResult = {
            "adjacencies": int(total[1]),
            "adjacency_bytes": int(size[1]),
            "platform_extension_bytes": int(size[2]),
            "complete": int(lines.expect(r"(\d+) complete adjacencies")[1]),
            "incomplete": int(lines.expect(r"(\d+) incomplete adjacencies")[1]),
        }
        if lines.take("Adjacency database high availability:"):
            if (value := lines.number(r"Database epoch:\s+(.+)")) is not None:
                result["database_epoch"] = value
        if state := lines.value(r"RP adjacency component (.+)"):
            result["rp_adjacency_component"] = state
        if lines.take("Adjacency manager summary event processing:"):
            epoch = lines.expect(r"Summary events epoch is (\d+)")
            queue = lines.expect(
                r"Summary events queue contains (\d+) events "
                r"\(high water mark (\d+) events\)"
            )
            result["summary_events"] = {
                "epoch": int(epoch[1]),
                "queue_events": int(queue[1]),
                "high_water_mark": int(queue[2]),
            }
        lines.finish()
        return result
