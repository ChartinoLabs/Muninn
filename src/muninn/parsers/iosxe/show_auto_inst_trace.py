"""Parse IOS-XE show auto inst trace output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_auto_inst_trace import ShowAutoInstTraceResultWithNulls


class TraceEvent(TypedDict):
    """Trace timestamp, numeric code, and verbatim message."""

    timestamp: str
    code: NotRequired[
        Annotated[int, SchemaDoc("Unlabeled number following the trace sequence.")]
    ]
    message: str


class ShowAutoInstTraceResult(TypedDict):
    """AutoInstall trace by printed sequence number."""

    events: dict[SequenceNumber, TraceEvent]


_EVENT = rf"\[(\d+/\d+/\d+ \d+:\d+:\d+\.\d+ \S+) (\d+) {NUMBER}\]\s+(.+)"


@register(OS.CISCO_IOSXE, "show auto inst trace")
class ShowAutoInstTraceParser(
    BaseParser[ShowAutoInstTraceResult, "ShowAutoInstTraceResultWithNulls"]
):
    """Parse show auto inst trace on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowAutoInstTraceResult:
        """Read the CLI output."""
        lines = Lines(output, "show auto inst trace")
        result = ShowAutoInstTraceResult(events={})
        while lines.next_line:
            row = lines.expect(_EVENT)
            event = TraceEvent(timestamp=row[1], message=row[4])
            if row[3]:
                event["code"] = int(row[3])
            add(result["events"], row[2], event, row[0])
        return result
