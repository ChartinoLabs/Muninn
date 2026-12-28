"""Parse IOS-XE show post output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import TimedHeader, timed_header
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_post import ShowPostResultWithNulls


SwitchId = Annotated[str, SchemaDoc("Switch number or chassis model.")]


class PostEvent(TypedDict):
    """One stored POST message in CLI order."""

    timestamp: NotRequired[str]
    module: NotRequired[str]
    test: str
    phase: str
    status: NotRequired[str]


class ShowPostResult(TimedHeader):
    """POST message history by switch."""

    switches: dict[SwitchId, list[PostEvent]]
    switch_headers: NotRequired[dict[SwitchId, TimedHeader]]


_EVENT = re.compile(
    r"(?:(\w+ \w+\s+\d+ \d+:\d+:\d+ \d+) )?POST: "
    r"(?:Module: (\d+) )?(.+?)(?:\s*:\s*|\s+)([^\s,]+)"
    r"(?:, Status (.+))?"
)


def _event(line: str) -> PostEvent:
    match = _EVENT.fullmatch(line)
    if not match or (not match[2] and ":" not in line.partition("POST: ")[2]):
        raise ValueError(f"Invalid POST event: {line}")
    event = PostEvent(test=match[3], phase=match[4])
    if match[1]:
        event["timestamp"] = match[1]
    if match[2]:
        event["module"] = match[2]
    if match[5] and reported(match[5]):
        event["status"] = match[5]
    return event


@register(
    OS.CISCO_IOSXE,
    r"show post switch (?P<switch>\d+)",
    doc_template="show post switch <switch>",
)
@register(OS.CISCO_IOSXE, "show diagnostic post")
@register(OS.CISCO_IOSXE, "show post")
class ShowPostParser(BaseParser[ShowPostResult, "ShowPostResultWithNulls"]):
    """Parse show post output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPostResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output))
        lines.take(
            r"(?i)(?:\S+[#>]\s*)?sh\s+(?:diagnostic\s+post|post(?:\s+switch\s+\d+)?)"
        )
        result = ShowPostResult(switches={}, **timed_header(lines))
        lines.expect("Stored system POST messages:")
        for header, rows in blocks(list(lines.rows), r"Switch (\S+)"):
            if len(rows) < 2 or not SEPARATOR_DASH_RE.fullmatch(rows[0]):
                raise ValueError(f"Invalid POST section: {header[0]} {rows}")
            section = Lines.from_rows(rows[1:])
            if info := timed_header(section):
                add(result.setdefault("switch_headers", {}), header[1], info, header[0])
            messages = list(section.rows)
            if not messages:
                raise ValueError(f"Missing POST messages: {header[0]}")
            events = (
                []
                if messages == ["No POST information"]
                else [_event(line) for line in messages]
            )
            add(result["switches"], header[1], events, header[0])
        if not result["switches"]:
            raise ValueError("Missing POST sections")
        return result
