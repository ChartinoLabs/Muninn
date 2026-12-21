"""Parse IOS-XR show isis [instance <instance>] lsp-log."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_NAME_RE,
)
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_lsp_log import ResultWithNulls


class Event(TypedDict):
    """An IS-IS log event."""

    trigger_count: int
    triggers: list[str]
    interface: NotRequired[str]


class Result(TypedDict):
    """Events by instance, level, date and time."""

    instances: dict[str, dict[str, dict[str, dict[str, Event]]]]


def _event(line: str) -> Event:
    _, count, *items = line.split()
    event = Event(trigger_count=int(count), triggers=items)
    if items and INTERFACE_NAME_RE.fullmatch(items[0]):
        event["interface"] = canonical_interface_name(items.pop(0), os=OS.CISCO_IOSXR)
    if not items:
        raise ValueError(line)
    return event


@register(
    OS.CISCO_IOSXR,
    r"show isis(?: instance (?P<instance>\S+))? lsp-log",
    doc_template="show isis [instance <instance>] lsp-log",
)
class ShowIsisLspLogParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show isis [instance <instance>] lsp-log."""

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
            if m := re.fullmatch(r"IS-IS (\S+) Level (\d+) LSP log", line):
                dates = result["instances"].setdefault(m[1], {}).setdefault(m[2], {})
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
