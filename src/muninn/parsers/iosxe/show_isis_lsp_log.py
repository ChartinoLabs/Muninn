"""Parse 'show isis lsp-log' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    NUMBER,
    TAG,
    Level,
    check_key,
    fields,
    interface,
    lines,
    number,
    reported,
    sections,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import IsisInstance
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_lsp_log import ShowIsisLspLogResultWithNulls


class LspEvent(TypedDict):
    """A log event in CLI order."""

    when: str
    count: NotRequired[int]
    interface: NotRequired[str]
    triggers: NotRequired[list[str]]


class ShowIsisLspLogResult(TypedDict, total=False):
    """LSP logs by level, nested under the instance when tagged."""

    tags: dict[IsisInstance, dict[Level, list[LspEvent]]]
    levels: dict[Level, list[LspEvent]]


_LEVEL = re.compile(r"Level (\d+) LSP log")
# The interface column may be blank or truncated after a slash.
_EVENT = re.compile(rf"(\d[\w:.]*)\s+({NUMBER})\s+(.+)")
_INTERFACE = re.compile(rf"({INTERFACE_NAME}/?|--?|N/A)(?:\s+(.+))?")


def _event(row: str) -> LspEvent:
    match = _EVENT.fullmatch(row)
    if not match:
        raise ValueError(f"Invalid LSP event: {row}")
    event = LspEvent(when=match[1])
    fields(event, row, count=number(match[2]))
    # Triggers begin in column 46 even when the interface cell is blank.
    triggers = match[3]
    if match.start(3) < 45:
        name = _INTERFACE.fullmatch(triggers)
        if not name:
            raise ValueError(f"Invalid LSP interface: {row}")
        if reported(name[1]):
            event["interface"] = interface(name[1])
        triggers = name[2]
    if reported(triggers):
        event["triggers"] = triggers.split()
    return event


def _events(rows: list[str]) -> dict[str, list[LspEvent]]:
    levels: dict[str, list[LspEvent]] = {}
    for header, block in sections(rows, _LEVEL):
        check_key(levels, header[1], header[0])
        if not block or " ".join(block[0].split()) != "When Count Interface Triggers":
            raise ValueError(f"Invalid LSP log header: {block[:1]}")
        levels[header[1]] = [_event(row) for row in block[1:]]
    return levels


@register(OS.CISCO_IOSXE, "show isis lsp-log")
class ShowIsisLspLogParser(
    BaseParser[ShowIsisLspLogResult, "ShowIsisLspLogResultWithNulls"]
):
    """Parser for 'show isis lsp-log'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisLspLogResult:
        """Parse show isis lsp-log output."""
        rows = lines(output)
        if rows and _LEVEL.fullmatch(rows[0]):
            return {"levels": _events(rows)}
        tags: dict[str, dict[str, list[LspEvent]]] = {}
        for header, block in sections(rows, TAG):
            check_key(tags, header[1], header[0])
            tags[header[1]] = _events(block)
        return {"tags": tags}
