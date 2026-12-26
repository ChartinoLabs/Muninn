"""Parse show debug on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_debug import ShowDebugResultWithNulls

Protocol = Annotated[str, SchemaDoc("Protocol with debugging configured.")]
DebugName = Annotated[str, SchemaDoc("Debug category.")]


class DebugSetting(TypedDict):
    """State and filters of a debugging category."""

    state: str
    options: NotRequired[list[str]]


class ShowDebugResult(TypedDict):
    """Global and protocol debug settings."""

    conditional_debug_global_state: str
    packet_tracing_configs: NotRequired[list[str]]
    protocols: dict[Protocol, dict[DebugName, DebugSetting]]


@register(OS.CISCO_IOSXE, "show debug")
class ShowDebugParser(BaseParser[ShowDebugResult, "ShowDebugResultWithNulls"]):
    """Parse show debug on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowDebugResult:
        """Read conditional state and the debugging options for each protocol."""
        lines = Lines(output, cls.command)
        lines.expect("IOSXE Conditional Debug Configs:")
        state = lines.expect(r"Conditional Debug Global State:\s*(.+)")[1]
        result = ShowDebugResult(
            conditional_debug_global_state=state,
            protocols={},
        )
        if lines.take("IOSXE Packet Tracing Configs:"):
            result["packet_tracing_configs"] = []
        while lines.rows:
            header = lines.expect(r"(\S+):")
            settings: dict[str, DebugSetting] = {}
            while row := lines.take(rf"{re.escape(header[1])} (.+) debugging is (.+)"):
                entry = DebugSetting(state=row[2])
                if options := lines.take(r"\((.+)\)"):
                    entry["options"] = re.split(r",\s*", options[1])
                add(settings, row[1], entry, row[0])
            if not settings:
                raise ValueError(
                    f"No debug settings after {header[0]}: {lines.next_line}"
                )
            add(result["protocols"], header[1], settings, header[0])
        return result
