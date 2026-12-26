"""Parse IOS-XE 'show rom-monitor' and 'show rom-mon switch' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_rom_monitor import ShowRomMonitorResultWithNulls


class ShowRomMonitorResult(TypedDict):
    """System bootstrap version and build information."""

    version: NotRequired[str]
    software: NotRequired[str]
    copyright: NotRequired[str]
    compiled: NotRequired[str]


@register(
    OS.CISCO_IOSXE,
    r"show rom-mon switch (?P<switch>\d+) (?P<process>\w+)",
    doc_template="show rom-mon switch <switch> <process>",
)
@register(
    OS.CISCO_IOSXE,
    r"show rom-monitor (?P<slot>\w+)",
    doc_template="show rom-monitor <slot>",
)
class ShowRomMonitorParser(
    BaseParser[ShowRomMonitorResult, "ShowRomMonitorResultWithNulls"]
):
    """Parse the bootstrap banner for a switch process or slot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRomMonitorResult:
        """Keep version suffixes, software qualifiers, and the full build stamp."""
        lines = output_lines(output, r"rom-(?:monitor \w+|mon switch \d+ \w+)")
        banner = lines[0].strip() if lines else ""
        match = re.fullmatch(r"System Bootstrap, Version ([^,\s]+),\s+(.+)", banner)
        if not match:
            raise ValueError(f"Invalid bootstrap banner: {banner}")
        result = ShowRomMonitorResult()
        if not is_unset(match[1]):
            result["version"] = match[1]
        if not is_unset(match[2]):
            result["software"] = match[2]
        compiled_seen = False
        for raw in lines[1:]:
            line = raw.strip()
            if line.startswith("Copyright (c) ") and "copyright" not in result:
                result["copyright"] = line
            elif line.startswith("Compiled ") and not compiled_seen:
                compiled_seen = True
                stamp = line.removeprefix("Compiled ").strip()
                if not is_unset(stamp):
                    result["compiled"] = stamp
            else:
                raise ValueError(f"Unexpected bootstrap information: {line}")
        return result
