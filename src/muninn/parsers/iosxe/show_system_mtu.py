"""Parse IOS-XE 'show system mtu' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import data_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_mtu import ShowSystemMtuResultWithNulls


_MTU = re.compile(r"Global Ethernet MTU is (\d+) bytes\.")


class ShowSystemMtuResult(TypedDict):
    """Parsed 'show system mtu' output."""

    global_ethernet_mtu_bytes: int


@register(OS.CISCO_IOSXE, "show system mtu")
class ShowSystemMtuParser(
    BaseParser[ShowSystemMtuResult, "ShowSystemMtuResultWithNulls"]
):
    """Parse 'show system mtu' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemMtuResult:
        """Read the global Ethernet MTU in bytes."""
        lines = data_lines(output)
        if len(lines) != 1 or not (match := _MTU.fullmatch(lines[0])):
            raise ValueError(f"Invalid system MTU output: {output}")
        return {"global_ethernet_mtu_bytes": int(match[1])}
