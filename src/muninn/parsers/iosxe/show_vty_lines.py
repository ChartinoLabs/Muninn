"""Discover IOS-XE relative VTY numbers from the filtered terminal table."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_line import ShowLineParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vty_lines import ShowVtyLinesResultWithNulls

VtyNumber = Annotated[
    str, SchemaDoc("Relative VTY number, starting at zero for the lowest TTY number.")
]


class VtyLine(TypedDict):
    """Absolute terminal number associated with a relative line."""

    tty: int


class ShowVtyLinesResult(TypedDict):
    """Relative VTY numbers suitable for show line vty."""

    vty_lines: dict[VtyNumber, VtyLine]


@register(OS.CISCO_IOSXE, "show line | include VTY")
class ShowVtyLinesParser(BaseParser[ShowVtyLinesResult, "ShowVtyLinesResultWithNulls"]):
    """VTYs are numbered from zero after the physical terminals."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVtyLinesResult:
        """Use the first VTY as the base, preserving holes in the range."""
        rows = ShowLineParser.parse(output)["lines"]
        numbers = [row["tty"] for row in rows.values() if row["type"] == "VTY"]
        base = min(numbers)
        return {"vty_lines": {str(n - base): {"tty": n} for n in numbers}}
