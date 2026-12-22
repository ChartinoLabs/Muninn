"""Discover IOS-XE VTY line numbers from the filtered terminal table."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_line import ShowLineParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vty_lines import ShowVtyLinesResultWithNulls

VtyNumber = Annotated[
    str, SchemaDoc("VTY line number, or TTY number when the Line column is absent.")
]


class VtyLine(TypedDict):
    """TTY number when it differs from the line number."""

    tty: NotRequired[int]


class ShowVtyLinesResult(TypedDict):
    """VTY lines keyed by their printed numbers."""

    vty_lines: dict[VtyNumber, VtyLine]


@register(OS.CISCO_IOSXE, "show line | include VTY")
class ShowVtyLinesParser(BaseParser[ShowVtyLinesResult, "ShowVtyLinesResultWithNulls"]):
    """Parse the filtered VTY table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVtyLinesResult:
        """Preserve line numbers even when the table is filtered."""
        rows = ShowLineParser.parse(output)["lines"]
        lines: dict[str, VtyLine] = {}
        for row in rows.values():
            if row["type"] != "VTY":
                continue
            tty = row["tty"]
            number = row.get("line", tty)
            lines[str(number)] = {"tty": tty} if tty != number else {}
        if not lines:
            msg = "No VTY lines found"
            raise ValueError(msg)
        return {"vty_lines": lines}
