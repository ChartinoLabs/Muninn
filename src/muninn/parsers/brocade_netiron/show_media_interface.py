"""Parse Brocade NetIron 'show media ethernet <interface>' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.brocade_netiron._netiron_fields import fields, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_media_interface import (
        ShowMediaInterfaceResultWithNulls,
    )


class ShowMediaInterfaceResult(TypedDict, total=False):
    """Transceiver identification for a single Ethernet port."""

    type: str
    vendor: str
    version: str
    part_number: str
    serial_number: str


_COMMAND = r"show media ethernet (?P<interface>\d+/\d+)"


@register(
    OS.BROCADE_NETIRON,
    _COMMAND,
    doc_template="show media ethernet <interface>",
)
class ShowMediaInterfaceParser(
    BaseParser[ShowMediaInterfaceResult, "ShowMediaInterfaceResultWithNulls"]
):
    """Parse 'show media ethernet <interface>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMediaInterfaceResult:
        """Parse the output of 'show media ethernet <interface>'."""
        rows = lines(output, _COMMAND)
        patterns = {
            r"Type\s*:\s*(.*)": ("type",),
            r"Vendor:\s*(.*?)\s*,\s*Version:\s*(.*)": ("vendor", "version"),
            r"Part#\s*:\s*(.*?)\s*,\s*Serial#:\s*(.*)": (
                "part_number",
                "serial_number",
            ),
        }
        result = cast(ShowMediaInterfaceResult, fields(rows, patterns))
        if not result:
            raise ValueError(f"Missing media data: {output}")
        return result
