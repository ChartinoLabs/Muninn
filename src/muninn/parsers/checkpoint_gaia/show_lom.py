"""Parse Check Point Gaia 'show lom' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import labeled_fields
from muninn.parsers.checkpoint_gaia._gaia_fields import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_lom import ShowLomResultWithNulls


class ShowLomResult(TypedDict, total=False):
    """Lights-out management firmware and address."""

    firmware_revision: str
    ip_address: str


@register(OS.CHECKPOINT_GAIA, "show lom")
class ShowLomParser(BaseParser[ShowLomResult, "ShowLomResultWithNulls"]):
    """Parse 'show lom'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowLomResult:
        """Parse the output of 'show lom'."""
        rows = (
            re.sub(r"\s+:", ":", line.strip(), count=1)
            for line in lines(output, cls.command)
        )
        fields = labeled_fields(rows, {"Firmware Revision", "IP Address"})
        result = ShowLomResult()
        if "Firmware Revision" in fields:
            result["firmware_revision"] = fields["Firmware Revision"]
        if "IP Address" in fields:
            result["ip_address"] = fields["IP Address"]
        if not result:
            raise ValueError("Missing LOM values")
        return result
