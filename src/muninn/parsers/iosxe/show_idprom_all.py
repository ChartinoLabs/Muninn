"""Parse IOS-XE show idprom all output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._idprom_eeprom import Components, read_components
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_idprom_all import ShowIdpromAllResultWithNulls


class ShowIdpromAllResult(Components):
    """Components shown directly or grouped under switch numbers."""

    switches: NotRequired[dict[SwitchNumber, Components]]


@register(OS.CISCO_IOSXE, "show idprom all")
class ShowIdpromAllParser(
    BaseParser[ShowIdpromAllResult, "ShowIdpromAllResultWithNulls"]
):
    """Parse show idprom all on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIdpromAllResult:
        """Use switch scope only when the CLI prints switch numbers."""
        lines = cli_lines(output)
        if lines and lines[0].startswith("Switch Number:"):
            switches: dict[str, Components] = {}
            for header, body in blocks(lines, r"Switch Number:\s+(\d+)"):
                add(switches, header[1], read_components(body), header[0])
            return {"switches": switches}
        return ShowIdpromAllResult(**read_components(lines))
