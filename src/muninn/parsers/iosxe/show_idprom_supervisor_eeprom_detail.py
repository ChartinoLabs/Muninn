"""Parse IOS-XE show idprom supervisor eeprom detail output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._idprom_eeprom import Idprom, read_idprom
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_idprom_supervisor_eeprom_detail import (
        ShowIdpromSupervisorEepromDetailResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Supervisor slot.")]


class ShowIdpromSupervisorEepromDetailResult(TypedDict):
    """EEPROM data by supervisor slot."""

    slots: dict[Slot, Idprom]


@register(OS.CISCO_IOSXE, "show idprom supervisor eeprom detail")
class ShowIdpromSupervisorEepromDetailParser(
    BaseParser[
        ShowIdpromSupervisorEepromDetailResult,
        "ShowIdpromSupervisorEepromDetailResultWithNulls",
    ]
):
    """Parse show idprom supervisor eeprom detail on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIdpromSupervisorEepromDetailResult:
        """Read each slot's EEPROM block."""
        slots: dict[str, Idprom] = {}
        for header, body in blocks(cli_lines(output), r"Slot (\S+) EEPROM data:"):
            add(slots, header[1], read_idprom(body), header[0])
        if not slots:
            raise ValueError("Missing supervisor EEPROM data")
        return {"slots": slots}
