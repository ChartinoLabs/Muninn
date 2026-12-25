"""Parse IOS-XE show idprom fan-tray eeprom detail output."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._idprom_eeprom import Idprom, read_idprom
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_idprom_fan_tray_eeprom_detail import (
        ShowIdpromFanTrayEepromDetailResultWithNulls,
    )


class ShowIdpromFanTrayEepromDetailResult(Idprom):
    """EEPROM fields for the requested fan tray."""


@register(
    OS.CISCO_IOSXE,
    r"show idprom fan-tray (?P<tray>\d+) eeprom detail",
    doc_template="show idprom fan-tray <tray> eeprom detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show idprom switch (?P<switch>\d+) fan-tray (?P<tray>\d+) eeprom detail",
    doc_template="show idprom switch <switch> fan-tray <tray> eeprom detail",
)
class ShowIdpromFanTrayEepromDetailParser(
    BaseParser[
        ShowIdpromFanTrayEepromDetailResult,
        "ShowIdpromFanTrayEepromDetailResultWithNulls",
    ]
):
    """Parse show idprom fan-tray eeprom detail on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIdpromFanTrayEepromDetailResult:
        """Read the fan tray's unnumbered record."""
        return ShowIdpromFanTrayEepromDetailResult(**read_idprom(cli_lines(output)))
