"""Parse IOS-XE show idprom all eeprom output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._idprom_eeprom import Idprom, read_idprom
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_idprom_all_eeprom import (
        ShowIdpromAllEepromResultWithNulls,
    )

PowerFanModule = Annotated[str, SchemaDoc("Power or fan module identifier.")]
Slot = Annotated[str, SchemaDoc("Supervisor slot.")]
Subslot = Annotated[str, SchemaDoc("SPA subslot path.")]


class Module(Idprom):
    """Power or fan module EEPROM data or its reported state."""

    status: NotRequired[str]


class ShowIdpromAllEepromResult(TypedDict, total=False):
    """Chassis EEPROM records by printed component identifier."""

    midplane: Idprom
    power_fan_modules: dict[PowerFanModule, Module]
    slots: dict[Slot, Idprom]
    subslots: dict[Subslot, Idprom]


_HEADER = (
    r"(?:MIDPLANE EEPROM data:|Power/Fan Module (\S+) EEPROM data(?::| is (.+))"
    r"|Slot (\S+) EEPROM data:|SPA EEPROM data for subslot (\d+/\d+):)"
)


@register(OS.CISCO_IOSXE, "show idprom all eeprom")
class ShowIdpromAllEepromParser(
    BaseParser[ShowIdpromAllEepromResult, "ShowIdpromAllEepromResultWithNulls"]
):
    """Parse show idprom all eeprom on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIdpromAllEepromResult:
        """Preserve uninitialized modules alongside populated EEPROMs."""
        result = ShowIdpromAllEepromResult()
        for header, body in blocks(cli_lines(output), _HEADER):
            if header[1]:
                if header[2] and body:
                    raise ValueError(f"Unexpected EEPROM data: {body[0]}")
                entry = (
                    Module(status=header[2])
                    if header[2]
                    else Module(**read_idprom(body))
                )
                add(
                    result.setdefault("power_fan_modules", {}),
                    header[1],
                    entry,
                    header[0],
                )
            elif header[3]:
                add(
                    result.setdefault("slots", {}),
                    header[3],
                    read_idprom(body),
                    header[0],
                )
            elif header[4]:
                add(
                    result.setdefault("subslots", {}),
                    header[4],
                    read_idprom(body),
                    header[0],
                )
            elif "midplane" in result:
                raise ValueError(f"Duplicate EEPROM: {header[0]}")
            else:
                result["midplane"] = read_idprom(body)
        if not result:
            raise ValueError("Missing EEPROM data")
        return result
