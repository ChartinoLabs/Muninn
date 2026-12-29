"""Parse Fortinet FortiOS 'get hardware nic' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_hardware_nic import (
        GetHardwareNicResultWithNulls,
    )


class GetHardwareNicResult(TypedDict):
    """Names available for NIC inspection."""

    nics: list[str]


@register(OS.FORTINET_FORTIOS, "get hardware nic")
class GetHardwareNicParser(
    BaseParser[GetHardwareNicResult, "GetHardwareNicResultWithNulls"]
):
    """Parse 'get hardware nic'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> GetHardwareNicResult:
        """Read available NIC names in display order."""
        rows = lines(output)
        if len(rows) < 2 or rows[0] != "The following NICs are available:":
            raise ValueError(f"Missing NIC list: {rows[:1]}")
        names: list[str] = []
        for line in rows[1:]:
            if not populated(line) or len(line.split()) != 1 or line in names:
                raise ValueError(f"Invalid or repeated NIC: {line}")
            names.append(line)
        return {"nics": names}
