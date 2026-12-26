"""Parse IOS-XE 'show hw-programmable all' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_platform import SlotId
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value, table_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_programmable_all import (
        ShowHwProgrammableAllResultWithNulls,
    )


class SlotVersions(TypedDict, total=False):
    """Version strings, including any leading zeros."""

    cpld_version: str
    fpga_version: str


class ShowHwProgrammableAllResult(TypedDict):
    """Programmable hardware versions by slot."""

    slots: dict[SlotId, SlotVersions]


@register(OS.CISCO_IOSXE, "show hw-programmable all")
class ShowHwProgrammableAllParser(
    BaseParser[ShowHwProgrammableAllResult, "ShowHwProgrammableAllResultWithNulls"]
):
    """Parse the CPLD and FPGA version table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowHwProgrammableAllResult:
        """Keep version numbers as printed."""
        lines = Lines(output, cls.command)
        lines.expect("Hw-programmable versions")
        header = lines.expect(r"Slot\s+CPLD version\s+FPGA version")
        columns = header[0].replace(" version", "_version")
        lines.expect("-+")
        slots: dict[str, SlotVersions] = {}
        while lines.rows:
            line = lines.rows.popleft()
            slot, cpld, fpga = table_fields(line, columns)
            if not re.fullmatch(r"[A-Za-z]*\d+", slot) or not (cpld or fpga):
                raise ValueError(f"Invalid hardware versions: {line}")
            entry = SlotVersions()
            if has_value(cpld):
                entry["cpld_version"] = cpld
            if has_value(fpga):
                entry["fpga_version"] = fpga
            add(slots, slot, entry, line)
        if not slots:
            raise ValueError("Missing hardware versions")
        return {"slots": slots}
