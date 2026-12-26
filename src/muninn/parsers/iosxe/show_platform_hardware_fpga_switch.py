"""Parse IOS-XE FPGA register values."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    is_placeholder,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fpga_switch import (
        ShowPlatformHardwareFpgaSwitchResultWithNulls,
    )

RegisterAddress = Annotated[str, SchemaDoc("Hexadecimal FPGA register address.")]


class RegisterEntry(TypedDict):
    """Register description and hexadecimal value."""

    description: NotRequired[str]
    value: NotRequired[str]


class ShowPlatformHardwareFpgaSwitchResult(TypedDict):
    """FPGA register table."""

    registers: dict[RegisterAddress, RegisterEntry]


_HEADER = r"Register Addr\s+FPGA Reg Description\s+(?:Register )?Value"
_HEX = r"0x[\da-fA-F]+"


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fpga switch (?P<switch>\d+)",
    doc_template="show platform hardware fpga switch <switch>",
)
class ShowPlatformHardwareFpgaSwitchParser(
    BaseParser[
        ShowPlatformHardwareFpgaSwitchResult,
        "ShowPlatformHardwareFpgaSwitchResultWithNulls",
    ]
):
    """Parse FPGA register values."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFpgaSwitchResult:
        """Read FPGA register values."""
        lines = cli_lines(output)
        if not lines or not re.fullmatch(_HEADER, lines[0]):
            raise ValueError(f"Expected register table: {lines[:1]}")
        registers: dict[str, RegisterEntry] = {}
        description_end = lines[0].index("Description") + len("Description")
        for line in lines[1:]:
            if "---" in line and SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            # A blank value leaves only the right-aligned description.
            if len(line) in (description_end - 1, description_end):
                line += " -"
            if not (
                match := re.fullmatch(
                    rf"({_HEX})\s+(.+?)\s+({_HEX}|{PLACEHOLDER})", line
                )
            ):
                raise ValueError(f"Invalid FPGA register: {line}")
            entry = RegisterEntry()
            description = match[2].strip()
            if not is_placeholder(description):
                entry["description"] = description
            if not is_placeholder(match[3]):
                entry["value"] = match[3]
            add(registers, match[1], entry, line)
        if not registers:
            raise ValueError("Missing registers")
        return {"registers": registers}
