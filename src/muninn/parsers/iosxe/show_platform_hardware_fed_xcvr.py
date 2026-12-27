"""Parse IOS-XE FED transceiver PHY register values."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, counter_value, is_placeholder
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_xcvr import (
        ShowPlatformHardwareFedXcvrResultWithNulls,
    )


class ShowPlatformHardwareFedXcvrResult(TypedDict, total=False):
    """Both printed representations of the PHY register."""

    phy_reg_value_hex: str
    phy_reg_value_dec: int


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) xcvr "
    r"(?P<local_port>[^\s|]+) (?P<phy>[^\s|]+) (?P<mode_1>[^\s|]+) "
    r"(?P<device_num>[^\s|]+) (?P<page_number>[^\s|]+) (?P<register>[^\s|]+) "
    r"(?P<byte>[^\s|]+)",
    doc_template=(
        "show platform hardware fed "
        "switch <switch> xcvr <local-port> <phy> <mode-1> "
        "<device-num> <page-number> <register> <byte>"
    ),
)
class ShowPlatformHardwareFedXcvrParser(
    BaseParser[
        ShowPlatformHardwareFedXcvrResult, "ShowPlatformHardwareFedXcvrResultWithNulls"
    ]
):
    """Read FED transceiver PHY register values."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedXcvrResult:
        """Parse transceiver PHY register values."""
        rows = cli_lines(output)
        match = re.fullmatch(
            r"Phy Reg Value\(Hex\):\s*(.+?)\s+\(Dec\):\s*(.+)",
            " ".join(rows),
        )
        if not match:
            raise ValueError(f"Invalid PHY register: {rows}")
        result = ShowPlatformHardwareFedXcvrResult()
        if not is_placeholder(match[1]):
            if not re.fullmatch(r"[\da-fA-F]+", match[1]):
                raise ValueError(f"Invalid PHY register: {rows}")
            result["phy_reg_value_hex"] = match[1]
        if (decimal := counter_value(match[2], " ".join(rows))) is not None:
            result["phy_reg_value_dec"] = decimal
        if not result:
            raise ValueError(f"Missing PHY register: {rows}")
        return result
