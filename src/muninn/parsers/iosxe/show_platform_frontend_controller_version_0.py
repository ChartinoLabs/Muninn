"""Parse IOS-XE show platform frontend-controller version 0 <switch> output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder, named_blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_frontend_controller_version_0 import (
        ShowPlatformFrontendControllerVersionResultWithNulls,
    )


class Mcu(TypedDict, total=False):
    """Frontend controller identification and versions."""

    software_version: str
    system_type: str
    device_id: str
    device_revision: str
    hardware_version: str
    bootloader_version: str


class ShowPlatformFrontendControllerVersionResult(TypedDict):
    """MCU versions by switch."""

    switches: dict[SwitchNumber, Mcu]


_HEADER = re.compile(r"Switch (\d+) MCU:")
_FIELD = re.compile(
    r"(Software Version|System Type|Device Id|Device Revision|Hardware Version|"
    r"Bootloader Version)\s+(.+)"
)


def _mcu(lines: list[str]) -> Mcu:
    fields: dict[str, str] = {}
    for line in lines:
        match = _FIELD.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid MCU field: {line}")
        if not is_placeholder(match[2]):
            add(fields, match[1].lower().replace(" ", "_"), match[2], line)
    if not fields:
        raise ValueError("Missing MCU data")
    return cast(Mcu, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform frontend-controller version 0 (?P<switch>\d+)",
    doc_template="show platform frontend-controller version 0 <switch>",
)
class ShowPlatformFrontendControllerVersionParser(
    BaseParser[
        ShowPlatformFrontendControllerVersionResult,
        "ShowPlatformFrontendControllerVersionResultWithNulls",
    ]
):
    """Parse show platform frontend-controller version 0 <switch>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformFrontendControllerVersionResult:
        """Extract the reported values."""
        switches = named_blocks(cli_lines(output), _HEADER)
        return ShowPlatformFrontendControllerVersionResult(
            switches={key: _mcu(lines) for key, lines in switches.items()}
        )
