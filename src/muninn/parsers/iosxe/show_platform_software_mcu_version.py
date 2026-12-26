"""Parse IOS-XE MCU versions."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_mcu_version import (
        ShowMcuVersionResultWithNulls,
    )


class Version(TypedDict, total=False):
    """Versions, type, and revision identifiers."""

    software_version: str
    system_type: str
    device_id: str
    device_revision: str
    hardware_version: str
    bootloader_version: str


class ShowMcuVersionResult(TypedDict):
    """MCU versions by switch number."""

    switches: dict[SwitchNumber, Version]


_LABELS = {
    "Software Version": "software_version",
    "System Type": "system_type",
    "Device Id": "device_id",
    "Device Revision": "device_revision",
    "Hardware Version": "hardware_version",
    "Bootloader Version": "bootloader_version",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software mcu switch (?P<switch>\d+) "
    r"(?P<processor>\S+) version 0",
    doc_template="show platform software mcu switch <switch> <processor> version 0",
)
class ShowMcuVersionParser(
    BaseParser[ShowMcuVersionResult, "ShowMcuVersionResultWithNulls"]
):
    """Parse MCU versions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowMcuVersionResult:
        """Read MCU versions."""
        result = ShowMcuVersionResult(switches={})
        for header, body in blocks(cli_lines(output), r"Switch (\d+) MCU:"):
            fields: dict[str, str] = {}
            for line in body:
                row = re.fullmatch(r"(.+?)\s+(\S+|not set)", line, re.I)
                if not row or row[1] not in _LABELS:
                    raise ValueError(f"Invalid MCU version: {line}")
                if not is_placeholder(row[2]):
                    add(fields, _LABELS[row[1]], row[2], line)
            if not fields:
                raise ValueError(f"Missing MCU version fields: {header[0]}")
            add(result["switches"], header[1], cast(Version, fields), header[0])
        if not result["switches"]:
            raise ValueError("Missing MCU switch")
        return result
