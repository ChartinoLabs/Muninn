"""Parse IOS-XE FED hardware VLAN translations."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import entry, table
from muninn.parsers.iosxe._fields import add, cli_lines, named_blocks
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_vt_hardware import (
        ShowPlatformSoftwareFedVtHardwareResultWithNulls,
    )


class Translation(TypedDict, total=False):
    """Translated VLAN when assigned."""

    translated_vlan_id: int


class ShowPlatformSoftwareFedVtHardwareResult(TypedDict, total=False):
    """Translated VLANs by customer (forward) or service (reverse) VLAN."""

    forward_mapping: dict[VlanId, Translation]
    reverse_mapping: dict[VlanId, Translation]


def _mapping(lines: list[str], column: str) -> dict[str, Translation]:
    if not lines or not re.fullmatch(r"=+", lines[0]):
        raise ValueError(f"Invalid mapping divider: {lines[:1]}")
    _, rows = table("\n".join(lines[1:]), f"{column} Translated vlan-id")
    result: dict[str, Translation] = {}
    for line, values in rows:
        if not values[0].isdecimal():
            raise ValueError(f"Invalid VLAN mapping: {line}")
        row = entry(Translation, "translated_vlan_id", values[1:], line)
        add(result, values[0], row, line)
    return result


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) vt hardware if-id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template=(
        "show platform software fed switch <switch> vt hardware if-id <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) vt hardware if-id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed <mode> vt hardware if-id <if-id>",
)
class ShowPlatformSoftwareFedVtHardwareParser(
    BaseParser[
        ShowPlatformSoftwareFedVtHardwareResult,
        "ShowPlatformSoftwareFedVtHardwareResultWithNulls",
    ]
):
    """Read FED hardware VLAN translations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedVtHardwareResult:
        """Parse hardware VLAN translations."""
        parts = named_blocks(
            cli_lines(output), re.compile(r"(Forward|Reverse) Mapping")
        )
        result = ShowPlatformSoftwareFedVtHardwareResult()
        if "Forward" in parts:
            result["forward_mapping"] = _mapping(parts["Forward"], "Cvlan-id")
        if "Reverse" in parts:
            result["reverse_mapping"] = _mapping(parts["Reverse"], "Svlan-id")
        return result
