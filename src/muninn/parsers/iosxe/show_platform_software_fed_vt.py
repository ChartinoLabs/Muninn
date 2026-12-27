"""Parse IOS-XE FED VLAN translations."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import IfId, entry, table
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_vt import (
        ShowPlatformSoftwareFedVtResultWithNulls,
    )


class Translation(TypedDict, total=False):
    """Service VLAN and translation action."""

    svlan_id: int
    action: int | str


class ShowPlatformSoftwareFedVtResult(TypedDict):
    """Translation entries by interface ID and customer VLAN ID."""

    interfaces: dict[IfId, dict[VlanId, Translation]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) vt all",
    doc_template="show platform software fed switch <switch> vt all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) vt all",
    doc_template="show platform software fed <mode> vt all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) vt if-id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed switch <switch> vt if-id <if-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) vt if-id "
    r"(?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed <mode> vt if-id <if-id>",
)
class ShowPlatformSoftwareFedVtParser(
    BaseParser[
        ShowPlatformSoftwareFedVtResult, "ShowPlatformSoftwareFedVtResultWithNulls"
    ]
):
    """Read FED VLAN translations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedVtResult:
        """Parse VLAN translations."""
        lines = cli_lines(output)
        if (
            len(lines) < 3
            or lines[0] != "Displaying fed vlan_translate port data"
            or not re.fullmatch(r"=+", lines[1])
        ):
            raise ValueError(f"Invalid VLAN translation heading: {lines[:2]}")
        _, rows = table("\n".join(lines[2:]), "If-id Cvlan-id Svlan-id Action")
        interfaces: dict[str, dict[str, Translation]] = {}
        for line, values in rows:
            if_id, cvlan = values[:2]
            if not if_id.isdecimal() or not cvlan.isdecimal():
                raise ValueError(f"Invalid translation: {line}")
            row = entry(Translation, "svlan_id action", values[2:], line)
            add(interfaces.setdefault(if_id, {}), cvlan, row, line)
        return {"interfaces": interfaces}
