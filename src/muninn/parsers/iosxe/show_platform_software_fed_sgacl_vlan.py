"""Parse IOS-XE FED SGACL VLAN hardware states."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_access import fed_lines, heading, table_rows
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_sgacl_vlan import (
        ShowPlatformSoftwareFedSgaclVlanResultWithNulls,
    )


class Vlan(TypedDict, total=False):
    """Hardware programming status."""

    hw_state: str


class ShowPlatformSoftwareFedSgaclVlanResult(TypedDict):
    """Hardware state by printed VLAN identifier."""

    vlans: dict[VlanId, Vlan]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) sgacl vlan",
    doc_template="show platform software fed switch <switch> sgacl vlan",
)
class ShowPlatformSoftwareFedSgaclVlanParser(
    BaseParser[
        ShowPlatformSoftwareFedSgaclVlanResult,
        "ShowPlatformSoftwareFedSgaclVlanResultWithNulls",
    ]
):
    """Parse FED SGACL VLAN hardware states."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSgaclVlanResult:
        """Read SGACL VLAN hardware states."""
        lines = fed_lines(output)
        heading(lines, "Vlan id HW state")
        vlans: dict[str, Vlan] = {}
        for row in table_rows(lines, r"vlan(\d+)(?:\s+(.+))?"):
            entry = Vlan()
            if row[2] and not is_placeholder(row[2]):
                entry["hw_state"] = row[2]
            add(vlans, row[1], entry, row[0])
        lines.finish()
        return {"vlans": vlans}
