"""Parse IOS-XE show idprom tan switch output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._idprom_eeprom import Components, read_components
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_idprom_tan_switch import (
        ShowIdpromTanSwitchResultWithNulls,
    )


class Assembly(TypedDict, total=False):
    """Top assembly part and revision identifiers."""

    top_assembly_part_number: str
    top_assembly_revision: str


class ShowIdpromTanSwitchResult(Components):
    """Top assembly numbers by switch."""

    switches: NotRequired[dict[SwitchNumber, Assembly]]


@register(OS.CISCO_IOSXE, "show idprom tan")
@register(
    OS.CISCO_IOSXE,
    r"show idprom tan switch (?P<switch>\d+)",
    doc_template="show idprom tan switch <switch>",
)
@register(OS.CISCO_IOSXE, "show idprom tan switch all")
class ShowIdpromTanSwitchParser(
    BaseParser[ShowIdpromTanSwitchResult, "ShowIdpromTanSwitchResultWithNulls"]
):
    """Parse show idprom tan switch on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIdpromTanSwitchResult:
        """Keep leading zeros in switch numbers and revisions."""
        rows = cli_lines(output)
        if rows and rows[0].endswith(" Idprom:"):
            return ShowIdpromTanSwitchResult(**read_components(rows))
        switches: dict[str, Assembly] = {}
        for header, body in blocks(rows, r"Switch (\d+)"):
            lines = Lines("\n".join(body))
            lines.expect("-+")
            assembly = Assembly()
            if part := lines.value(r"Top Assy\. Part Number\s*:\s*(.*)"):
                assembly["top_assembly_part_number"] = part
            if revision := lines.value(r"Top Assy\. Revision Number\s*:\s*(.*)"):
                assembly["top_assembly_revision"] = revision
            lines.finish()
            if not assembly:
                raise ValueError(f"Missing assembly data: {header[0]}")
            add(switches, header[1], assembly, header[0])
        if not switches:
            raise ValueError("No switches found")
        return {"switches": switches}
