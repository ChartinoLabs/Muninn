"""Parse IOS-XE show pm vp interface output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._pm_state import StateMachine, state_machine
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pm_vp_interface import ShowPmVpInterfaceResultWithNulls


class ShowPmVpInterfaceResult(TypedDict):
    """Port manager virtual port and forwarding state."""

    vp: str
    port: str
    vlan: str
    es: NotRequired[int]
    stp: NotRequired[str]
    link: NotRequired[str]
    fwd: NotRequired[str]
    state_machine: NotRequired[StateMachine]


@register(
    OS.CISCO_IOSXE,
    rf"show pm vp interface (?P<interface>{INTERFACE_ARGUMENT}) (?P<vlan>\d+)",
    doc_template="show pm vp interface <interface> <vlan>",
)
class ShowPmVpInterfaceParser(
    BaseParser[ShowPmVpInterfaceResult, "ShowPmVpInterfaceResultWithNulls"]
):
    """Parse show pm vp interface on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPmVpInterfaceResult:
        """Read virtual port identifiers from the data row."""
        lines = Lines("\n".join(cli_lines(output)))
        lines.take(rf"(?i)(?:\S+[#>]\s*)?sh pm vp interface {INTERFACE_ARGUMENT} \d+")
        row = lines.expect(
            r"vp:\s+(0x[\dA-Fa-f]+): (\d+/\d+)\((\d+)\) es: " + NUMBER + ", "
            r"stp (.+?), link (.+?), fwd (.+)"
        )
        result = ShowPmVpInterfaceResult(
            vp=row[1],
            port=row[2],
            vlan=row[3],
        )
        if row[4]:
            result["es"] = int(row[4])
        if has_value(row[5]):
            result["stp"] = row[5]
        if has_value(row[6]):
            result["link"] = row[6]
        if has_value(row[7]):
            result["fwd"] = row[7]
        if lines.next_line.startswith("sm("):
            result["state_machine"] = state_machine(lines)
        lines.finish()
        return result
