"""Parse IOS-XE show controllers ethernet-controller <interface> phy detail output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._ethernet_controller import controller_lines
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_phy_detail import (
        ShowControllersEthernetControllerPhyDetailResultWithNulls,
    )


RegisterAddress = Annotated[str, SchemaDoc("Hexadecimal PHY register address.")]
PhyDevice = Annotated[str, SchemaDoc("Device identifier printed after Dev.")]


class Register(TypedDict):
    """Register contents in both printed representations."""

    name: str
    value: NotRequired[str]
    bits: NotRequired[str]


class ShowControllersEthernetControllerPhyDetailResult(TypedDict):
    """PHY register dump with optional device addressing."""

    interface: str
    if_id: int
    registers: NotRequired[dict[RegisterAddress, Register]]
    devices: NotRequired[dict[PhyDevice, dict[RegisterAddress, Register]]]


@register(
    OS.CISCO_IOSXE,
    r"show controllers ethernet-controller "
    rf"(?P<interface>{PORT_ARGUMENT}) phy detail",
    doc_template="show controllers ethernet-controller <interface> phy detail",
)
class ShowControllersEthernetControllerPhyDetailParser(
    BaseParser[
        ShowControllersEthernetControllerPhyDetailResult,
        "ShowControllersEthernetControllerPhyDetailResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> phy detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersEthernetControllerPhyDetailResult:
        """Read phy detail output."""
        interface, if_id, lines = controller_lines(output)
        result = ShowControllersEthernetControllerPhyDetailResult(
            interface=interface, if_id=if_id
        )
        if not lines.rows:
            raise ValueError("Missing PHY register rows")
        while lines.rows:
            row = lines.expect(
                rf"([\da-fA-F]+)\s*:\s*([\da-fA-F]{{4}}|{PLACEHOLDER})\s+(.+?)"
                r"(?:\s*\(Dev (\S+)\))?\s*:\s*"
                rf"([01]{{4}}(?:\s+[01]{{4}}){{3}}|{PLACEHOLDER})?"
            )
            if row[4]:
                registers = result.setdefault("devices", {}).setdefault(row[4], {})
            else:
                registers = result.setdefault("registers", {})
            entry = Register(name=row[3])
            if not is_placeholder(row[2]):
                entry["value"] = row[2]
            if row[5] and not is_placeholder(row[5]):
                entry["bits"] = row[5]
            add(registers, row[1], entry, row[0])
        return result
