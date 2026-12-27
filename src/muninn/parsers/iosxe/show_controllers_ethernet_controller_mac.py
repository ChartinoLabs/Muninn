"""Parse IOS-XE show controllers ethernet-controller <interface> mac output."""

from typing import (
    TYPE_CHECKING,
    ClassVar,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import (
    Diagnostic,
    controller_lines,
)
from muninn.parsers.iosxe._fed_asic_npu import (
    Field,
    MacStatus,
    MultiportPhy,
    ObjectName,
    Reading,
    read_dsc_dump,
)
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_mac import (
        ShowControllersEthernetControllerMacResultWithNulls,
    )


class ShowControllersEthernetControllerMacResult(TypedDict):
    """MAC dump and port diagnostics for one Ethernet interface."""

    interface: str
    if_id: int
    asic_instance: int
    port: int
    link: int
    command: int
    mpp_ports: NotRequired[dict[ObjectName, MacStatus]]
    multiport_phys: NotRequired[dict[ObjectName, MultiportPhy]]
    mac_ports: NotRequired[dict[ObjectName, dict[Field, dict[Field, Reading]]]]
    diagnostic: NotRequired[Diagnostic]


@register(
    OS.CISCO_IOSXE,
    rf"show controllers ethernet-controller (?P<interface>{PORT_ARGUMENT}) mac",
    doc_template="show controllers ethernet-controller <interface> mac",
)
class ShowControllersEthernetControllerMacParser(
    BaseParser[
        ShowControllersEthernetControllerMacResult,
        "ShowControllersEthernetControllerMacResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> mac."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowControllersEthernetControllerMacResult:
        """Read the MAC status object and the surrounding diagnostics."""
        interface, if_id, lines = controller_lines(output)
        lines.expect(r"\*+ MAC status - DSC DUMP \*+")
        return ShowControllersEthernetControllerMacResult(
            interface=interface, if_id=if_id, **read_dsc_dump(lines)
        )
