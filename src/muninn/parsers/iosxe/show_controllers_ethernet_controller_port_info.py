"""Parse IOS-XE show controllers ethernet-controller <interface> port-info output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import bracket_fields, controller_lines
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_port_info import (
        ShowControllersEthernetControllerPortInfoResultWithNulls,
    )


class PortContext(TypedDict, total=False):
    """Port Context Information."""

    lpn: int
    asic_num: int
    asic_port: int
    is_init: int
    context_name: str
    is_disabled: int
    is_bc_inserted: int
    is_bc_forced: int
    is_qsa_module: int
    admin_link_state: int | str
    default_speed: int | str
    duplex: int | str
    speed: int | str
    max_speed: int | str
    flowcontrol: int | str
    fec_mode: int | str
    poll_link_status: int | str
    speed_cfg_replay_required: int
    speed_cfg_replayed: int
    an_cfg_replay_required: int
    an_cfg_replayed: int


class ShowControllersEthernetControllerPortInfoResult(TypedDict):
    """Port Context Information for one interface."""

    interface: str
    if_id: int
    port_context: PortContext


_LABELS = {
    "Lpn": "lpn",
    "AsicNum": "asic_num",
    "AsicPort": "asic_port",
    "IsInit": "is_init",
    "ContextName": "context_name",
    "IsDisabled": "is_disabled",
    "IsBc Inserted": "is_bc_inserted",
    "IsBc Forced": "is_bc_forced",
    "IsQsa Module": "is_qsa_module",
    "Admin link state": "admin_link_state",
    "default_speed": "default_speed",
    "duplex": "duplex",
    "speed": "speed",
    "max speed": "max_speed",
    "Flowcontrol": "flowcontrol",
    "fec mode": "fec_mode",
    "Poll link status": "poll_link_status",
    "Speed cfg replay required": "speed_cfg_replay_required",
    "Speed cfg replayed": "speed_cfg_replayed",
    "AN cfg replay required": "an_cfg_replay_required",
    "AN cfg replayed": "an_cfg_replayed",
}


@register(
    OS.CISCO_IOSXE,
    r"show controllers ethernet-controller "
    rf"(?P<interface>{PORT_ARGUMENT}) port-info",
    doc_template="show controllers ethernet-controller <interface> port-info",
)
class ShowControllersEthernetControllerPortInfoParser(
    BaseParser[
        ShowControllersEthernetControllerPortInfoResult,
        "ShowControllersEthernetControllerPortInfoResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> port-info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersEthernetControllerPortInfoResult:
        """Read port-info output."""
        interface, if_id, lines = controller_lines(output)
        lines.expect("Port Context Information")
        return ShowControllersEthernetControllerPortInfoResult(
            interface=interface,
            if_id=if_id,
            port_context=cast(PortContext, bracket_fields(lines, _LABELS)),
        )
