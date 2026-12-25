"""Parse IOS-XE show lacp multi-chassis load-balance port-channel <port-channel>."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._lag import interface
from ._mlacp import Fields, read_setting
from ._mpls import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lacp_multi_chassis_load_balance_port_channel import (
        ShowLacpMultiChassisLoadBalancePortChannelResultWithNulls,
    )


class LocalConfiguration(TypedDict, total=False):
    """P-mLACP configuration and VLAN assignments."""

    p_mlacp_enabled: str
    redundancy_group: str
    revertive_mode: str
    primary_vlans: str
    secondary_vlans: str


class LocalInterfaceState(TypedDict, total=False):
    """Local interface state and optional timer or failure flags."""

    interface_id: str
    port_state: str
    reverting_seconds: int
    fail_flags: str
    primary_vlan_state: str
    secondary_vlan_state: str


class PeerInterfaceState(TypedDict, total=False):
    """Peer interface ID and VLAN states."""

    interface_id: str
    primary_vlan_state: str
    secondary_vlan_state: str


class PortChannel(TypedDict, total=False):
    """Settings and state sections for one port-channel."""

    local_configuration: LocalConfiguration
    local_interface_state: LocalInterfaceState
    peer_interface_state: PeerInterfaceState


class ShowLacpMultiChassisLoadBalancePortChannelResult(TypedDict):
    """Multi-chassis state by port-channel interface."""

    port_channels: dict[InterfaceName, PortChannel]


_CONFIG: Fields = {
    "P-mLACP Enabled": ("p_mlacp_enabled", str),
    "Redundancy Group": ("redundancy_group", str),
    "Revertive Mode": ("revertive_mode", str),
    "Primary VLANs": ("primary_vlans", str),
    "Secondary VLANs": ("secondary_vlans", str),
}
_PEER: Fields = {
    "Interface ID": ("interface_id", str),
    "Primary VLAN State": ("primary_vlan_state", str),
    "Secondary VLAN State": ("secondary_vlan_state", str),
}
_LOCAL: Fields = {
    **_PEER,
    "Port State": ("port_state", str),
    "Fail Flags": ("fail_flags", str),
}
_SECTIONS = {
    "Local Configuration:": ("local_configuration", _CONFIG),
    "Local Interface State:": ("local_interface_state", _LOCAL),
    "Peer Interface State:": ("peer_interface_state", _PEER),
}


def _channel(lines: list[str]) -> PortChannel:
    data: dict = {}
    for header, body in blocks(lines, "|".join(_SECTIONS)):
        key, labels = _SECTIONS[header[0]]
        section: dict = {}
        for line in body:
            read_setting(line, labels, section)
        state = section.get("port_state", "")
        if timer := re.fullmatch(rf"(.+?)\s+\({NUMBER} seconds?\)", state):
            section["port_state"] = timer[1]
            if timer[2]:
                section["reverting_seconds"] = int(timer[2])
        add(data, key, section, header[0])
    if not data:
        raise ValueError("Missing P-mLACP port-channel data")
    return cast(PortChannel, data)


@register(
    OS.CISCO_IOSXE,
    r"show lacp multi-chassis load-balance port-channel (?P<port_channel>\d+)",
    doc_template="show lacp multi-chassis load-balance port-channel <port-channel>",
)
class ShowLacpMultiChassisLoadBalancePortChannelParser(
    BaseParser[
        ShowLacpMultiChassisLoadBalancePortChannelResult,
        "ShowLacpMultiChassisLoadBalancePortChannelResultWithNulls",
    ]
):
    """Parse show lacp multi-chassis load-balance port-channel <port-channel>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLacpMultiChassisLoadBalancePortChannelResult:
        """Read configuration and the two independent interface state sections."""
        channels: dict[str, PortChannel] = {}
        for header, lines in blocks(cli_lines(output), r"Interface Port-Channel (\d+)"):
            add(
                channels,
                interface("Port-Channel" + header[1]),
                _channel(lines),
                header[0],
            )
        if not channels:
            raise ValueError("Missing P-mLACP port-channels")
        return {"port_channels": channels}
