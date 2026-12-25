"""Parse IOS-XE show lacp multi-chassis load-balance group <group>."""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._evpn import cells
from ._fields import add, blocks, cli_lines
from ._lag import columns, present
from ._mlacp import Fields, read_setting

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lacp_multi_chassis_load_balance_group import (
        ShowLacpMultiChassisLoadBalanceGroupResultWithNulls,
    )

GroupId = Annotated[str, SchemaDoc("Interchassis redundancy group ID.")]
InterfaceId = Annotated[str, SchemaDoc("P-mLACP interface ID.")]


class LocalConfiguration(TypedDict, total=False):
    """Local redundancy node."""

    node_id: str


class PeerInformation(TypedDict, total=False):
    """Peer node and synchronization state."""

    state: str
    node_id: str
    iccp_version: int


class InterfaceState(TypedDict, total=False):
    """Local port status and VLAN states on both peers."""

    local_port_state: str
    local_primary_vlan_state: str
    local_secondary_vlan_state: str
    peer_primary_vlan_state: str
    peer_secondary_vlan_state: str


class RedundancyGroup(TypedDict, total=False):
    """Group status, local and peer information, and interfaces."""

    rg_state: str
    iccp_version: int
    backbone_uplink_status: str
    local_configuration: LocalConfiguration
    peer_information: PeerInformation
    interfaces: dict[InterfaceId, InterfaceState]


class ShowLacpMultiChassisLoadBalanceGroupResult(TypedDict):
    """Interchassis redundancy groups by ID."""

    groups: dict[GroupId, RedundancyGroup]


_GROUP: Fields = {
    "RG State": ("rg_state", str),
    "ICCP Version": ("iccp_version", int),
    "Backbone Uplink Status": ("backbone_uplink_status", str),
}
_LOCAL: Fields = {"Node-id": ("node_id", str)}
_PEER: Fields = {
    **_LOCAL,
    "State": ("state", str),
    "ICCP Version": ("iccp_version", int),
}
_HEADERS = [
    "Interface Port State Local VLAN State Peer VLAN State",
    "ID Local Primary/Secondary Primary/Secondary",
]


def _pair(value: str, line: str) -> list[str]:
    if not present(value):
        return ["", ""]
    if not re.fullmatch(r"[^/\s]+/[^/\s]+", value):
        raise ValueError(f"Invalid P-mLACP VLAN states: {line}")
    return value.split("/")


_STATES: dict[str, Callable[[str], object]] = {
    "local_port_state": str,
    "local_primary_vlan_state": str,
    "local_secondary_vlan_state": str,
    "peer_primary_vlan_state": str,
    "peer_secondary_vlan_state": str,
}


def _interfaces(lines: list[str]) -> dict[str, InterfaceState]:
    if [" ".join(line.split()) for line in lines[:2]] != _HEADERS:
        raise ValueError(f"Invalid P-mLACP interface headings: {lines[:2]}")
    starts = [lines[0].index(label) for label in ("Interface", "Port", "Local", "Peer")]
    interfaces: dict[str, InterfaceState] = {}
    for line in lines[2:]:
        values = line.split()
        if len(values) < 4:
            values = cells(line, starts)
        if len(values) != 4 or not values[0].isdecimal() or not any(values[1:]):
            raise ValueError(f"Invalid P-mLACP interface: {line}")
        key, state, local, peer = values
        fields = columns(
            line, [state, *_pair(local, line), *_pair(peer, line)], _STATES
        )
        add(interfaces, key, cast(InterfaceState, fields), line)
    return interfaces


def _group(lines: list[str]) -> RedundancyGroup:
    data: dict = {}
    labels = _GROUP
    section = data
    legend = False
    for index, line in enumerate(lines):
        if line == "P-mLACP Interfaces":
            data["interfaces"] = _interfaces(lines[index + 1 :])
            break
        if line in {"Local Configuration:", "Peer Information:"}:
            local = line == "Local Configuration:"
            section = {}
            labels = _LOCAL if local else _PEER
            add(
                data,
                "local_configuration" if local else "peer_information",
                section,
                line,
            )
        elif (legend or line.startswith("States:")) and re.fullmatch(
            r"(?:States:\s+)?\S+\s+-\s+\S+\s+\S+\s+-\s+\S+", line
        ):
            legend = True
        else:
            read_setting(line, labels, section)
    if not data:
        raise ValueError("Missing redundancy group data")
    return cast(RedundancyGroup, data)


@register(
    OS.CISCO_IOSXE,
    r"show lacp multi-chassis load-balance group (?P<group>\d+)",
    doc_template="show lacp multi-chassis load-balance group <group>",
)
class ShowLacpMultiChassisLoadBalanceGroupParser(
    BaseParser[
        ShowLacpMultiChassisLoadBalanceGroupResult,
        "ShowLacpMultiChassisLoadBalanceGroupResultWithNulls",
    ]
):
    """Parse show lacp multi-chassis load-balance group <group>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLacpMultiChassisLoadBalanceGroupResult:
        """Keep local and peer settings separate from group state."""
        groups: dict[str, RedundancyGroup] = {}
        for header, lines in blocks(
            cli_lines(output), r"Interchassis Redundancy Group (\d+)"
        ):
            add(groups, header[1], _group(lines), header[0])
        if not groups:
            raise ValueError("Missing interchassis redundancy groups")
        return {"groups": groups}
