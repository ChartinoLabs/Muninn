"""Parse IOS-XR show spanning-tree pvrst."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr._l2_lines import l2_lines, number
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS, SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_spanning_tree_mst import TimedBridge

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_spanning_tree_pvrst import ResultWithNulls


class RootId(TimedBridge):
    """Root bridge of a VLAN."""

    is_root: NotRequired[bool]


class BridgeId(TimedBridge):
    """Local bridge and transmit hold count."""

    priority_base: int
    sys_id_ext: int
    transmit_hold_count: NotRequired[int]


class Port(TypedDict):
    """Local port and the designated bridge and port when known."""

    priority: int
    port_number: int
    cost: NotRequired[int]
    role: NotRequired[str]
    status: NotRequired[str]
    designated_bridge_priority: NotRequired[int]
    designated_bridge_address: NotRequired[str]
    designated_port_priority: NotRequired[int]
    designated_port_number: NotRequired[int]


class Vlan(TypedDict):
    """Root, bridge and port information for one VLAN."""

    root_id: NotRequired[RootId]
    bridge_id: NotRequired[BridgeId]
    interfaces: NotRequired[dict[InterfaceName, Port]]


class Result(TypedDict):
    """Per-VLAN rapid spanning tree."""

    vlans: dict[VlanId, Vlan]


_TIMERS = r"Max Age (\d+) sec, Forward Delay (\d+) sec"


def _ports(lines: Lines) -> dict[str, Port]:
    lines.require(r"Interface\s+Port ID\s+Role State Designated\s+Port ID")
    lines.require(r"Pri\.Nbr Cost\s+Bridge ID\s+Pri\.Nbr")
    lines.require(SEPARATOR_DASH_SPACE)
    ports: dict[str, Port] = {}
    while lines.line and not lines.line.startswith("VLAN "):
        name = lines.require(rf"({INTERFACE_NAME})(?:\s+(.+))?")
        interface = canonical_interface_name(name[1], os=OS.CISCO_IOSXR)
        check_new(ports, interface, name[0])
        data = name[2] or lines.require(".+")[0]
        ports[interface] = _port(data, name[0] if name[2] else data)
    return ports


def _port(data: str, line: str) -> Port:
    row = re.fullmatch(
        r"(\d+)\.(\d+)\s+(\S+)\s+(\S+)\s+(\S+)"
        r"(?:\s+(\S+)\s+(\S+)(?:\s+(\S+))?)?",
        data,
    )
    if not row:
        raise ValueError(line)
    port = Port(priority=int(row[1]), port_number=int(row[2]))
    if not placeholder(row[3]):
        port["cost"] = number(row[3], line)
    if not placeholder(row[4]):
        port["role"] = row[4]
    if not placeholder(row[5]):
        port["status"] = row[5]
    if row[6] and not placeholder(row[6]):
        port["designated_bridge_priority"] = number(row[6], line)
    if row[7] and not placeholder(row[7]):
        if not re.fullmatch(MAC_ADDRESS, row[7]):
            raise ValueError(line)
        port["designated_bridge_address"] = row[7]
    if row[8] and not placeholder(row[8]):
        if not (pair := re.fullmatch(r"(\d+)\.(\d+)", row[8])):
            raise ValueError(line)
        port["designated_port_priority"] = int(pair[1])
        port["designated_port_number"] = int(pair[2])
    return port


def _vlan(lines: Lines) -> Vlan:
    vlan = Vlan()
    if root := lines.take(r"Root ID\s+Priority\s+(\d+)"):
        address = lines.require(rf"Address\s+({MAC_ADDRESS})")
        local = lines.take("This bridge is the root")
        timers = lines.require(_TIMERS)
        vlan["root_id"] = RootId(
            priority=int(root[1]),
            address=address[1],
            max_age_seconds=int(timers[1]),
            forward_delay_seconds=int(timers[2]),
        )
        if local:
            vlan["root_id"]["is_root"] = True
    if bridge := lines.take(
        r"Bridge ID\s+Priority\s+(\d+) \(priority (\d+) sys-id-ext (\d+)\)"
    ):
        address = lines.require(rf"Address\s+({MAC_ADDRESS})")
        timers = lines.require(_TIMERS)
        vlan["bridge_id"] = BridgeId(
            priority=int(bridge[1]),
            priority_base=int(bridge[2]),
            sys_id_ext=int(bridge[3]),
            address=address[1],
            max_age_seconds=int(timers[1]),
            forward_delay_seconds=int(timers[2]),
        )
        if count := lines.take(r"Transmit Hold count\s+(\S+)"):
            if not placeholder(count[1]):
                vlan["bridge_id"]["transmit_hold_count"] = number(count[1], count[0])
    if lines.line.startswith("Interface"):
        vlan["interfaces"] = _ports(lines)
    if not vlan:
        raise ValueError(lines.line or "Missing VLAN details")
    return vlan


@register(
    OS.CISCO_IOSXR,
    r"show spanning-tree pvrst (?P<name>\S+)",
    doc_template="show spanning-tree pvrst <name>",
)
class ShowSpanningTreePvrstParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show spanning-tree pvrst."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read the bridge IDs and designated ports by VLAN."""
        lines = l2_lines(output)
        result = Result(vlans={})
        if lines.take(r"Role:\s+.+"):
            lines.require(r"State:\s+.+")
        while header := lines.take(r"VLAN (\d+):"):
            check_new(result["vlans"], header[1], header[0])
            result["vlans"][header[1]] = _vlan(lines)
        if lines.line or not result["vlans"]:
            raise ValueError(lines.line or "Missing VLANs")
        return result
