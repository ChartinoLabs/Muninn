"""Parse IOS-XR show spanning-tree mst <name>."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS, SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_spanning_tree_mst import ResultWithNulls

MstInstanceNumber = Annotated[str, SchemaDoc("MST instance number.")]


class Port(TypedDict):
    """Local and designated port information."""

    priority: int
    port_number: int
    cost: int
    role: str
    status: str
    designated_cost: NotRequired[int]
    designated_bridge_priority: int
    designated_bridge_address: str
    designated_port_priority: int
    designated_port_number: int


class Bridge(TypedDict):
    """Bridge identifier."""

    priority: int
    address: str


class CistRoot(Bridge):
    """Common spanning tree root."""

    external_cost: int


class TimedBridge(Bridge):
    """Bridge with spanning tree timers."""

    max_age_seconds: int
    forward_delay_seconds: int


class RootId(TimedBridge):
    """Regional root information."""

    is_root: NotRequired[bool]
    internal_cost: int


class BridgeId(TimedBridge):
    """Local bridge information."""

    priority_base: int
    sys_id_ext: int
    max_hops: int
    transmit_hold_count: int


class Instance(TypedDict):
    """MST instance and its port table."""

    name: str
    mapped_vlans: NotRequired[list[str]]
    cist_root: NotRequired[CistRoot]
    root_id: NotRequired[RootId]
    bridge_id: NotRequired[BridgeId]
    interfaces: NotRequired[dict[InterfaceName, Port]]


class Result(TypedDict):
    """MST operating mode and instances."""

    mode: NotRequired[str]
    instances: dict[MstInstanceNumber, Instance]


def _ports(lines: Lines) -> dict[str, Port]:
    lines.require(r"Interface\s+Port ID\s+(?:Role State )?Designated\s+Port ID")
    blocked = lines.line.startswith("Name ")
    if blocked:
        lines.require(
            r"Name\s+Prio\.Nbr Cost\s+Role State\s+Cost Bridge ID\s+Prio\.Nbr"
        )
    else:
        lines.require(r"Pri\.Nbr Cost\s+Bridge ID\s+Pri\.Nbr")
    lines.require(SEPARATOR_DASH_SPACE)
    cost = r"(?P<designated>\d+)\s+" if blocked else ""
    pattern = (
        rf"({INTERFACE_NAME})\s+(\d+)\.(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+"
        rf"{cost}(\d+)\s+({MAC_ADDRESS})\s+(\d+)\.(\d+)"
    )
    ports: dict[str, Port] = {}
    while lines.line and not lines.line.startswith("MSTI "):
        row = lines.require(pattern)
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
        check_new(ports, name, row[0])
        priority, address, port_priority, number = row.groups()[-4:]
        port = Port(
            priority=int(row[2]),
            port_number=int(row[3]),
            cost=int(row[4]),
            role=row[5],
            status=row[6],
            designated_bridge_priority=int(priority),
            designated_bridge_address=address,
            designated_port_priority=int(port_priority),
            designated_port_number=int(number),
        )
        if blocked:
            port["designated_cost"] = int(row["designated"])
        ports[name] = port
    return ports


def _mapped_vlans(lines: Lines, first: str) -> list[str]:
    ranges = first
    while continuation := lines.take(r"[\d, -]+"):
        if not ranges.endswith((",", "-")) and not continuation[0].startswith(
            (",", "-")
        ):
            ranges += ","
        ranges += continuation[0]
    ranges = ranges.replace(" ", "")
    if not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", ranges):
        raise ValueError(ranges)
    return ranges.split(",")


def _root(lines: Lines) -> RootId:
    priority = lines.require(r"Root ID\s+Priority\s+(\d+)")
    address = lines.require(rf"Address\s+({MAC_ADDRESS})")
    local = lines.take("This bridge is the root")
    cost = lines.require(r"Int Cost\s+(\d+)")
    timers = lines.require(r"Max Age (\d+) sec, Forward Delay (\d+) sec")
    root = RootId(
        priority=int(priority[1]),
        address=address[1],
        internal_cost=int(cost[1]),
        max_age_seconds=int(timers[1]),
        forward_delay_seconds=int(timers[2]),
    )
    if local:
        root["is_root"] = True
    return root


def _bridge(lines: Lines) -> BridgeId:
    bridge = lines.require(
        r"Bridge ID\s+Priority\s+(\d+) \(priority (\d+) sys-id-ext (\d+)\)"
    )
    address = lines.require(rf"Address\s+({MAC_ADDRESS})")
    timers = lines.require(r"Max Age (\d+) sec, Forward Delay (\d+) sec")
    limits = lines.require(r"Max Hops (\d+), Transmit Hold count\s+(\d+)")
    return BridgeId(
        priority=int(bridge[1]),
        address=address[1],
        max_age_seconds=int(timers[1]),
        forward_delay_seconds=int(timers[2]),
        priority_base=int(bridge[2]),
        sys_id_ext=int(bridge[3]),
        max_hops=int(limits[1]),
        transmit_hold_count=int(limits[2]),
    )


def _instance(lines: Lines, name: str) -> Instance:
    entry = Instance(name=name)
    if vlans := lines.take(r"VLANS Mapped: ([\d, -]+)"):
        entry["mapped_vlans"] = _mapped_vlans(lines, vlans[1])
    if priority := lines.take(r"CIST Root\s+Priority\s+(\d+)"):
        address = lines.require(rf"Address\s+({MAC_ADDRESS})")
        cost = lines.require(r"Ext Cost\s+(\d+)")
        entry["cist_root"] = CistRoot(
            priority=int(priority[1]), address=address[1], external_cost=int(cost[1])
        )
    if lines.line.startswith("Root ID"):
        entry["root_id"] = _root(lines)
    if lines.line.startswith("Bridge ID"):
        entry["bridge_id"] = _bridge(lines)
    if lines.line.startswith("Interface") and (ports := _ports(lines)):
        entry["interfaces"] = ports
    return entry


@register(OS.CISCO_IOSXR, r"show spanning-tree mst (?P<name>\S+)")
class ShowSpanningTreeMstParser(BaseParser[Result, "ResultWithNulls"]):
    """Read IOS-XR MST instance and blocked port tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Keep the designated cost only in the table that prints it."""
        lines = Lines(output)
        result = Result(instances={})
        if lines.take(r"Role:\s+.+"):
            lines.require(r"State:\s+.+")
        if mode := lines.take(r"Operating in (.+) mode"):
            result["mode"] = mode[1]
        while header := lines.take(r"MSTI (\d+) \((\S+)\):"):
            check_new(result["instances"], header[1], header[0])
            result["instances"][header[1]] = _instance(lines, header[2])
        if lines.line or not result["instances"]:
            raise ValueError(lines.line or "Missing MST instances")
        return result
