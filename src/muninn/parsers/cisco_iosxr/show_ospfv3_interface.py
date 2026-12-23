"""IOS-XR OSPFv3 interface detail."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_ospf_interface import FloodStatsEntry
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, OspfProcessId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_interface import (
        ShowOspfv3InterfaceResultWithNulls,
    )


class Interface(TypedDict):
    """OSPFv3 interface attributes and operational counters."""

    status: str
    line_protocol: str
    link_local_address: str
    interface_id: int
    area: str
    instance_id: int
    router_id: str
    network_type: str
    cost: int
    bandwidth: NotRequired[int]
    rib_lc_sync: NotRequired[bool]
    stub_host: NotRequired[bool]
    bfd_enabled: NotRequired[bool]
    bfd_interval_msec: NotRequired[int]
    bfd_multiplier: NotRequired[int]
    bfd_mode: NotRequired[str]
    transmit_delay: NotRequired[int]
    state: NotRequired[str]
    mtu: NotRequired[int]
    priority: NotRequired[int]
    dr_router_id: NotRequired[str]
    dr_address: NotRequired[str]
    bdr_router_id: NotRequired[str]
    bdr_address: NotRequired[str]
    hello_interval: NotRequired[int]
    dead_interval: NotRequired[int]
    wait_interval: NotRequired[int]
    retransmit_interval: NotRequired[int]
    hello_due_in: NotRequired[str]
    flood_stats: NotRequired[FloodStatsEntry]
    neighbor_count: NotRequired[int]
    adjacent_neighbor_count: NotRequired[int]
    neighbors: NotRequired[list[str]]
    suppress_hello_count: NotRequired[int]
    reference_count: NotRequired[int]


class Process(TypedDict):
    """Interfaces in one process."""

    interfaces: dict[InterfaceName, Interface]


class ShowOspfv3InterfaceResult(TypedDict):
    """OSPFv3 interfaces by process ID."""

    processes: dict[OspfProcessId, Process]


_HEADER = re.compile(
    rf"({INTERFACE_NAME}) is (\w[\w ]*), line protocol is (\w+)\n"
    r"Link Local address (\S+), Interface ID (\d+)\n"
    rf"Area (\S+), Process ID (\S+), Instance ID (\d+), Router ID ({IPV4_ADDRESS})\n"
    r"Network Type (\w+), Cost: (\d+)\n"
)
_FLOOD = re.compile(
    r"Index (\S+), flood queue length (\d+)\n"
    r"Next (\S+)\n"
    r"Last flood scan length is (\d+), maximum is (\d+)\n"
    r"Last flood scan time is (\d+) msec, maximum is (\d+) msec"
)


def _details(entry: Interface, body: str) -> None:
    if flood := _FLOOD.search(body):
        entry["flood_stats"] = FloodStatsEntry(
            index=flood[1],
            queue_length=int(flood[2]),
            next=flood[3],
            last_scan_length=int(flood[4]),
            max_scan_length=int(flood[5]),
            last_scan_time_msec=int(flood[6]),
            max_scan_time_msec=int(flood[7]),
        )
        body = body[: flood.start()] + body[flood.end() :]
    for line in body.splitlines():
        if line:
            _detail(entry, line)


def _transmit(entry: Interface, line: str) -> None:
    match = re.fullmatch(
        r"Transmit Delay is (\d+) sec, State (\w+),"
        r"(?: MTU (\d+),(?:\s+Priority (\d+))?)?",
        line,
    )
    if not match:
        raise ValueError(f"Malformed OSPFv3 interface detail: {line}")
    entry["transmit_delay"] = int(match[1])
    entry["state"] = match[2]
    if match[3]:
        entry["mtu"] = int(match[3])
    if match[4]:
        entry["priority"] = int(match[4])


def _link(entry: Interface, line: str) -> bool:
    """Read link and designated router lines, returning whether one matched."""
    if line == "Loopback interface is treated as a stub Host":
        entry["stub_host"] = True
    elif m := re.fullmatch(
        r"BFD enabled, interval (\d+) msec, multiplier (\d+), mode (\S+)", line
    ):
        entry["bfd_enabled"] = True
        entry["bfd_interval_msec"] = int(m[1])
        entry["bfd_multiplier"] = int(m[2])
        entry["bfd_mode"] = m[3]
    elif m := re.fullmatch(r"Bandwidth : (\d+)", line):
        entry["bandwidth"] = int(m[1])
    elif m := re.fullmatch(r"RIB LC sync (Yes|No)", line):
        entry["rib_lc_sync"] = m[1] == "Yes"
    elif line.startswith("Transmit Delay is "):
        _transmit(entry, line)
    elif m := re.fullmatch(
        rf"(Backup )?Designated [Rr]outer \(ID\) ({IPV4_ADDRESS})"
        r", local address (\S+)",
        line,
    ):
        if m[1]:
            entry["bdr_router_id"] = m[2]
            entry["bdr_address"] = m[3]
        else:
            entry["dr_router_id"] = m[2]
            entry["dr_address"] = m[3]
    else:
        return False
    return True


def _detail(entry: Interface, line: str) -> None:
    if _link(entry, line):
        return
    if m := re.fullmatch(
        r"Timer intervals configured, Hello (\d+), Dead (\d+)"
        r", Wait (\d+), Retransmit (\d+)",
        line,
    ):
        entry["hello_interval"] = int(m[1])
        entry["dead_interval"] = int(m[2])
        entry["wait_interval"] = int(m[3])
        entry["retransmit_interval"] = int(m[4])
    elif m := re.fullmatch(r"Hello due in (\S+)", line):
        entry["hello_due_in"] = m[1]
    elif m := re.fullmatch(
        r"Neighbor Count is (\d+), Adjacent neighbor count is (\d+)", line
    ):
        entry["neighbor_count"] = int(m[1])
        entry["adjacent_neighbor_count"] = int(m[2])
    elif m := re.fullmatch(
        rf"Adjacent with neighbor ({IPV4_ADDRESS})(?:\s+\([^)]+\))?", line
    ):
        entry.setdefault("neighbors", []).append(m[1])
    elif m := re.fullmatch(r"Suppress hello for (\d+) neighbor\(s\)", line):
        entry["suppress_hello_count"] = int(m[1])
    elif m := re.fullmatch(r"Reference count is (\d+)", line):
        entry["reference_count"] = int(m[1])
    else:
        raise ValueError(f"Malformed OSPFv3 interface detail: {line}")


@register(
    OS.CISCO_IOSXR,
    r"show ospfv3(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? interface"
    r"(?: (?P<interface>[A-Za-z][A-Za-z-]* ?\d\S*))?",
    doc_template="show ospfv3 [<process-id>] [vrf <vrf>] interface [<interface>]",
)
class ShowOspfv3InterfaceParser(
    BaseParser[ShowOspfv3InterfaceResult, "ShowOspfv3InterfaceResultWithNulls"]
):
    """Parse OSPFv3 interface blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3InterfaceResult:
        """Group canonical interfaces by process."""
        result = ShowOspfv3InterfaceResult(processes={})
        lines = "\n".join(
            line
            for line in map(str.strip, output.splitlines())
            if re.match(r"\S+ is .+, line protocol is ", line)
            or re.match(r"(?:Index \d|Next \d\(|Area \S+, Process ID )", line)
            or line.startswith(
                (
                    "Link Local address ",
                    "Network Type ",
                    "Loopback interface ",
                    "Bandwidth : ",
                    "RIB LC sync ",
                    "BFD enabled,",
                    "Transmit Delay is ",
                    "Designated Router (ID) ",
                    "Backup Designated ",
                    "Timer intervals configured,",
                    "Hello due in ",
                    "Last flood scan ",
                    "Neighbor Count is ",
                    "Adjacent with neighbor ",
                    "Suppress hello for ",
                    "Reference count is ",
                )
            )
        )
        for block in re.split(r"(?m)(?=^\S+ is \w[\w ]*, line protocol is )", lines):
            if not block:
                continue
            header = _HEADER.match(block)
            if not header:
                raise ValueError(f"Invalid OSPFv3 interface: {block}")
            (
                name,
                status,
                protocol,
                address,
                index,
                area,
                pid,
                instance,
                router,
                network,
                cost,
            ) = header.groups()
            entry = Interface(
                status=status,
                line_protocol=protocol,
                link_local_address=address,
                interface_id=int(index),
                area=area,
                instance_id=int(instance),
                router_id=router,
                network_type=network,
                cost=int(cost),
            )
            _details(entry, block[header.end() :])
            interfaces = result["processes"].setdefault(pid, {"interfaces": {}})[
                "interfaces"
            ]
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXR)
            if interface in interfaces:
                raise ValueError(f"Duplicate OSPFv3 interface: {interface}")
            interfaces[interface] = entry
        if not result["processes"]:
            raise ValueError("No OSPFv3 interfaces")
        return result
