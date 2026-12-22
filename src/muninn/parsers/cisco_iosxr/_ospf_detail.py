"""OSPF and OSPFv3 adjacency details."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.os import OS
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import LocalInterface, SchemaDoc
from muninn.utils import canonical_interface_name

from ._ospf import fields, insert, logical_lines, sections

NeighborId = Annotated[str, SchemaDoc("Neighbor's OSPF router ID.")]
VrfKey = Annotated[str, SchemaDoc("VRF name or `default` when no VRF name is shown.")]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class Neighbor(TypedDict, total=False):
    """Adjacency fields."""

    priority: int
    state: str
    state_changes: int
    dr: str
    bdr: str
    interface_id: int
    link_local_address: str
    options: str
    lls_options: str
    dead_time: str
    up_time: str
    dbd_retransmissions: int
    index: str
    retransmission_queue_length: int
    retransmissions: int
    first: str
    next: str
    last_scan_length: int
    maximum_scan_length: int
    last_scan_time_ms: int
    maximum_scan_time_ms: int
    nsr_sync_pending: int
    ack_high_water_mark: int
    bfd_status: str
    address: str
    area: str
    bfd: str
    bfd_mode: str


_NEIGHBOR = {
    "Neighbor priority is ": (
        r"(?P<priority>\d+)"
        r"(?:, State is (?P<state>[^,]+)"
        r"(?:, (?P<state_changes>\d+) state changes)?)?"
    ),
    "DR is ": rf"(?P<dr>{IPV4_ADDRESS})(?: BDR is (?P<bdr>{IPV4_ADDRESS}))?",
    "Neighbor: interface-id ": (
        r"(?P<interface_id>\d+)(?:, link-local address (?P<link_local_address>\S+))?"
    ),
    "Neighbor Interface ID:": r"(?P<interface_id>\d+)",
    "Options is ": r"(?P<options>.+)",
    "LLS Options is ": r"(?P<lls_options>.+)",
    "Dead timer due in ": r"(?P<dead_time>\S+)",
    "Neighbor is up for ": r"(?P<up_time>\S+)",
    "Number of DBD retrans during last exchange ": r"(?P<dbd_retransmissions>\d+)",
    "Index ": (
        r"(?P<index>[^,]+)"
        r"(?:, retransmission queue length (?P<retransmission_queue_length>\d+)"
        r"(?:, number of retransmission (?P<retransmissions>\d+))?)?"
    ),
    "First ": r"(?P<first>\S+)(?: Next (?P<next>\S+))?",
    "Last retransmission scan length is ": (
        r"(?P<last_scan_length>\d+)(?:, maximum is (?P<maximum_scan_length>\d+))?"
    ),
    "Last retransmission scan time is ": (
        r"(?P<last_scan_time_ms>\d+) msec"
        r"(?:, maximum is (?P<maximum_scan_time_ms>\d+) msec)?"
    ),
    "LS Ack list:": (
        r"NSR-sync pending (?P<nsr_sync_pending>\d+)"
        r"(?:, high water mark (?P<ack_high_water_mark>\d+))?"
    ),
    "Neighbor BFD status:": r"(?P<bfd_status>.+)",
}


class Process(TypedDict):
    """Neighbors by interface and router ID."""

    neighbors: dict[LocalInterface, dict[NeighborId, Neighbor]]
    total_neighbor_count: NotRequired[int]


class Neighbors(TypedDict):
    """VRFs by name, then process ID."""

    vrfs: dict[VrfKey, dict[ProcessId, Process]]


def _neighbor(process: Process, header: re.Match[str], body: list[str]) -> None:
    paths = [line for line in body if line.startswith("In the area ")]
    path = (
        re.match(
            r"In the area (\S+) via interface ([^,\s]+)(?=$|[,\s])(?:(?:\s*,)?\s+BFD"
            r" ([^,\s]+)(?:, Mode: (.+))?)?",
            paths[0],
        )
        if len(paths) == 1
        else None
    )
    if not path:
        raise ValueError(f"Invalid interface for neighbor {header[1]}")
    entry = fields(Neighbor, body, _NEIGHBOR)
    if not entry:
        raise ValueError("Empty neighbor")
    entry["area"] = path[1]
    if header[2]:
        entry["address"] = header[2]
    if path[3]:
        entry["bfd"] = path[3]
    if path[4]:
        entry["bfd_mode"] = path[4]
    interface = canonical_interface_name(path[2], os=OS.CISCO_IOSXR)
    insert(process["neighbors"].setdefault(interface, {}), header[1], entry)


def parse_neighbors(output: str) -> Neighbors:
    """Read process totals and per-interface neighbors."""
    result = Neighbors(vrfs={})
    lines = logical_lines(output)
    for header, body in sections(
        lines,
        "Neighbors for OSPF",
        r"Neighbors for OSPF(?:v3)? ([^,\s]+)(?:, VRF (\S+))?",
    ):
        process = Process(neighbors={})
        insert(
            result["vrfs"].setdefault(header[2] or "default", {}), header[1], process
        )
        for row, data in sections(
            body,
            r"Neighbor (?:[^,]+, interface address |\d)",
            rf"Neighbor ({IPV4_ADDRESS})(?:, interface address ([^,\s]+))?",
        ):
            _neighbor(process, row, data)
        _totals(process, body)
    if not result["vrfs"]:
        raise ValueError("No neighbor sections")
    return result


def _totals(process: Process, body: list[str]) -> None:
    for line in body:
        if total := re.match(r"Total neighbor count:\s*(\d+)(?=$|[\s,;])", line):
            if "total_neighbor_count" in process:
                raise ValueError("Duplicate neighbor total")
            process["total_neighbor_count"] = int(total[1])
        elif line.startswith("In the area ") and (
            not process["neighbors"] or "total_neighbor_count" in process
        ):
            raise ValueError("Unexpected neighbor interface")
