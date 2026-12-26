"""Parse IOS-XE show ospfv3 <process-id> neighbor output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    VALUE,
    VRF_FAMILY,
    insert,
    number_or_text,
    parse_processes,
    reported,
)
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    INTERFACE_NAME_RE,
    IPV4_ADDRESS,
)
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    LocalInterface,
    NeighborRouterId,
    OspfProcessId,
    VrfName,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_neighbor import (
        ShowOspfv3NeighborResultWithNulls,
    )


class NeighborEntry(TypedDict):
    """Adjacency on one local interface."""

    priority: NotRequired[int]
    state: NotRequired[str]
    role: NotRequired[str]
    dead_time: NotRequired[str]
    interface_id: NotRequired[int | str]


Neighbors = dict[LocalInterface, dict[NeighborRouterId, NeighborEntry]]


class FamilyEntry(TypedDict):
    """Neighbors by local interface and router ID."""

    router_id: str
    neighbors: Neighbors


class VrfEntry(TypedDict):
    """Address families in a named VRF."""

    address_families: dict[AddressFamily, FamilyEntry]


class ProcessEntry(TypedDict):
    """Unscoped address families and named VRFs in one OSPFv3 process."""

    address_families: NotRequired[dict[AddressFamily, FamilyEntry]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]


class ShowOspfv3NeighborResult(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_COLUMNS = "Neighbor ID Pri State Dead Time Interface ID Interface"
_NEIGHBOR = re.compile(
    rf"(?P<id>{IPV4_ADDRESS})\s+(?P<priority>{NUMBER})\s+"
    rf"(?P<state>(?i:n/a|not set)|[^/\s]+)(?:/\s*(?P<role>{VALUE})?)?\s+"
    rf"(?P<dead_time>{VALUE})\s+(?P<interface_id>{VALUE})\s+"
    rf"(?P<interface>{INTERFACE_NAME})"
)


def _neighbor_row(line: str, heading: str) -> re.Match[str]:
    # Keep the printed column positions when a value is blank.
    starts = [
        0,
        heading.index("Pri"),
        heading.index("State"),
        heading.index("Dead"),
        heading.index("Interface"),
        heading.rindex("Interface"),
        len(line),
    ]
    match = _NEIGHBOR.fullmatch(line)
    if len(line) > starts[-2]:
        fields = [line[left:right].strip() for left, right in pairwise(starts)]
        if not match or "" in fields:
            aligned = " ".join(field or "-" for field in fields)
            match = _NEIGHBOR.fullmatch(aligned) or match
    if not match:
        raise ValueError(f"Invalid OSPFv3 neighbor: {line}")
    return match


def _join_rows(lines: list[str]) -> list[str]:
    rows: list[str] = []
    start = lines[0].rindex("Interface")
    for line in lines[1:]:
        if rows and INTERFACE_NAME_RE.fullmatch(rows[-1][start:] + line):
            rows[-1] = rows[-1].ljust(start) + line
        else:
            rows.append(line)
    return rows


def _parse_family(lines: list[str]) -> dict[str, Neighbors]:
    if " ".join(lines[0].split()) != _COLUMNS or len(lines) == 1:
        raise ValueError(f"Invalid OSPFv3 neighbor table: {lines[0]}")
    neighbors: Neighbors = {}
    for line in _join_rows(lines):
        match = _neighbor_row(line, lines[0])
        entry = NeighborEntry()
        if reported(match["state"]):
            entry["state"] = match["state"]
        if reported(match["priority"]):
            entry["priority"] = int(match["priority"])
        if reported(match["role"]):
            entry["role"] = match["role"]
        if reported(match["dead_time"]):
            entry["dead_time"] = match["dead_time"]
        if reported(match["interface_id"]):
            entry["interface_id"] = number_or_text(match["interface_id"])
        name = canonical_interface_name(match["interface"], os=OS.CISCO_IOSXE)
        insert(neighbors.setdefault(name, {}), match["id"], entry, line)
    return {"neighbors": neighbors}


@register(
    OS.CISCO_IOSXE,
    rf"show ospfv3 vrf (?P<vrf>[^\s|]+) neighbor (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show ospfv3 vrf <vrf> neighbor <interface>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 vrf (?P<vrf>[^\s|]+) neighbor",
    doc_template="show ospfv3 vrf <vrf> neighbor",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ospfv3 neighbor (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show ospfv3 neighbor <interface>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) neighbor",
    doc_template="show ospfv3 <process-id> neighbor",
)
class ShowOspfv3NeighborParser(
    BaseParser[ShowOspfv3NeighborResult, "ShowOspfv3NeighborResultWithNulls"]
):
    """Parse show ospfv3 <process-id> neighbor."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3NeighborResult:
        """Read the reported ospfv3 neighbor data."""
        return ShowOspfv3NeighborResult(
            processes=parse_processes(output, _parse_family, VRF_FAMILY)
        )
