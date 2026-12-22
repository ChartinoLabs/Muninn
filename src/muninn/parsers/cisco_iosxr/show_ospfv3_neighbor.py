"""IOS-XR OSPFv3 neighbor tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_neighbor import (
        ShowOspfv3NeighborResultWithNulls,
    )

NeighborId = Annotated[str, SchemaDoc("Neighbor's OSPF router ID.")]
VrfKey = Annotated[str, SchemaDoc("VRF name or `default` when no VRF name is shown.")]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class Neighbor(TypedDict):
    """One OSPFv3 adjacency."""

    priority: int
    state: str
    role: str
    dead_time: str
    interface_id: int
    up_time: NotRequired[str]


class Process(TypedDict):
    """Neighbors by local interface and router ID."""

    neighbors: dict[LocalInterface, dict[NeighborId, Neighbor]]
    total_neighbor_count: NotRequired[int]


class ShowOspfv3NeighborResult(TypedDict):
    """Processes by VRF and process ID."""

    vrfs: dict[VrfKey, dict[ProcessId, Process]]


_SECTION = re.compile(r"Neighbors for OSPFv3 ([^,\s]+)(?:, VRF (\S+))?")
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+(\d+)\s+(\w+)/(\w+)\s+(\S+)\s+(\d+)\s+({INTERFACE_NAME})"
)


def _add_neighbor(process: Process, line: str) -> Neighbor:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid OSPFv3 neighbor: {line}")
    router, priority, state, role, dead, index, name = match.groups()
    interface = canonical_interface_name(name, os=OS.CISCO_IOSXR)
    neighbors = process["neighbors"].setdefault(interface, {})
    if router in neighbors:
        raise ValueError(f"Duplicate neighbor: {line}")
    entry = Neighbor(
        priority=int(priority),
        state=state,
        role=role,
        dead_time=dead,
        interface_id=int(index),
    )
    neighbors[router] = entry
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show ospfv3(?: (?P<process_id>\S+))?(?: vrf (?P<vrf>\S+))? neighbor",
    doc_template="show ospfv3 [<process-id>] [vrf <vrf>] neighbor",
)
class ShowOspfv3NeighborParser(
    BaseParser[ShowOspfv3NeighborResult, "ShowOspfv3NeighborResultWithNulls"]
):
    """Parse IOS-XR OSPFv3 neighbor sections."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3NeighborResult:
        """Attach optional uptimes to their preceding adjacency."""
        result = ShowOspfv3NeighborResult(vrfs={})
        process = None
        neighbor = None
        for line in map(str.strip, output.splitlines()):
            if not line.startswith(
                ("Neighbors for OSPFv3", "Neighbor is up for", "Total neighbor count:")
            ) and not re.match(rf"{IPV4_ADDRESS}\s+\d", line):
                continue
            if section := _SECTION.fullmatch(line):
                processes = result["vrfs"].setdefault(section[2] or "default", {})
                if section[1] in processes:
                    raise ValueError(f"Duplicate neighbor section: {line}")
                process = Process(neighbors={})
                processes[section[1]] = process
                neighbor = None
            elif process is None or "total_neighbor_count" in process:
                raise ValueError(f"Unexpected data outside neighbor section: {line}")
            elif total := re.fullmatch(r"Total neighbor count: (\d+)", line):
                process["total_neighbor_count"] = int(total[1])
                neighbor = None
            elif neighbor and (
                uptime := re.fullmatch(r"Neighbor is up for (\S+)", line)
            ):
                neighbor["up_time"] = uptime[1]
                neighbor = None
            elif re.match(rf"{IPV4_ADDRESS}\s", line):
                neighbor = _add_neighbor(process, line)
            else:
                raise ValueError(f"Invalid neighbor data: {line}")
        if not result["vrfs"] or any(
            not proc["neighbors"]
            for vrf in result["vrfs"].values()
            for proc in vrf.values()
        ):
            raise ValueError("No OSPFv3 neighbor sections")
        return result
