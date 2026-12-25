"""Parser for 'show ip ospf neighbors' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborRouterId, OspfProcessId, VrfName
from muninn.tags import ParserTag

from ._routing import (
    MISSING,
    blocks,
    insert,
    interface_name,
    lines_of,
    present,
    row_fields,
)
from .show_ip_ospf_neighbor import _SECTION_PATTERN

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_neighbors import (
        ShowIpOspfNeighborsResultWithNulls,
    )


class OspfNeighborEntry(TypedDict, total=False):
    """One adjacency, including the local interface when printed."""

    priority: int
    state: str
    role: str
    up_time: str
    address: str
    interface: str


class OspfProcessEntry(TypedDict):
    """Neighbor total and parallel adjacencies by router ID."""

    total_neighbors: NotRequired[int]
    neighbors: NotRequired[dict[NeighborRouterId, list[OspfNeighborEntry]]]


class OspfVrfEntry(TypedDict):
    """OSPF processes within a VRF."""

    processes: dict[OspfProcessId, OspfProcessEntry]


class ShowIpOspfNeighborsResult(TypedDict):
    """Schema for 'show ip ospf neighbors' output."""

    vrfs: dict[VrfName, OspfVrfEntry]


_TOTAL = re.compile(rf"Total number of neighbors:\s*(\d+|{MISSING})")
_COLUMNS = re.compile(r"Neighbor\s+ID\s+Pri\s+State\s+Up\s+Time\s+Address\s+Interface")
# The role can be blank after a slash. A missing uptime must leave the IP
# address in its own column even if the final interface is also absent.
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+"
    rf"(?:(?P<priority>\d+|{MISSING})\s+)?"
    rf"(?P<state>{MISSING}|[^/\s]+)(?:/(?: +(?=-))?(?P<role>\S+)?)?"
    rf"(?:\s+(?P<up_time>(?!{IPV4_ADDRESS}\b)\S+))?"
    rf"(?:\s+(?P<address>{IPV4_ADDRESS}|{MISSING})|(?=\s{{2,}}[A-Za-z]))"
    rf"(?:\s+(?P<interface>[A-Za-z-]+\d\S*|{MISSING}))?"
)


def _process(lines: list[str]) -> OspfProcessEntry:
    process: OspfProcessEntry = {}
    for line in lines:
        if total := _TOTAL.fullmatch(line):
            if present(total[1]):
                if "total_neighbors" in process:
                    raise ValueError(f"Duplicate neighbor count: {line}")
                process["total_neighbors"] = int(total[1])
                if process["total_neighbors"] == 0:
                    process.setdefault("neighbors", {})
        elif _COLUMNS.fullmatch(line):
            process.setdefault("neighbors", {})
        elif row := _ROW.fullmatch(line):
            data = row_fields(row, priority=int, interface=interface_name)
            peers = process.setdefault("neighbors", {}).setdefault(row[1], [])
            if any(
                peer.get("interface") == data.get("interface")
                and peer.get("address") == data.get("address")
                for peer in peers
            ):
                raise ValueError(f"Duplicate OSPF neighbor: {line}")
            peers.append(cast(OspfNeighborEntry, data))
        else:
            raise ValueError(f"Unrecognized OSPF neighbor row: {line}")
    return process


@register(
    OS.CISCO_NXOS,
    r"show ip ospf neighbors(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf neighbors [vrf <vrf>]",
)
class ShowIpOspfNeighborsParser(
    BaseParser[ShowIpOspfNeighborsResult, "ShowIpOspfNeighborsResultWithNulls"]
):
    """Parse the plural command without changing the released singular schema."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfNeighborsResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, OspfVrfEntry] = {}
        for section, lines in blocks(lines_of(output), _SECTION_PATTERN):
            processes = vrfs.setdefault(section["vrf"], {"processes": {}})["processes"]
            insert(processes, section["process_id"], _process(lines), section[0])
        return {"vrfs": vrfs}
