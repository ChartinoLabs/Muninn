"""Parser for 'show ip ospf neighbors detail' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborRouterId, OspfProcessId, VrfName
from muninn.tags import ParserTag

from ._ospf_adjacency import NEIGHBOR, Neighbor, neighbor
from ._routing import blocks, insert, interface_name, lines_of

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf_neighbors_detail import (
        ShowIpOspfNeighborsDetailResultWithNulls,
    )


class ProcessEntry(TypedDict):
    """Neighbors keyed by local interface and neighbor ID."""

    neighbors: dict[LocalInterface, dict[NeighborRouterId, Neighbor]]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, ProcessEntry]


class ShowIpOspfNeighborsDetailResult(TypedDict):
    """Schema for 'show ip ospf neighbors detail' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    rf"show ipv6 ospfv3 neighbors(?: (?P<neighbor>{IPV4_ADDRESS}))?"
    r" detail(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ipv6 ospfv3 neighbors [<neighbor>] detail [vrf <vrf>]",
)
@register(
    OS.CISCO_NXOS,
    rf"show ip ospf neighbors(?: (?P<neighbor>{IPV4_ADDRESS}))?"
    r" detail(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf neighbors [<neighbor>] detail [vrf <vrf>]",
)
class ShowIpOspfNeighborsDetailParser(
    BaseParser[
        ShowIpOspfNeighborsDetailResult, "ShowIpOspfNeighborsDetailResultWithNulls"
    ]
):
    """Parse 'show ip ospf neighbors detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfNeighborsDetailResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, lines in blocks(lines_of(output), NEIGHBOR):
            location, entry = neighbor(header, lines)
            process, vrf, _, interface = location.groups()
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            neighbors = processes.setdefault(process, {"neighbors": {}})["neighbors"]
            peers = neighbors.setdefault(interface_name(interface), {})
            insert(peers, header[1], entry, header[0])
        return {"vrfs": vrfs}
