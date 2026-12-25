"""Parser for 'show ip ospf segment-routing protected-adjacencies' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    ADDRESS,
    BACKUP,
    NUMBER,
    check_key,
    join_wrapped,
    processes,
    reported,
    sections,
    table_rows,
)
from muninn.patterns import (
    INTERFACE_NAME,
    IPV4_ADDRESS,
)
from muninn.registry import register
from muninn.schema import AreaId, LocalInterface, NeighborRouterId, OspfProcessId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_segment_routing_protected_adjacencies import (
        ShowIpOspfSegmentRoutingProtectedAdjacenciesResultWithNulls,
    )


class AdjacencyEntry(TypedDict):
    """Protected adjacency and its reported backup."""

    address: NotRequired[str]
    adj_sid: NotRequired[int]
    backup_nexthop: NotRequired[str]
    backup_interface: NotRequired[str]


class AreaEntry(TypedDict):
    """Protected adjacencies by interface and neighbor."""

    neighbors: dict[LocalInterface, dict[NeighborRouterId, AdjacencyEntry]]


class ProcessEntry(TypedDict):
    """Protected adjacencies by area."""

    router_id: str
    areas: NotRequired[dict[AreaId, AreaEntry]]


class ShowIpOspfSegmentRoutingProtectedAdjacenciesResult(TypedDict):
    """Protected OSPF adjacencies by process."""

    processes: dict[OspfProcessId, ProcessEntry]


_AREA = re.compile(r"Area with ID \((\S+)\)")
_COLUMNS = "Neighbor ID Interface Address Adj-Sid Backup Nexthop Backup Interface"
_LINK = re.compile(rf"({IPV4_ADDRESS})\s+({INTERFACE_NAME})")
_ROW = re.compile(rf"{_LINK.pattern}(?:\s+({ADDRESS}))?(?:\s+({NUMBER}))?{BACKUP}")


def _area(lines: list[str]) -> AreaEntry:
    area: AreaEntry = {"neighbors": {}}
    for line in join_wrapped(table_rows(lines, _COLUMNS), _LINK, re.compile(ADDRESS)):
        if not (match := _ROW.fullmatch(line)):
            raise ValueError(f"Invalid protected adjacency: {line}")
        neighbor, interface, address, sid, backup, backup_interface = match.groups()
        if (
            not sid
            and not backup
            and match.start(3) >= lines[0].index("Backup Nexthop")
        ):
            address, backup = "", address
        interface = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
        neighbors = area["neighbors"].setdefault(interface, {})
        check_key(neighbors, neighbor, line)
        entry: AdjacencyEntry = {}
        if reported(address):
            entry["address"] = address
        if reported(sid):
            entry["adj_sid"] = int(sid)
        if reported(backup):
            entry["backup_nexthop"] = backup
        if reported(backup_interface):
            entry["backup_interface"] = canonical_interface_name(
                backup_interface, os=OS.CISCO_IOSXE
            )
        neighbors[neighbor] = entry
    return area


@register(OS.CISCO_IOSXE, "show ip ospf segment-routing protected-adjacencies")
class ShowIpOspfSegmentRoutingProtectedAdjacenciesParser(
    BaseParser[
        ShowIpOspfSegmentRoutingProtectedAdjacenciesResult,
        "ShowIpOspfSegmentRoutingProtectedAdjacenciesResultWithNulls",
    ]
):
    """Parse 'show ip ospf segment-routing protected-adjacencies' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfSegmentRoutingProtectedAdjacenciesResult:
        """Parse the OSPF segment-routing protected-adjacencies output."""
        result: ShowIpOspfSegmentRoutingProtectedAdjacenciesResult = {"processes": {}}
        for pid, router, lines in processes(output):
            if not lines:
                result["processes"][pid] = {"router_id": router}
                continue
            areas: dict[str, AreaEntry] = {}
            for header, rows in sections(lines, _AREA):
                check_key(areas, header[1], header[0])
                areas[header[1]] = _area(rows)
            result["processes"][pid] = {"router_id": router, "areas": areas}
        return result
