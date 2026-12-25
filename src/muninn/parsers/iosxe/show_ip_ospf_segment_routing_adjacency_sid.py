"""Parser for 'show ip ospf <process-id> segment-routing adjacency-sid' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    ADDRESS,
    BACKUP,
    PLACEHOLDER,
    check_key,
    join_wrapped,
    processes,
    reported,
    table_rows,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import OspfProcessId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_segment_routing_adjacency_sid import (
        ShowIpOspfSegmentRoutingAdjacencySidResultWithNulls,
    )


AdjacencySid = Annotated[str, SchemaDoc("Adjacency SID.")]


class AdjacencyEntry(TypedDict):
    """Neighbor, interface, and flags for one adjacency SID."""

    neighbor_id: NotRequired[str]
    interface: NotRequired[str]
    neighbor_address: NotRequired[str]
    flags: NotRequired[list[str]]
    backup_nexthop: NotRequired[str]
    backup_interface: NotRequired[str]


class ProcessEntry(TypedDict):
    """OSPF adjacency SIDs for a process."""

    router_id: str
    adjacency_sids: dict[AdjacencySid, AdjacencyEntry]


class ShowIpOspfSegmentRoutingAdjacencySidResult(TypedDict):
    """OSPF adjacency SIDs by process."""

    processes: dict[OspfProcessId, ProcessEntry]


_FLAGS = (
    "Flags: S - Static, D - Dynamic, P - Protected, U - Unprotected, "
    "G - Group, L - Adjacency Lost"
)
_COLUMNS = (
    "Adj-Sid Neighbor ID Interface Neighbor Addr Flags Backup Nexthop Backup Interface"
)
_LINK = re.compile(rf"(\d+)\s+({ADDRESS})\s+({INTERFACE_NAME}|{PLACEHOLDER})")
_ROW = re.compile(
    rf"{_LINK.pattern}(?:\s+({ADDRESS}))?"
    rf"(?:\s+([A-Za-z](?:\s+[A-Za-z])*|{PLACEHOLDER}))?{BACKUP}"
)


def _adjacency(match: re.Match[str]) -> AdjacencyEntry:
    _, neighbor, interface, address, flags, backup, backup_interface = match.groups()
    entry: AdjacencyEntry = {}
    if reported(neighbor):
        entry["neighbor_id"] = neighbor
    if reported(interface):
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if reported(address):
        entry["neighbor_address"] = address
    if reported(flags):
        entry["flags"] = flags.split()
    if reported(backup):
        entry["backup_nexthop"] = backup
    if reported(backup_interface):
        entry["backup_interface"] = canonical_interface_name(
            backup_interface, os=OS.CISCO_IOSXE
        )
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show ip ospf (?P<process_id>\d+) segment-routing adjacency-sid",
    doc_template="show ip ospf <process-id> segment-routing adjacency-sid",
)
class ShowIpOspfSegmentRoutingAdjacencySidParser(
    BaseParser[
        ShowIpOspfSegmentRoutingAdjacencySidResult,
        "ShowIpOspfSegmentRoutingAdjacencySidResultWithNulls",
    ]
):
    """Parse 'show ip ospf <process-id> segment-routing adjacency-sid' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfSegmentRoutingAdjacencySidResult:
        """Parse the OSPF segment-routing adjacency-sid output."""
        result: ShowIpOspfSegmentRoutingAdjacencySidResult = {"processes": {}}
        for pid, router, lines in processes(output):
            sids: dict[str, AdjacencyEntry] = {}
            rows = table_rows(lines, _FLAGS, _COLUMNS)
            for line in join_wrapped(rows, _LINK, re.compile(rf"{ADDRESS}|[A-Za-z]\b")):
                if not (match := _ROW.fullmatch(line)):
                    raise ValueError(f"Invalid adjacency SID: {line}")
                check_key(sids, match[1], line)
                sids[match[1]] = _adjacency(match)
            result["processes"][pid] = {"router_id": router, "adjacency_sids": sids}
        return result
