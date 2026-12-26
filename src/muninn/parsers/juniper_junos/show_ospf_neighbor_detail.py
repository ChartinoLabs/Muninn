"""Parse Junos show ospf neighbor detail output."""

import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, NeighborRouterId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ospf import (
    NUMBER,
    PLACEHOLDER,
    TopologyName,
    insert,
    lines,
    read_fields,
    unwrapped,
)

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_neighbor_detail import (
        ShowOspfNeighborDetailResultWithNulls,
    )


Label = Annotated[str, SchemaDoc("SPRING adjacency label.")]


class AdjacencyLabel(TypedDict):
    """Attributes of a SPRING adjacency label."""

    flags: str
    adj_sid_type: str


class NeighborTopology(TypedDict):
    """Adjacency status within a topology."""

    topology_id: str
    state: str


class NeighborDetail(TypedDict):
    """Junos adjacency row with any reported detail lines."""

    address: NotRequired[str]
    interface: str
    state: str
    neighbor_id: str
    priority: NotRequired[int]
    dead_time: NotRequired[int | str]
    neighbor_address: NotRequired[str]
    area: NotRequired[str]
    options: NotRequired[str]
    dr_id: NotRequired[str]
    bdr_id: NotRequired[str]
    interface_index: NotRequired[int]
    up: NotRequired[str]
    adjacent: NotRequired[str]
    spring_adjacency_labels: NotRequired[dict[Label, AdjacencyLabel]]
    topologies: NotRequired[dict[TopologyName, NeighborTopology]]


class ShowOspfNeighborDetailResult(TypedDict):
    """OSPF neighbors by address or OSPF3 adjacencies by router ID and interface."""

    neighbors: (
        dict[NeighborAddress, NeighborDetail]
        | dict[NeighborRouterId, dict[LocalInterface, NeighborDetail]]
    )


_WRAPPED = re.compile(rf"{IPV4_ADDRESS}\s+[A-Za-z]\S*\d")
# State can immediately follow a full 23-character interface name.
_INTERFACE = r"(?P<interface>\S{22}\d(?=\S)|\S+\s+)(?P<state>\S+)"
_TIMERS = rf"(?:\s+(?P<priority>{NUMBER}))?(?:\s+(?P<dead_time>{PLACEHOLDER}|\S+))?"
_HEADERS = {
    "Address Interface State ID Pri Dead": re.compile(
        rf"(?P<address>{IPV4_ADDRESS})\s+{_INTERFACE}\s+"
        rf"(?P<neighbor_id>{IPV4_ADDRESS}){_TIMERS}"
    ),
    "ID Interface State Pri Dead": re.compile(
        rf"(?P<neighbor_id>{IPV4_ADDRESS})\s+{_INTERFACE}{_TIMERS}"
    ),
}
_DETAILS = (
    re.compile(r"Neighbor-address (?P<neighbor_address>\S+)"),
    re.compile(
        r"Area (?P<area>\S+), opt (?P<options>\S+), "
        r"DR (?P<dr_id>\S+), BDR (?P<bdr_id>\S+)"
    ),
    re.compile(
        r"Area (?P<area>\S+), opt (?P<options>\S+), "
        rf"OSPF3-Intf-Index (?P<interface_index>{NUMBER})"
    ),
    re.compile(r"DR-ID (?P<dr_id>\S+), BDR-ID (?P<bdr_id>\S+)"),
    re.compile(r"Up (?P<up>[^,]+)(?:, adjacent (?P<adjacent>.+))?"),
)


def _detail(entry: NeighborDetail, line: str) -> None:
    if line == "SPRING Adjacency Labels:":
        entry.setdefault("spring_adjacency_labels", {})
    elif match := re.fullmatch(r"Topology (\S+) \(ID (\d+)\) -> (.+)", line):
        topology = NeighborTopology(topology_id=match[2], state=match[3])
        insert(entry.setdefault("topologies", {}), match[1], topology, line)
    elif read_fields(entry, line, _DETAILS, {"interface_index"}):
        return
    elif "spring_adjacency_labels" in entry:
        if " ".join(line.split()) == "Label Flags Adj-Sid-Type":
            return
        if match := re.fullmatch(r"(\d+)\s+(\S+)\s+(\S+)", line):
            label = AdjacencyLabel(flags=match[2], adj_sid_type=match[3])
            insert(entry["spring_adjacency_labels"], match[1], label, line)
            return
        raise ValueError(f"Unexpected adjacency label: {line}")
    else:
        raise ValueError(f"Unexpected OSPF neighbor detail: {line}")


def _neighbor(match: re.Match[str], dead_column: int) -> NeighborDetail:
    entry = NeighborDetail(
        interface=canonical_interface_name(
            match["interface"].rstrip(), os=OS.JUNIPER_JUNOS
        ),
        state=match["state"],
        neighbor_id=match["neighbor_id"],
    )
    if "address" in match.re.groupindex:
        entry["address"] = match["address"]
    if match["priority"] and match["priority"].isdecimal():
        if match["dead_time"] is None and match.start("priority") >= dead_column:
            entry["dead_time"] = int(match["priority"])
        else:
            entry["priority"] = int(match["priority"])
    dead = match["dead_time"]
    if dead and not re.fullmatch(PLACEHOLDER, dead):
        entry["dead_time"] = int(dead) if dead.isdecimal() else dead
    return entry


def neighbor_rows(rows: Iterable[str]) -> Iterator[tuple[str, NeighborDetail]]:
    """Yield each row and its details before indexing by address or interface."""
    pattern = None
    entry = None
    source = ""
    dead_column = 0
    for line in unwrapped(rows, _WRAPPED):
        header = " ".join(line.split())
        if header in _HEADERS:
            if pattern is not None and pattern != _HEADERS[header]:
                raise ValueError(f"Unexpected neighbor heading: {line}")
            pattern = _HEADERS[header]
            dead_column = line.index("Dead")
        elif pattern and (match := pattern.fullmatch(line)):
            if entry is not None:
                yield source, entry
            source = line
            entry = _neighbor(match, dead_column)
        elif entry is not None:
            _detail(entry, line)
        else:
            raise ValueError(f"Unexpected OSPF neighbor row: {line}")
    if entry is None:
        raise ValueError("No OSPF neighbors found")
    yield source, entry


@register(OS.JUNIPER_JUNOS, "show ospf3 neighbor extensive")
@register(OS.JUNIPER_JUNOS, "show ospf3 neighbor detail")
@register(OS.JUNIPER_JUNOS, "show ospf neighbor extensive")
@register(OS.JUNIPER_JUNOS, "show ospf neighbor detail")
class ShowOspfNeighborDetailParser(
    BaseParser[ShowOspfNeighborDetailResult, "ShowOspfNeighborDetailResultWithNulls"]
):
    """Parse OSPF and OSPF3 detailed adjacency reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfNeighborDetailResult:
        """Index neighbors by address for OSPF and router ID for OSPF3."""
        neighbors: dict[str, NeighborDetail] = {}
        routers: dict[str, dict[str, NeighborDetail]] = {}
        for line, entry in neighbor_rows(lines(output)):
            if "address" in entry:
                insert(neighbors, entry["address"], entry, line)
            else:
                links = routers.setdefault(entry["neighbor_id"], {})
                insert(links, entry["interface"], entry, line)
        return {"neighbors": neighbors or routers}
