"""Parse IOS-XR show ospf <process> vrf all-inclusive neighbor output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborRouterId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new
from ._igp_lines import MISSING, NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf_vrf_all_inclusive_neighbor import (
        ShowOspfVrfAllInclusiveNeighborResultWithNulls,
    )


class Neighbor(TypedDict, total=False):
    """Adjacency columns reported for this interface."""

    priority: int
    state: str
    role: str
    dead_time: str
    address: str
    up_time: str


class ShowOspfVrfAllInclusiveNeighborResult(TypedDict):
    """Neighbors under an unnumbered heading, with the printed count."""

    neighbors: dict[LocalInterface, dict[NeighborRouterId, Neighbor]]
    total_neighbor_count: NotRequired[int]


_NEIGHBOR = (
    rf"({IPV4_ADDRESS})\s+{NUMBER}\s+([^/\s]+)(?:/\s*(\S+))?\s+"
    rf"(\d{{1,2}}:\d{{2}}:\d{{2}}|{MISSING})\s+({IPV4_ADDRESS}|{MISSING})\s+"
    r"(\S+(?:\s+\d\S*)?)"
)


def _entry(m: re.Match[str], lines: Lines) -> Neighbor:
    entry = Neighbor()
    if populated(m[2]):
        entry["priority"] = int(m[2])
    if populated(m[3]):
        entry["state"] = m[3]
    if populated(m[4]):
        entry["role"] = m[4]
    if populated(m[5]):
        entry["dead_time"] = m[5]
    if populated(m[6]):
        entry["address"] = m[6]
    if (uptime := lines.take(r"Neighbor is up for (\S+)")) and populated(uptime[1]):
        entry["up_time"] = uptime[1]
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show ospf (?P<process>(?!(?:vrf|all|detail|summary|interface) )[^\s|]+) "
    r"vrf all-inclusive neighbor",
    doc_template="show ospf <process> vrf all-inclusive neighbor",
)
class ShowOspfVrfAllInclusiveNeighborParser(
    BaseParser[
        ShowOspfVrfAllInclusiveNeighborResult,
        "ShowOspfVrfAllInclusiveNeighborResultWithNulls",
    ]
):
    """Parse show ospf <process> vrf all-inclusive neighbor on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfVrfAllInclusiveNeighborResult:
        """Read the CLI output."""
        lines = Lines(output)
        lines.take(r"\* Indicates MADJ interface")
        lines.take(r"# Indicates Neighbor awaiting BFD session up")
        lines.require("Neighbors for OSPF")
        lines.require(r"Neighbor ID\s+Pri\s+State\s+Dead Time\s+Address\s+Interface")
        result = ShowOspfVrfAllInclusiveNeighborResult(neighbors={})
        while lines.line and not lines.line.startswith("Total neighbor count:"):
            m = lines.require(_NEIGHBOR)
            name = canonical_interface_name(m[7], os=OS.CISCO_IOSXR)
            neighbors = result["neighbors"].setdefault(name, {})
            check_new(neighbors, m[1], m[0])
            neighbors[m[1]] = _entry(m, lines)
        if (count := lines.take(rf"Total neighbor count: {NUMBER}")) and populated(
            count[1]
        ):
            result["total_neighbor_count"] = int(count[1])
        if lines.line or not result["neighbors"]:
            raise ValueError(lines.line or "Missing OSPF neighbor")
        return result
