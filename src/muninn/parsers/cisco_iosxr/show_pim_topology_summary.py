"""Parse IOS-XR `show pim topology summary`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._multicast import ROUTES, blocks, counters

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pim_topology_summary import ResultWithNulls


class Counts(TypedDict, total=False):
    """Per-VRF route counts."""

    wildcard_routes: int
    source_routes: int
    rpt_routes: int
    group_ranges: int
    active_group_ranges: int


class Result(TypedDict):
    """Counts by VRF."""

    vrfs: dict[VrfName, Counts]


_FIELDS = {
    **ROUTES,
    "No. of (S,G)RPT routes": "rpt_routes",
    "No. of group ranges": "group_ranges",
    "Active group ranges": "active_group_ranges",
}


@register(
    OS.CISCO_IOSXR,
    r"show pim(?: vrf (?P<vrf_name>\S+))?(?: (?P<af>ipv4|ipv6))? topology summary",
    doc_template="show pim [vrf <vrf-name>] [<af>] topology summary",
)
class ShowPimTopologySummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show pim topology summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract pim topology summary data."""
        vrfs: dict[str, Counts] = {}
        for match, lines in blocks(
            output,
            r"PIM Topology Summary for VRF\s+(.+)",
            "PIM Topology Summary for VRF",
        ):
            vrf = match[1]
            if vrf in vrfs:
                raise ValueError("Repeated VRF")
            lines = [
                part.rstrip(")")
                for line in lines
                for part in re.split(r" \((?=Active )", line)
            ]
            vrfs[vrf] = cast(Counts, counters(lines, _FIELDS))
        return {"vrfs": vrfs}
