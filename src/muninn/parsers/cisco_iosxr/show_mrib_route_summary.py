"""Parse IOS-XR `show mrib route summary`."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._multicast import ROUTES, blocks, counters

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mrib_route_summary import ResultWithNulls


class Counts(TypedDict, total=False):
    """Per-VRF route counts."""

    wildcard_routes: int
    source_routes: int
    group_ranges: int
    route_interfaces: int
    total_interfaces: int


class Result(TypedDict):
    """Counts by VRF."""

    vrfs: dict[VrfName, Counts]


_FIELDS = {
    **ROUTES,
    "No. of group ranges": "group_ranges",
    "No. of Route x Interfaces (RxI)": "route_interfaces",
    "Total No. of Interfaces in all routes": "total_interfaces",
}


@register(
    OS.CISCO_IOSXR,
    r"show mrib(?: vrf (?P<vrf_name>\S+))?(?: (?P<af>ipv4|ipv6))? route summary",
    doc_template="show mrib [vrf <vrf-name>] [<af>] route summary",
)
class ShowMribRouteSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show mrib route summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract mrib route summary data."""
        vrfs: dict[str, Counts] = {}
        for match, lines in blocks(
            output, r"MRIB Route Summary for VRF\s+(.+)", "MRIB Route Summary for VRF"
        ):
            vrf = match[1]
            if vrf in vrfs:
                raise ValueError("Repeated VRF")
            vrfs[vrf] = cast(Counts, counters(lines, _FIELDS))
        return {"vrfs": vrfs}
