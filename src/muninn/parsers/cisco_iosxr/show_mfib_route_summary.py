"""Parse IOS-XR `show mfib route summary`."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._multicast import ROUTES, blocks, counters

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mfib_route_summary import ResultWithNulls


class Counts(TypedDict, total=False):
    """MFIB route counts."""

    wildcard_routes: int
    source_routes: int


class Result(TypedDict):
    """Individual or aggregate VRF totals."""

    vrfs: NotRequired[dict[VrfName, Counts]]
    vrf_count: NotRequired[int]
    all_vrfs: NotRequired[Counts]


_TITLE = "IP Multicast Forwarding Information Base Summary for "


@register(
    OS.CISCO_IOSXR,
    r"show mfib(?: vrf (?P<vrf_name>\S+))? route summary"
    r"(?: location (?P<location>\S+))?",
    doc_template="show mfib [vrf <vrf-name>] route summary [location <location>]",
)
class ShowMfibRouteSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show mfib route summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract mfib route summary data."""
        result: Result = {}
        header = _TITLE + r"(?:VRF (.+)|ALL VRFs \(num VRFs: (\d+)\))"
        for match, lines in blocks(output, header, _TITLE):
            counts = cast(Counts, counters(lines, ROUTES))
            if match[1]:
                vrfs = result.setdefault("vrfs", {})
                if match[1] in vrfs:
                    raise ValueError("Repeated VRF")
                vrfs[match[1]] = counts
            else:
                if "all_vrfs" in result:
                    raise ValueError("Repeated aggregate counts")
                result["vrf_count"] = int(match[2])
                result["all_vrfs"] = counts
        return result
