"""Parse IOS-XR `show igmp groups summary`."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._multicast import ROUTES, blocks, counters

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_igmp_groups_summary import ResultWithNulls


class Counts(TypedDict, total=False):
    """Per-VRF route counts."""

    wildcard_routes: int
    source_routes: int
    group_interfaces: int


class Result(TypedDict):
    """Counts by VRF."""

    vrfs: dict[VrfName, Counts]


_FIELDS = {**ROUTES, "No. of Group x Interfaces": "group_interfaces"}


@register(
    OS.CISCO_IOSXR,
    r"show igmp(?: vrf (?P<vrf_name>\S+))? groups summ(?:ary)?",
    doc_template="show igmp [vrf <vrf-name>] groups summary",
)
class ShowIgmpGroupsSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show igmp groups summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract igmp groups summary data."""
        vrfs: dict[str, Counts] = {}
        for match, lines in blocks(
            output, r"IGMP Route Summary for vrf\s+(.+)", "IGMP Route Summary for vrf"
        ):
            vrf = match[1]
            if vrf in vrfs:
                raise ValueError("Repeated VRF")
            vrfs[vrf] = cast(Counts, counters(lines, _FIELDS))
        return {"vrfs": vrfs}
