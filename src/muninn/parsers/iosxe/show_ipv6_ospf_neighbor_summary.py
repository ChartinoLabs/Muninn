"""Parse IOS-XE show ipv6 ospf neighbor summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import NUMBER, insert, output_lines, reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_ospf_neighbor_summary import (
        ShowIpv6OspfNeighborSummaryResultWithNulls,
    )


NeighborState = Annotated[str, SchemaDoc("OSPFv3 neighbor state.")]


class ShowIpv6OspfNeighborSummaryResult(TypedDict):
    """Neighbor counts across the selected OSPFv3 processes."""

    states: dict[NeighborState, int]
    total_count: NotRequired[int]
    undergoing_gr: NotRequired[int]


_TOTAL = re.compile(rf"Total count\s+({NUMBER})(?:\s+\(Undergoing GR ({NUMBER})\))?")
_STATE = re.compile(rf"(\S+)\s+({NUMBER})")


def _parse_summary(output: str) -> ShowIpv6OspfNeighborSummaryResult:
    lines = output_lines(output)
    if not lines or lines[0] != "Neighbor summary for selected OSPFv3 processes":
        raise ValueError("Missing OSPFv3 neighbor summary")
    if not (total := _TOTAL.fullmatch(lines[-1])):
        raise ValueError(f"Invalid neighbor total: {lines[-1]}")
    states: dict[str, int] = {}
    for line in lines[1:-1]:
        if not (match := _STATE.fullmatch(line)):
            raise ValueError(f"Invalid neighbor state count: {line}")
        if reported(match[2]):
            insert(states, match[1], int(match[2]), line)
    result = ShowIpv6OspfNeighborSummaryResult(states=states)
    if reported(total[1]):
        result["total_count"] = int(total[1])
    if reported(total[2]):
        result["undergoing_gr"] = int(total[2])
    return result


@register(OS.CISCO_IOSXE, "show ipv6 ospf neighbor summary")
class ShowIpv6OspfNeighborSummaryParser(
    BaseParser[
        ShowIpv6OspfNeighborSummaryResult, "ShowIpv6OspfNeighborSummaryResultWithNulls"
    ]
):
    """Parse show ipv6 ospf neighbor summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6OspfNeighborSummaryResult:
        """Read the reported ipv6 ospf neighbor summary data."""
        return _parse_summary(output)
