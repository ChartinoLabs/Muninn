"""Parser for 'show ip ospf neighbor summary' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import NUMBER, content_lines, reported, table_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_neighbor_summary import (
        ShowIpOspfNeighborSummaryResultWithNulls,
    )


NeighborState = Annotated[str, SchemaDoc("OSPF neighbor state.")]


class ShowIpOspfNeighborSummaryResult(TypedDict):
    """Counts of neighbors across all OSPF processes."""

    states: dict[NeighborState, int]
    total_count: NotRequired[int]
    undergoing_nsf: NotRequired[int]


_STATE = re.compile(rf"(\S+)\s+({NUMBER})")
_TOTAL = re.compile(rf"Total count\s+({NUMBER})(?:\s+\(Undergoing NSF ({NUMBER})\))?")


@register(OS.CISCO_IOSXE, "show ip ospf neighbor summary")
class ShowIpOspfNeighborSummaryParser(
    BaseParser[
        ShowIpOspfNeighborSummaryResult, "ShowIpOspfNeighborSummaryResultWithNulls"
    ]
):
    """Parse 'show ip ospf neighbor summary' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfNeighborSummaryResult:
        """Parse the OSPF neighbor summary output."""
        rows = table_rows(
            content_lines(output), "Neighbor summary for all OSPF processes"
        )
        result: ShowIpOspfNeighborSummaryResult = {"states": {}}
        seen: set[str] = set()
        for index, line in enumerate(rows):
            if total := _TOTAL.fullmatch(line):
                if index + 1 < len(rows):
                    raise ValueError(
                        f"Unexpected row after OSPF total: {rows[index + 1]}"
                    )
                if reported(total[1]):
                    result["total_count"] = int(total[1])
                if reported(total[2]):
                    result["undergoing_nsf"] = int(total[2])
            elif row := _STATE.fullmatch(line):
                if row[1] in seen:
                    raise ValueError(f"Duplicate OSPF neighbor state: {line}")
                seen.add(row[1])
                if reported(row[2]):
                    result["states"][row[1]] = int(row[2])
            else:
                raise ValueError(f"Invalid OSPF neighbor count: {line}")
        return result
