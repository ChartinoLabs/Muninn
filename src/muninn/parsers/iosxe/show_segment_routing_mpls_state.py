"""Parse IOS-XE show segment-routing mpls state."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._mpls import has_value
from ._segment_routing import sr_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_state import (
        ShowSegmentRoutingMplsStateResultWithNulls,
    )


class ShowSegmentRoutingMplsStateResult(TypedDict):
    """Segment routing MPLS state."""

    state: str


@register(OS.CISCO_IOSXE, "show segment-routing mpls state")
class ShowSegmentRoutingMplsStateParser(
    BaseParser[
        ShowSegmentRoutingMplsStateResult, "ShowSegmentRoutingMplsStateResultWithNulls"
    ]
):
    """Parse show segment-routing mpls state on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsStateResult:
        """Read the reported MPLS state."""
        lines = sr_lines(output)
        row = lines.take(r"Segment Routing MPLS State\s*:\s*(.+)")
        lines.finish()
        if not has_value(row[1]):
            raise ValueError(f"Missing MPLS state: {row[0]}")
        return {"state": row[1]}
