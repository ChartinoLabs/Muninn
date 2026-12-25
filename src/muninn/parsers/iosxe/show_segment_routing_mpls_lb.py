"""Parse IOS-XE show segment-routing mpls lb."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._segment_routing import LabelBlock, label_block

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_lb import (
        ShowSegmentRoutingMplsLbResultWithNulls,
    )


class ShowSegmentRoutingMplsLbResult(LabelBlock):
    """Segment routing local block."""


@register(OS.CISCO_IOSXE, "show segment-routing mpls lb")
class ShowSegmentRoutingMplsLbParser(
    BaseParser[
        ShowSegmentRoutingMplsLbResult, "ShowSegmentRoutingMplsLbResultWithNulls"
    ]
):
    """Parse show segment-routing mpls lb on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsLbResult:
        """Read the local label block."""
        return ShowSegmentRoutingMplsLbResult(**label_block(output))
