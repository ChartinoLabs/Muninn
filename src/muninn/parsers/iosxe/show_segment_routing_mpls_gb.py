"""Parse IOS-XE show segment-routing mpls gb."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._segment_routing import LabelBlock, label_block

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_gb import (
        ShowSegmentRoutingMplsGbResultWithNulls,
    )


class ShowSegmentRoutingMplsGbResult(LabelBlock):
    """Segment routing global block."""


@register(OS.CISCO_IOSXE, "show segment-routing mpls gb")
class ShowSegmentRoutingMplsGbParser(
    BaseParser[
        ShowSegmentRoutingMplsGbResult, "ShowSegmentRoutingMplsGbResultWithNulls"
    ]
):
    """Parse show segment-routing mpls gb on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsGbResult:
        """Read the global label block."""
        return ShowSegmentRoutingMplsGbResult(**label_block(output))
