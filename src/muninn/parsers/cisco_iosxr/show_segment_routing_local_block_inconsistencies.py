"""Parse IOS-XR show segment-routing local-block inconsistencies."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr import (
        show_segment_routing_local_block_inconsistencies as _nulls,
    )

    ResultWithNulls = _nulls.ResultWithNulls


class Result(TypedDict, total=False):
    """Start and end of the reported SRLB inconsistency range."""

    start: int
    end: int


@register(OS.CISCO_IOSXR, "show segment-routing local-block inconsistencies")
class ShowSegmentRoutingLocalBlockInconsistenciesParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read show segment-routing local-block inconsistencies output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        m = lines.require(
            rf"SRLB inconsistencies range: Start/End:\s*{NUMBER}/{NUMBER}"
        )
        if lines.line:
            raise ValueError(lines.line)
        return Result(**numbers(start=m[1], end=m[2]))
