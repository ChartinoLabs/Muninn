"""Parse IOS-XE segment routing local and global block locks."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._mpls import NUMBER
from ._segment_routing import sr_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_lb_lock import (
        ShowSegmentRoutingMplsLbLockResultWithNulls,
    )


class ShowSegmentRoutingMplsLbLockResult(TypedDict):
    """Label block range and its lock users."""

    block: str
    min_label: NotRequired[int]
    max_label: NotRequired[int]
    lock_users: list[str]


@register(OS.CISCO_IOSXE, "show segment-routing mpls gb lock")
@register(OS.CISCO_IOSXE, "show segment-routing mpls lb lock")
class ShowSegmentRoutingMplsLbLockParser(
    BaseParser[
        ShowSegmentRoutingMplsLbLockResult,
        "ShowSegmentRoutingMplsLbLockResultWithNulls",
    ]
):
    """Parse the lock report for either label block."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsLbLockResult:
        """Read the range and require an empty lock user section."""
        lines = sr_lines(output)
        row = lines.take(
            rf"SR (LB|GB) \(\s*{NUMBER}?\s*,\s*{NUMBER}?\s*\) Lock Users\s*:"
        )
        lines.finish()
        result = ShowSegmentRoutingMplsLbLockResult(block=row[1], lock_users=[])
        if row[2]:
            result["min_label"] = int(row[2])
        if row[3]:
            result["max_label"] = int(row[3])
        return result
