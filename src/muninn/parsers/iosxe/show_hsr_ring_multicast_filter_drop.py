"""Parse IOS-XE show hsr ring multicast-filter-drop."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._hsr_ring import RingName, drop_count, rings

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hsr_ring_multicast_filter_drop import (
        ShowHsrRingMulticastFilterDropResultWithNulls,
    )


class RingCounters(TypedDict, total=False):
    """Reported Multicast filter drops."""

    multicast_filter_drop_count: int


class ShowHsrRingMulticastFilterDropResult(TypedDict):
    """Multicast filter counters by HSR ring."""

    rings: dict[RingName, RingCounters]


def _counters(lines: list[str]) -> RingCounters:
    count = drop_count(lines, "Multicast")
    return {"multicast_filter_drop_count": count} if count is not None else {}


@register(OS.CISCO_IOSXE, "show hsr ring multicast-filter-drop")
class ShowHsrRingMulticastFilterDropParser(
    BaseParser[
        ShowHsrRingMulticastFilterDropResult,
        "ShowHsrRingMulticastFilterDropResultWithNulls",
    ]
):
    """Parse show hsr ring multicast-filter-drop."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHsrRingMulticastFilterDropResult:
        """Read the Multicast filter drop count for each ring."""
        return {"rings": rings(output, _counters)}
