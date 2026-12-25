"""Parse IOS-XE show hsr ring vlan-filter-drop-count."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._hsr_ring import RingName, drop_count, rings

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hsr_ring_vlan_filter_drop_count import (
        ShowHsrRingVlanFilterDropCountResultWithNulls,
    )


class RingCounters(TypedDict, total=False):
    """Reported VLAN filter drops."""

    vlan_filter_drop_count: int


class ShowHsrRingVlanFilterDropCountResult(TypedDict):
    """VLAN filter counters by HSR ring."""

    rings: dict[RingName, RingCounters]


def _counters(lines: list[str]) -> RingCounters:
    count = drop_count(lines, "VLAN")
    return {"vlan_filter_drop_count": count} if count is not None else {}


@register(OS.CISCO_IOSXE, "show hsr ring vlan-filter-drop-count")
class ShowHsrRingVlanFilterDropCountParser(
    BaseParser[
        ShowHsrRingVlanFilterDropCountResult,
        "ShowHsrRingVlanFilterDropCountResultWithNulls",
    ]
):
    """Parse show hsr ring vlan-filter-drop-count."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHsrRingVlanFilterDropCountResult:
        """Read the VLAN filter drop count for each ring."""
        return {"rings": rings(output, _counters)}
