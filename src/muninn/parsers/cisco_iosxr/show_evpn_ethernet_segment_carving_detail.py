"""Parse IOS-XR 'show evpn ethernet-segment carving detail'."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from .show_evpn_ethernet_segment import SegmentPort
from .show_evpn_ethernet_segment_detail import SegmentDetail, parse_segments

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_ethernet_segment_carving_detail import (
        ShowEvpnEthernetSegmentCarvingDetailResultWithNulls,
    )


@register(OS.CISCO_IOSXR, "show evpn ethernet-segment carving detail")
class ShowEvpnEthernetSegmentCarvingDetailParser(
    BaseParser[
        dict[SegmentPort, SegmentDetail],
        "ShowEvpnEthernetSegmentCarvingDetailResultWithNulls",
    ]
):
    """Parse evpn ethernet-segment carving detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> dict[SegmentPort, SegmentDetail]:
        """Extract evpn ethernet-segment carving detail data."""
        return parse_segments(output)
