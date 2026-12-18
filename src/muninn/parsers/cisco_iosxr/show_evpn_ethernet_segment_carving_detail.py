"""Parse IOS-XR 'show evpn ethernet-segment carving detail'."""

from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from .show_evpn_ethernet_segment_detail import SegmentDetail, parse_segments


@register(OS.CISCO_IOSXR, "show evpn ethernet-segment carving detail")
class ShowEvpnEthernetSegmentCarvingDetailParser(BaseParser[dict[str, SegmentDetail]]):
    """Parse evpn ethernet-segment carving detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> dict[str, SegmentDetail]:
        """Extract evpn ethernet-segment carving detail data."""
        return parse_segments(output)
