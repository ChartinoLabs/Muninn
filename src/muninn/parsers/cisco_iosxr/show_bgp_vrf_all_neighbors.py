"""Parse IOS-XR `show bgp vrf all neighbors`."""

import re
from typing import ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_bgp_neighbors import (
    ShowBgpNeighborsResult,
    _parse_blocks,
    _split_neighbor_blocks,
)
from muninn.registry import register
from muninn.tags import ParserTag

ShowBgpVrfAllNeighborsResult = dict[str, ShowBgpNeighborsResult]


@register(OS.CISCO_IOSXR, "show bgp vrf all neighbors")
class ShowBgpVrfAllNeighborsParser(BaseParser[ShowBgpVrfAllNeighborsResult]):
    """Parse peer details by VRF and neighbor address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpVrfAllNeighborsResult:
        """Return peer details by VRF and neighbor address."""
        result: ShowBgpVrfAllNeighborsResult = {}
        for section in re.split(r"(?m)^VRF:\s*", output)[1:]:
            vrf, _, body = section.partition("\n")
            blocks = _split_neighbor_blocks(body)
            if not blocks:
                continue
            name = vrf.strip()
            if name in result:
                raise ValueError(f"Duplicate BGP VRF {name}")
            result[name] = _parse_blocks(blocks)
        if not result:
            raise ValueError("No BGP VRF neighbors found")
        return result
