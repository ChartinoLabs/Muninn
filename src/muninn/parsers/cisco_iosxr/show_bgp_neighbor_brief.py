"""Parse IOS-XR `show bgp neighbor brief`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_neighbor_brief import (
        ShowBgpNeighborBriefResultWithNulls,
    )


class BriefPeer(TypedDict):
    """Session summary for one peer."""

    remote_as: str
    description: NotRequired[str]
    up_down: str
    state: str


ShowBgpNeighborBriefResult = dict[NeighborAddress, BriefPeer]

_ROW = re.compile(
    r"^([\da-fA-F:.]+)\s+\d+\s+([\d.]+)[ \t]+(?:(.+)[ \t]+)?"
    r"(never|\d[\d:wdhms]*)[ \t]+(.+)$",
    re.MULTILINE,
)


@register(OS.CISCO_IOSXR, "show bgp neighbor brief")
class ShowBgpNeighborBriefParser(
    BaseParser[ShowBgpNeighborBriefResult, "ShowBgpNeighborBriefResultWithNulls"]
):
    """Parse default VRF session summaries keyed by peer address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpNeighborBriefResult:
        """Return default VRF session summaries keyed by peer address."""
        peers: ShowBgpNeighborBriefResult = {}
        for match in _ROW.finditer(output):
            address, remote_as, description, age, state = match.groups()
            if address in peers:
                raise ValueError(f"Duplicate BGP peer {address}")
            peer: BriefPeer = {
                "remote_as": remote_as,
                "up_down": age,
                "state": state.strip(),
            }
            if description:
                peer["description"] = description.strip()
            peers[address] = peer
        if not peers:
            raise ValueError("No BGP peers found")
        return peers
