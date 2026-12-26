"""Parse IOS-XE show segment-routing mpls connected-prefix-sid-map."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._segment_routing import (
    Advertisements,
    Algorithm,
    PrefixSid,
    advertised_sids,
    check_key,
    prefix_sids,
    sr_lines,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_connected_prefix_sid_map import (
        ShowSegmentRoutingMplsConnectedPrefixSidMapResultWithNulls,
    )


class AlgorithmMaps(TypedDict):
    """Connected and protocol advertisement tables for one algorithm."""

    connected: NotRequired[dict[Prefix, PrefixSid]]
    protocol_advertisements: NotRequired[dict[Prefix, Advertisements]]


class ShowSegmentRoutingMplsConnectedPrefixSidMapResult(TypedDict):
    """Connected prefix SID maps by algorithm."""

    algorithms: dict[Algorithm, AlgorithmMaps]


@register(
    OS.CISCO_IOSXE, "show segment-routing mpls connected-prefix-sid-map local ipv4"
)
@register(OS.CISCO_IOSXE, "show segment-routing mpls connected-prefix-sid-map ipv4")
class ShowSegmentRoutingMplsConnectedPrefixSidMapParser(
    BaseParser[
        ShowSegmentRoutingMplsConnectedPrefixSidMapResult,
        "ShowSegmentRoutingMplsConnectedPrefixSidMapResultWithNulls",
    ]
):
    """Parse IOS-XE connected prefix SID maps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsConnectedPrefixSidMapResult:
        """Read each algorithm's tables, including explicitly empty maps."""
        lines = sr_lines(output)
        algorithms: dict[str, AlgorithmMaps] = {}
        while lines.line:
            row = lines.take(r"PREFIX_SID_(CONN|PROTOCOL_ADV)_MAP\s+(ALGO_\d+)")
            maps = algorithms.setdefault(row[2], AlgorithmMaps())
            if row[1] == "CONN":
                check_key(maps, "connected", row[0])
                maps["connected"] = prefix_sids(lines)
            else:
                check_key(maps, "protocol_advertisements", row[0])
                maps["protocol_advertisements"] = advertised_sids(lines)
        if not algorithms:
            raise ValueError("Missing prefix SID maps")
        return {"algorithms": algorithms}
