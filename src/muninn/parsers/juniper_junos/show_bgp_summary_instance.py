"""Parser for 'show bgp summary instance' command on Juniper Junos."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._bgp_summary import DefaultEbgpMode, parse_summary
from muninn.parsers.juniper_junos._bgp_tables import RibPrefixEntry, TableEntry
from muninn.parsers.juniper_junos._route_output import TableName
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_bgp_summary_instance import (
        ShowBgpSummaryInstanceResultWithNulls,
    )


class PeerEntry(TypedDict):
    """Schema for a single BGP peer."""

    peer_as: NotRequired[str]
    in_pkt: NotRequired[int]
    out_pkt: NotRequired[int]
    out_queue: NotRequired[int]
    flaps: NotRequired[int]
    last_up_down: NotRequired[str]
    state: NotRequired[str]
    ribs: NotRequired[dict[TableName, RibPrefixEntry]]


class ShowBgpSummaryInstanceResult(TypedDict):
    """Schema for 'show bgp summary instance' parsed output on Juniper Junos.

    Top-level summary fields from the header, plus per-table stats and
    per-peer neighbor entries keyed by peer address.
    """

    threading_mode: NotRequired[str]
    default_ebgp_mode: NotRequired[DefaultEbgpMode]
    groups: NotRequired[int]
    peers: NotRequired[int]
    down_peers: NotRequired[int]
    tables: NotRequired[dict[TableName, TableEntry]]
    neighbors: NotRequired[dict[NeighborAddress, PeerEntry]]


@register(
    OS.JUNIPER_JUNOS,
    r"show bgp summary instance (?P<instance>[^\s|]+)",
    doc_template="show bgp summary instance <instance>",
)
class ShowBgpSummaryInstanceParser(
    BaseParser["ShowBgpSummaryInstanceResult", "ShowBgpSummaryInstanceResultWithNulls"]
):
    """Parser for 'show bgp summary instance' command on Juniper Junos.

    Parses threading mode, group/peer counts, routing table summaries,
    and per-peer BGP neighbor entries including RIB prefix statistics.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpSummaryInstanceResult:
        """Read the summary and reject any unreadable table or peer row."""
        return cast(ShowBgpSummaryInstanceResult, parse_summary(output, instance=True))
