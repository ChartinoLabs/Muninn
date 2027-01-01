"""Parser for 'show bgp summary' command on Juniper Junos."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._bgp_summary import DefaultEbgpMode, parse_summary
from muninn.parsers.juniper_junos._route_output import TableName
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_bgp_summary import (
        ShowBgpSummaryResultWithNulls,
    )


class RibPrefixEntry(TypedDict):
    """Schema for per-RIB prefix counts on an established peer."""

    active: int
    received: int
    accepted: NotRequired[int]
    damped: int


class TableEntry(TypedDict):
    """Schema for a global routing table summary entry."""

    total_paths: int
    active_paths: int
    suppressed: int
    history: int
    damp_state: int
    pending: int


class PeerEntry(TypedDict):
    """Schema for a single BGP peer."""

    peer_as: int | str
    in_pkt: int
    out_pkt: int
    out_queue: int
    flaps: int
    last_up_down: str
    state: str
    ribs: NotRequired[dict[TableName, RibPrefixEntry]]


class ShowBgpSummaryResult(TypedDict):
    """Schema for 'show bgp summary' parsed output on Juniper Junos.

    Top-level summary fields from the header, plus per-table stats and
    per-peer neighbor entries keyed by peer address.
    """

    threading_mode: NotRequired[str]
    default_ebgp_mode: NotRequired[DefaultEbgpMode]
    groups: int
    peers: int
    down_peers: int
    tables: NotRequired[dict[TableName, TableEntry]]
    neighbors: NotRequired[dict[NeighborAddress, PeerEntry]]


@register(OS.JUNIPER_JUNOS, "show bgp summary")
class ShowBgpSummaryParser(
    BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parser for 'show bgp summary' command on Juniper Junos.

    Parses threading mode, group/peer counts, routing table summaries,
    and per-peer BGP neighbor entries including RIB prefix statistics.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpSummaryResult:
        """Read the summary and reject any unreadable table or peer row."""
        return cast(ShowBgpSummaryResult, parse_summary(output, instance=False))
