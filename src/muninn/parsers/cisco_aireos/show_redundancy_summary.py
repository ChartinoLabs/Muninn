"""Parse 'show redundancy summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import Field, lines, quantity, settings
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_redundancy_summary import (
        ShowRedundancySummaryResultWithNulls,
    )


class ShowRedundancySummaryResult(TypedDict, total=False):
    """Redundancy status and reachability latencies."""

    redundancy_mode: str
    local_state: str
    peer_state: str
    unit: str
    unit_id: str
    redundancy_state: str
    mobility_mac: str
    redundancy_port: str
    bulk_sync_status: str
    average_redundancy_peer_reachability_latency_microseconds: int
    average_management_gateway_reachability_latency_microseconds: int


_LABELS: dict[str, Field] = {
    "Redundancy Mode": "redundancy_mode",
    "Local State": "local_state",
    "Peer State": "peer_state",
    "Unit": "unit",
    "Unit ID": "unit_id",
    "Redundancy State": "redundancy_state",
    "Mobility MAC": "mobility_mac",
    "Redundancy Port": "redundancy_port",
    "BulkSync Status": "bulk_sync_status",
    "Average Redundancy Peer Reachability Latency": (
        "average_redundancy_peer_reachability_latency_microseconds",
        quantity("Micro Seconds"),
    ),
    "Average Management Gateway Reachability Latency": (
        "average_management_gateway_reachability_latency_microseconds",
        quantity("Micro Seconds"),
    ),
}


@register(OS.CISCO_AIREOS, "show redundancy summary")
class ShowRedundancySummaryParser(
    BaseParser[ShowRedundancySummaryResult, "ShowRedundancySummaryResultWithNulls"]
):
    """Parse 'show redundancy summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowRedundancySummaryResult:
        """Read the reported redundancy status and reachability latencies."""
        result = settings(lines(output), _LABELS, separator="=")
        if not result:
            raise ValueError("No redundancy status and reachability latencies")
        return cast(ShowRedundancySummaryResult, result)
