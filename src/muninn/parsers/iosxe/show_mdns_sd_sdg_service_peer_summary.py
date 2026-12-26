"""Parse IOS-XE show mdns-sd sdg service-peer summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._multicast import CELL, counter, table_rows, unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_sdg_service_peer_summary import (
        ShowMdnsSdSdgServicePeerSummaryResultWithNulls,
    )


ServicePeerPort = Annotated[str, SchemaDoc("Service peer port number.")]


class ServicePeer(TypedDict, total=False):
    """Cache sync, uptime, and record counters for one peer port."""

    cache_sync_sent: int
    cache_sync_time: str
    uptime_hours: int
    uptime_minutes: int
    record_count: int


class ShowMdnsSdSdgServicePeerSummaryResult(TypedDict):
    """SDG service peers by address and port."""

    service_peers: dict[NeighborAddress, dict[ServicePeerPort, ServicePeer]]


_ROW = re.compile(
    rf"({IPV4_ADDRESS})/(\d+)\s+({CELL})\s+({CELL})\s+"
    rf"(?:({CELL})\s+Hrs\s+({CELL})\s+Mins|{MISSING})\s+({CELL})"
)


def _peer(row: re.Match[str]) -> ServicePeer:
    peer = ServicePeer()
    if (sent := counter(row[3], row[0])) is not None:
        peer["cache_sync_sent"] = sent
    if not unset(row[4]):
        peer["cache_sync_time"] = row[4]
    if (hours := counter(row[5] or "", row[0])) is not None:
        peer["uptime_hours"] = hours
    if (minutes := counter(row[6] or "", row[0])) is not None:
        peer["uptime_minutes"] = minutes
    if (records := counter(row[7], row[0])) is not None:
        peer["record_count"] = records
    return peer


@register(OS.CISCO_IOSXE, "show mdns-sd sdg service-peer summary")
class ShowMdnsSdSdgServicePeerSummaryParser(
    BaseParser[
        ShowMdnsSdSdgServicePeerSummaryResult,
        "ShowMdnsSdSdgServicePeerSummaryResultWithNulls",
    ]
):
    """Parse show mdns-sd sdg service-peer summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdSdgServicePeerSummaryResult:
        """Split the service peer address and port into separate keys."""
        lines = [
            line
            for line in cli_lines(output, aligned=True)
            if not re.fullmatch(r"\s*=+", line)
        ]
        if (
            not lines
            or " ".join(lines[0].split())
            != "Service-Peer/Port Cache-Sync Uptime Record Count"
        ):
            raise ValueError(f"Invalid service peer heading: {lines[:1]}")
        peers: dict[str, dict[str, ServicePeer]] = {}
        rows = table_rows(lines[1:], "Sent Time")
        starts = [
            0,
            lines[1].index("Sent"),
            lines[1].index("Time"),
            lines[0].index("Uptime"),
            lines[0].index("Record"),
        ]
        for line in rows:
            # Restore padding if the identifier is the only populated cell.
            row = match_columns(_ROW, line.ljust(starts[1]), starts)
            add(peers.setdefault(row[1], {}), row[2], _peer(row), line)
        return {"service_peers": peers}
