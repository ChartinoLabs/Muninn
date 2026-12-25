"""Parse 'show ip msdp summary' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import aligned, fields, insert, present, vrf_blocks
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_msdp_summary import ShowIpMsdpSummaryResultWithNulls


class Peer(TypedDict, total=False):
    """Peer AS, connection state, and received traffic."""

    peer_asn: str
    connection_state: str
    uptime_downtime: str
    last_message_received: str
    sg_received: int


class Summary(TypedDict, total=False):
    """Local MSDP configuration and peer summary."""

    local_asn: str
    originator_id: str
    configured_peers: int
    established_peers: int
    shutdown_peers: int
    peers: dict[NeighborAddress, Peer]


class ShowIpMsdpSummaryResult(TypedDict):
    """MSDP peer status by VRF."""

    vrfs: dict[VrfName, Summary]


_COUNTS = {"configured_peers", "established_peers", "shutdown_peers"}
_DETAILS = (
    re.compile(r"Local ASN: (?P<local_asn>\S+), originator-id: (?P<originator_id>\S+)"),
    *(
        re.compile(rf"Number of {name.replace('_', ' ')}:\s+(?P<{name}>\S+)")
        for name in _COUNTS
    ),
)
_COLUMNS = {
    "Peer Peer Connection Uptime/ Last msg (S,G)s",
    "Address ASN State Downtime Received Received",
}
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+(\S+)\s+(\S+(?: \S+)*?)\s+(\S+)\s+(\S+)(?:\s+(\S+))?"
)


def _peer(match: re.Match[str]) -> Peer:
    entry: Peer = {}
    if present(match[2]):
        entry["peer_asn"] = match[2]
    if present(match[3]):
        entry["connection_state"] = match[3]
    if present(match[4]):
        entry["uptime_downtime"] = match[4]
    if present(match[5]):
        entry["last_message_received"] = match[5]
    if present(match[6]):
        if not match[6].isdecimal():
            raise ValueError(f"Invalid (S,G) count: {match[0]}")
        entry["sg_received"] = int(match[6])
    return entry


def _summary(rows: list[str]) -> Summary:
    summary: dict[str, object] = {}
    peers: dict[str, Peer] = {}
    starts: tuple[int, ...] = ()
    for line in rows:
        if fields(summary, line, _DETAILS, _COUNTS):
            continue
        if " ".join(line.split()) in _COLUMNS:
            summary["peers"] = peers
            if line.startswith("Address"):
                starts = tuple(m.start() for m in re.finditer(r"\S+", line))
        elif match := _ROW.fullmatch(aligned(line, starts, r"\S+(?: \S+)*")):
            insert(peers, match[1], _peer(match), line)
            summary["peers"] = peers
        else:
            raise ValueError(f"Invalid MSDP summary: {line}")
    if not summary:
        raise ValueError("Empty MSDP summary")
    return cast(Summary, summary)


@register(OS.CISCO_NXOS, "show ip msdp summary")
@register(OS.CISCO_NXOS, "show ip msdp summary vrf all")
class ShowIpMsdpSummaryParser(
    BaseParser[ShowIpMsdpSummaryResult, "ShowIpMsdpSummaryResultWithNulls"]
):
    """Parse 'show ip msdp summary' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMsdpSummaryResult:
        """Parse 'show ip msdp summary' output."""
        vrfs: dict[str, Summary] = {}
        for name, rows in vrf_blocks(output, "MSDP Peer Status Summary"):
            insert(vrfs, name, _summary(rows), name)
        if not vrfs:
            raise ValueError("No MSDP summaries")
        return {"vrfs": vrfs}
