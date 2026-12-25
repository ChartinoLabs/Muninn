"""Parse IOS-XR show pce ipv4 peer detail."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines, numbers
from .show_pce_ipv4_peer import Peer as PeerState, PeerAddress

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pce_ipv4_peer_detail import (
        ShowPceIpv4PeerDetailResultWithNulls,
    )


MessageType = Annotated[str, SchemaDoc("PCEP message type.")]


class Statistics(TypedDict, total=False):
    """Received and transmitted message counts."""

    rx: int
    tx: int


class LastError(TypedDict, total=False):
    """Last reported PCEP errors."""

    received: str
    sent: str


class Peer(PeerState, total=False):
    """Peer state, negotiated timers and statistics."""

    pcep_uptime: str
    md5: str
    local_session_id: int
    remote_session_id: int
    sending_ka_every_seconds: int
    minimum_acceptable_ka_interval_seconds: int
    peer_timeout_seconds: int
    maximum_sid_depth: int
    statistics: dict[MessageType, Statistics]
    last_pc_error: LastError


Peers = dict[PeerAddress, Peer]


def _number(lines: Lines, pattern: str) -> int | None:
    m = lines.take(pattern)
    if not m or placeholder(m[1]):
        return None
    if not m[1].isdecimal():
        raise ValueError(m[0])
    return int(m[1])


def _session(lines: Lines, peer: Peer) -> None:
    if m := lines.take(rf"PCEP session ID:\s+local {NUMBER}, remote {NUMBER}"):
        if m[1].isdecimal():
            peer["local_session_id"] = int(m[1])
        if m[2].isdecimal():
            peer["remote_session_id"] = int(m[2])
    if (ka := _number(lines, r"Sending KA every (.+) seconds")) is not None:
        peer["sending_ka_every_seconds"] = ka
    minimum = _number(lines, r"Minimum acceptable KA interval:\s+(.+) seconds")
    if minimum is not None:
        peer["minimum_acceptable_ka_interval_seconds"] = minimum
    if (timeout := _number(lines, r"Peer timeout after (.+) seconds")) is not None:
        peer["peer_timeout_seconds"] = timeout
    if (depth := _number(lines, r"Maximum SID Depth:\s+(.+)")) is not None:
        peer["maximum_sid_depth"] = depth


def _statistics(lines: Lines, peer: Peer) -> None:
    if lines.take("Statistics:"):
        stats: dict[str, Statistics] = {}
        while m := lines.take(rf"(.+) messages:\s+rx\s+{NUMBER}\s+tx\s+{NUMBER}"):
            check_new(stats, m[1], m[0])
            stats[m[1]] = Statistics(**numbers(rx=m[2], tx=m[3]))
        peer["statistics"] = stats
    if lines.take("Last PCError:"):
        errors = LastError()
        if (m := lines.take(r"Received:\s+(.+)")) and not placeholder(m[1]):
            errors["received"] = m[1]
        if (m := lines.take(r"Sent:\s+(.+)")) and not placeholder(m[1]):
            errors["sent"] = m[1]
        if errors:
            peer["last_pc_error"] = errors


def _peer(lines: Lines) -> Peer:
    peer = Peer()
    if (m := lines.take(r"State:\s+(.+)")) and not placeholder(m[1]):
        peer["state"] = m[1]
    if (m := lines.take(r"Capabilities:\s+(.+)")) and not placeholder(m[1]):
        peer["capabilities"] = [s.strip() for s in m[1].split(",")]
    if (m := lines.take(r"PCEP has been up for:\s+(.+)")) and not placeholder(m[1]):
        peer["pcep_uptime"] = m[1]
    if (m := lines.take(r"MD5:\s+(.+)")) and not placeholder(m[1]):
        peer["md5"] = m[1]
    _session(lines, peer)
    _statistics(lines, peer)
    return peer


@register(OS.CISCO_IOSXR, "show pce ipv4 peer detail")
class ShowPceIpv4PeerDetailParser(
    BaseParser[Peers, "ShowPceIpv4PeerDetailResultWithNulls"]
):
    """Read show pce ipv4 peer detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Peers:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("PCE's peer database:")
        lines.require("-+")
        peers: Peers = {}
        while lines.line:
            m = lines.require(rf"Peer address:\s+({IPV4_ADDRESS})")
            check_new(peers, m[1], m[0])
            peers[m[1]] = _peer(lines)
            if not peers[m[1]]:
                raise ValueError(lines.line or m[0])
        if not peers:
            raise ValueError("Missing PCE peers")
        return peers
