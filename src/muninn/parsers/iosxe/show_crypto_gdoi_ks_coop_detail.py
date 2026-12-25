"""Cooperative IOS-XE GDOI key server roles, timers, and peer sessions."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import GdoiLines, GroupName, fields, insert
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_coop_detail import (
        ShowCryptoGdoiKsCoopDetailResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("Peer session number printed by the key server.")]


class PeerCounters(TypedDict, total=False):
    """Announcement messages, dropped packets, and byte counts."""

    ann_msgs_sent: int
    ann_msgs_sent_with_reply_request: int
    ann_msgs_recv: int
    ann_msgs_recv_with_reply_request: int
    packet_sent_drops: int
    packet_recv_drops: int
    total_bytes_sent: int
    total_bytes_recv: int


class PeerSession(TypedDict, total=False):
    """Role, status, and protocol statistics of one peer."""

    server_handle: str
    peer_address: str
    peer_version: str
    peer_coop_version: str
    coop_protocol: str
    peer_priority: int
    peer_ks_role: str
    peer_ks_status: str
    antireplay_sequence_number: int
    ike_status: str
    counters: PeerCounters


class Timers(TypedDict, total=False):
    """Local timers and anti-replay sequence number."""

    primary_refresh_policy_time: int
    sec_primary_periodic_time: int
    remaining_time: int | str
    retries: int
    invalid_ann_pst_recvd: int
    new_gm_temporary_blocking_enforced: str
    per_user_timer_remaining_time: int | str
    antireplay_sequence_number: int


class CoopGroup(TypedDict, total=False):
    """Local server and optional redundancy details."""

    group_handle: str
    local_key_server_handle: str
    redundancy_configured: bool
    local_address: str
    local_priority: int
    local_ks_role: str
    local_ks_status: str
    local_ks_version: str
    local_coop_version: str
    primary_timers: Timers
    secondary_timers: Timers
    peer_sessions: dict[SessionId, PeerSession]


class ShowCryptoGdoiKsCoopDetailResult(TypedDict):
    """Key server cooperation details by group name."""

    groups: dict[GroupName, CoopGroup]


_PAIR = r"\s*,\s*"
_COUNTERS = {
    "Ann msgs sent": "ann_msgs_sent",
    "Ann msgs sent with reply request": "ann_msgs_sent_with_reply_request",
    "Ann msgs recv": "ann_msgs_recv",
    "Ann msgs recv with reply request": "ann_msgs_recv_with_reply_request",
    "Packet sent drops": "packet_sent_drops",
    "Packet Recv drops": "packet_recv_drops",
    "Total bytes sent": "total_bytes_sent",
    "Total bytes recv": "total_bytes_recv",
}


def _peer(lines: GdoiLines) -> PeerSession:
    peer = cast(
        PeerSession,
        fields(
            lines,
            {
                "Server handle": "server_handle",
                "Peer Address": "peer_address",
                "Peer Version": "peer_version",
                "Peer COOP version": "peer_coop_version",
                "COOP Protocol": "coop_protocol",
                "Peer KS Role": "peer_ks_role",
                "Peer KS Status": "peer_ks_status",
                "IKE status": "ike_status",
            },
            {
                "Peer Priority": "peer_priority",
                "Antireplay Sequence Number": "antireplay_sequence_number",
            },
            separator=_PAIR,
        ),
    )
    if lines.take("Counters:"):
        peer["counters"] = cast(PeerCounters, fields(lines, {}, _COUNTERS))
    if not peer:
        raise ValueError(f"Missing peer session details: {lines.next_line}")
    return peer


def _timers(lines: GdoiLines) -> Timers:
    return cast(
        Timers,
        fields(
            lines,
            {
                "New GM Temporary Blocking Enforced?": (
                    "new_gm_temporary_blocking_enforced"
                ),
            },
            {
                "Primary Refresh Policy Time": "primary_refresh_policy_time",
                "Sec Primary Periodic Time": "sec_primary_periodic_time",
                "Retries": "retries",
                "Invalid ANN PST recvd": "invalid_ann_pst_recvd",
                "Antireplay Sequence Number": "antireplay_sequence_number",
            },
            timers={
                "Remaining Time": "remaining_time",
                "Per-user timer remaining time": "per_user_timer_remaining_time",
            },
            separator=_PAIR,
        ),
    )


def _group(lines: GdoiLines) -> CoopGroup:
    group = cast(
        CoopGroup,
        fields(
            lines,
            {
                "Group handle": "group_handle",
                "Local Key Server handle": "local_key_server_handle",
                "Local Address": "local_address",
                "Local KS Role": "local_ks_role",
                "Local KS Status": "local_ks_status",
                "Local KS version": "local_ks_version",
                "Local COOP version": "local_coop_version",
            },
            {"Local Priority": "local_priority"},
            separator=_PAIR,
        ),
    )
    if lines.take(r"\*NO\* redundancy configured for this group"):
        group["redundancy_configured"] = False
    if lines.take("Primary Timers:"):
        group["primary_timers"] = _timers(lines)
    if lines.take("Secondary Timers:"):
        group["secondary_timers"] = _timers(lines)
    if lines.take("Peer Sessions:"):
        while session := lines.take(r"Session (\d+):"):
            peers = group.setdefault("peer_sessions", {})
            insert(peers, session[1], _peer(lines), session[0])
    if not group:
        raise ValueError(f"Missing key server details: {lines.next_line}")
    return group


@register(OS.CISCO_IOSXE, "show crypto gdoi ks coop detail")
class ShowCryptoGdoiKsCoopDetailParser(
    BaseParser[
        ShowCryptoGdoiKsCoopDetailResult, "ShowCryptoGdoiKsCoopDetailResultWithNulls"
    ]
):
    """Parse IOS-XE show crypto gdoi ks coop detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsCoopDetailResult:
        """Read local state separately from each peer session."""
        lines = GdoiLines(output, cls.command)
        groups: dict[str, CoopGroup] = {}
        while lines.next_line:
            header = lines.expect(r"Crypto Gdoi Group Name\s*:\s*(\S+)")
            insert(groups, header[1], _group(lines), header[0])
        if not groups:
            raise ValueError("No GDOI cooperation details")
        return {"groups": groups}
