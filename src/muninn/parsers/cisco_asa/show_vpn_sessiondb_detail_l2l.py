"""Parse Cisco ASA ``show vpn-sessiondb detail l2l``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.cisco_asa._vpn_sessiondb import (
    Algorithm,
    Protocol,
    SessionIndex,
    columns,
    session_fields,
)
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import add, blocks, labeled_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_vpn_sessiondb_detail_l2l import (
        ShowVpnSessiondbDetailL2lResultWithNulls,
    )


TunnelId = Annotated[str, SchemaDoc("Tunnel or legacy session ID within a connection.")]


class Tunnel(TypedDict, total=False):
    """IKE or IPsec tunnel parameters and counters."""

    udp_src_port: int
    udp_dst_port: int
    ike_neg_mode: str
    auth_mode: str
    remote_auth_mode: str
    local_auth_mode: str
    encryption: str
    hashing: str
    rekey_interval_seconds: int
    rekey_left_seconds: int
    rekey_interval_kbytes: int
    rekey_left_kbytes: int
    dh_group: str
    prf: str
    filter_name: str
    ipv6_filter: str
    local_address: str
    remote_address: str
    encapsulation: str
    pfs_group: str
    idle_timeout_minutes: int
    idle_left_minutes: int
    bytes_tx: int
    bytes_rx: int
    packets_tx: int
    packets_rx: int


class Nac(TypedDict, total=False):
    """Network admission control timers and posture."""

    reval_interval_seconds: int
    reval_left_seconds: int
    sq_interval_seconds: int
    eou_age_seconds: int
    hold_left_seconds: int
    posture_token: str
    redirect_url: str


class Connection(TypedDict, total=False):
    """One indexed LAN-to-LAN connection."""

    protocols: list[str]
    encryption: str
    hashing: str
    encryption_by_protocol: dict[Protocol, Algorithm]
    hashing_by_protocol: dict[Protocol, Algorithm]
    bytes_tx: int
    bytes_rx: int
    login_time: str
    duration: str
    connection: str
    ip_address: str
    filter_name: str
    tunnel_counts: dict[Protocol, int]
    session_counts: dict[Protocol, int]
    tunnels: dict[Protocol, dict[TunnelId, Tunnel]]
    sessions: dict[Protocol, dict[TunnelId, Tunnel]]
    nac: Nac


class ShowVpnSessiondbDetailL2lResult(TypedDict):
    """Detailed LAN-to-LAN sessions by index."""

    session_type: str
    connections: dict[SessionIndex, Connection]


_CONNECTION = {
    "Connection": "connection",
    "IP Addr": "ip_address",
    "Filter Name": "filter_name",
}
_TUNNEL = {
    "UDP Src Port": "udp_src_port",
    "UDP Dst Port": "udp_dst_port",
    "IKE Neg Mode": "ike_neg_mode",
    "Auth Mode": "auth_mode",
    "Rem Auth Mode": "remote_auth_mode",
    "Loc Auth Mode": "local_auth_mode",
    "Encryption": "encryption",
    "Hashing": "hashing",
    "Rekey Int (T)": "rekey_interval_seconds",
    "Rekey Left(T)": "rekey_left_seconds",
    "Rekey Int (D)": "rekey_interval_kbytes",
    "Rekey Left(D)": "rekey_left_kbytes",
    "D/H Group": "dh_group",
    "PRF": "prf",
    "Filter Name": "filter_name",
    "IPv6 Filter": "ipv6_filter",
    "Local Addr": "local_address",
    "Remote Addr": "remote_address",
    "Encapsulation": "encapsulation",
    "PFS Group": "pfs_group",
    "Idle Time Out": "idle_timeout_minutes",
    "Idle TO Left": "idle_left_minutes",
    "Bytes Tx": "bytes_tx",
    "Bytes Rx": "bytes_rx",
    "Pkts Tx": "packets_tx",
    "Pkts Rx": "packets_rx",
}
_NAC = {
    "Reval Int (T)": "reval_interval_seconds",
    "Reval Left(T)": "reval_left_seconds",
    "SQ Int (T)": "sq_interval_seconds",
    "EoU Age(T)": "eou_age_seconds",
    "Hold Left (T)": "hold_left_seconds",
    "Posture Token": "posture_token",
    "Redirect URL": "redirect_url",
}
_UNITS = {
    key: unit
    for key in (*_TUNNEL.values(), *_NAC.values())
    for suffix, unit in (
        ("_seconds", "Seconds"),
        ("_kbytes", "K-Bytes"),
        ("_minutes", "Minutes"),
    )
    if key.endswith(suffix)
}
_NUMBERS = {
    "udp_src_port",
    "udp_dst_port",
    "bytes_tx",
    "bytes_rx",
    "packets_tx",
    "packets_rx",
} | _UNITS.keys()
_SECTION = (
    r"(?!(?:Connection|Encapsulation|Encryption|Hashing|Protocol|Duration|Index):)"
    r"([^\s:]+):"
)
_COUNT = rf"(\S+) (Tunnels|Sessions):\s*({NUMBER})"


def _details(entry: dict, protocol: str, rows: list[str]) -> None:
    if protocol == "NAC":
        fields = labeled_fields(columns(rows), _NAC, _NUMBERS, units=_UNITS)
        add(entry, "nac", fields, protocol)
        return
    if not rows or not (m := re.fullmatch(r"(Tunnel|Session) ID\s*:\s*(\S+)", rows[0])):
        raise ValueError(f"Missing ID for {protocol}: {rows[:1]}")
    fields = labeled_fields(columns(rows[1:]), _TUNNEL, _NUMBERS, units=_UNITS)
    section = entry.setdefault(m[1].lower() + "s", {}).setdefault(protocol, {})
    add(section, m[2], fields, rows[0])


def _connection(rows: list[str]) -> tuple[str, dict]:
    start = next(
        (i for i, row in enumerate(rows) if re.fullmatch(_SECTION, row)), len(rows)
    )
    header = []
    counts: dict = {}
    for line in rows[:start]:
        if not re.match(r"\S+ (Sessions|Tunnels):", line):
            header.append(line)
            continue
        for part in re.split(r"\s+(?=\S+ Sessions:)", line):
            if not (m := re.fullmatch(_COUNT, part)):
                raise ValueError(f"Invalid tunnel count: {line}")
            if not is_unset(m[3]):
                key = "session_counts" if m[2] == "Sessions" else "tunnel_counts"
                add(counts.setdefault(key, {}), m[1], int(m[3]), line)
    index, entry = session_fields(header, _CONNECTION)
    for key in ("encryption", "hashing"):
        if isinstance(entry.get(key), dict):
            entry[key + "_by_protocol"] = entry.pop(key)
    entry.update(counts)
    for heading, body in blocks(rows[start:], _SECTION):
        _details(entry, heading[1], body)
    return index, entry


@register(OS.CISCO_ASA, "show vpn-sessiondb detail l2l")
class ShowVpnSessiondbDetailL2lParser(
    BaseParser[
        ShowVpnSessiondbDetailL2lResult, "ShowVpnSessiondbDetailL2lResultWithNulls"
    ]
):
    """Parser for Cisco ASA ``show vpn-sessiondb detail l2l``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowVpnSessiondbDetailL2lResult:
        """Parse ``show vpn-sessiondb detail l2l`` CLI output."""
        rows = cli_lines(output)
        if not rows or not (m := re.fullmatch(r"Session Type:\s+(.+)", rows[0])):
            raise ValueError(f"Missing session type: {rows[:1]}")
        result = ShowVpnSessiondbDetailL2lResult(session_type=m[1], connections={})
        for header, body in blocks(rows[1:], r"Connection\s*:.*"):
            index, entry = _connection([header[0], *body])
            add(
                result["connections"],
                index,
                cast(Connection, entry),
                f"{header[0]} (index {index})",
            )
        if not result["connections"]:
            raise ValueError("No connections")
        return result
