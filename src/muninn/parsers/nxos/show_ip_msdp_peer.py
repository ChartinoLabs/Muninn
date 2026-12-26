"""Parse 'show ip msdp peer' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import (
    COUNT,
    blocks,
    fields,
    insert,
    interface,
    lines,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_msdp_peer import ShowIpMsdpPeerResultWithNulls


class PeerStatistics(TypedDict, total=False):
    """In/out message and session counters."""

    last_message_received: str
    sas_in: int
    sas_out: int
    sa_requests_in: int
    sa_requests_out: int
    sa_responses_in: int
    sa_responses_out: int
    control_messages_in: int
    control_messages_out: int
    data_messages_in: int
    data_messages_out: int
    remote_port: int
    local_port: int
    keepalives_in: int
    keepalives_out: int
    notifications_in: int
    notifications_out: int
    rpf_check_failures: int
    cache_lifetime: str
    established_transitions: int
    connection_attempts: int
    discontinuity_time: str


class Peer(TypedDict, total=False):
    """MSDP session configuration and operational state."""

    as_number: str
    local_address: str
    local_interface: str
    description: str
    connection_status: str
    connecting_in: str
    uptime_downtime: str
    last_reset_reason: str
    password: str
    keepalive_interval_seconds: int
    keepalive_timeout_seconds: int
    reconnection_interval_seconds: int
    sa_in: str
    sa_out: str
    sa_limit: int
    mesh_group: str
    statistics: PeerStatistics


class VrfEntry(TypedDict):
    """MSDP peers in one VRF."""

    peers: dict[NeighborAddress, Peer]


class ShowIpMsdpPeerResult(TypedDict):
    """MSDP peer details by VRF and address."""

    vrfs: dict[VrfName, VrfEntry]


_HEADER = re.compile(rf'MSDP peer ({IPV4_ADDRESS}) for VRF "([^"]+)"')
_DETAILS = (
    re.compile(
        r"AS (?P<as_number>\S+), local address: (?P<local_address>\S+)"
        r"(?: \((?P<local_interface>[^)]+)\))?"
    ),
    re.compile(r"Description: (?P<description>.+)"),
    re.compile(
        r"Connection status: (?P<connection_status>[^,]+)"
        r"(?:, Connecting in: (?P<connecting_in>.+))?"
    ),
    re.compile(r"Uptime\(Downtime\): (?P<uptime_downtime>.+)"),
    re.compile(r"Last reset reason: (?P<last_reset_reason>.+)"),
    re.compile(r"Password: (?P<password>.+)"),
    re.compile(r"Keepalive Interval: (?P<keepalive_interval_seconds>\S+) sec"),
    re.compile(r"Keepalive Timeout: (?P<keepalive_timeout_seconds>\S+) sec"),
    re.compile(r"Reconnection Interval: (?P<reconnection_interval_seconds>\S+) sec"),
    re.compile(r"SA in: (?P<sa_in>.+), SA out: (?P<sa_out>.+)"),
    re.compile(r"SA limit: (?P<sa_limit>.+)"),
    re.compile(r"Member of mesh-group: (?P<mesh_group>.+)"),
)
_STATS = (
    re.compile(r"Last messaged received: (?P<last_message_received>.+)"),
    re.compile(
        rf"SAs: (?P<sas_in>{COUNT})/(?P<sas_out>\S+), "
        rf"SA-Requests: (?P<sa_requests_in>{COUNT})/(?P<sa_requests_out>\S+), "
        rf"SA-Responses: (?P<sa_responses_in>{COUNT})/(?P<sa_responses_out>\S+)"
    ),
    re.compile(
        rf"In/Out Ctrl Msgs: (?P<control_messages_in>{COUNT})"
        r"/(?P<control_messages_out>\S+), "
        rf"In/Out Data Msgs: (?P<data_messages_in>{COUNT})/(?P<data_messages_out>\S+)"
    ),
    re.compile(
        r"Remote/Local Port (?P<remote_port>[Nn]/[Aa]|[^/]+)/(?P<local_port>\S+)"
    ),
    re.compile(
        rf"Keepalives: (?P<keepalives_in>{COUNT})/(?P<keepalives_out>\S+), "
        rf"Notifications: (?P<notifications_in>{COUNT})/(?P<notifications_out>\S+)"
    ),
    re.compile(r"RPF check failures: (?P<rpf_check_failures>\S+)"),
    re.compile(r"Cache Lifetime: (?P<cache_lifetime>\S+)"),
    re.compile(r"Established Transitions: (?P<established_transitions>\S+)"),
    re.compile(r"Connection Attempts: (?P<connection_attempts>\S+)"),
    re.compile(r"Discontinuity Time: (?P<discontinuity_time>\S+)"),
)
_NUMBERS = {
    name
    for schema in (Peer, PeerStatistics)
    for name, hint in schema.__annotations__.items()
    if hint is int
}


def _peer(rows: list[str]) -> Peer:
    entry: dict[str, object] = {}
    stats: dict[str, object] = {}
    for raw in rows:
        line = raw.strip()
        if line in ("Policies:", "Statistics (in/out):"):
            continue
        if fields(entry, line, _DETAILS, _NUMBERS) or fields(
            stats, line, _STATS, _NUMBERS
        ):
            continue
        raise ValueError(f"Invalid MSDP detail: {line}")
    if stats:
        entry["statistics"] = stats
    if "local_interface" in entry:
        entry["local_interface"] = interface(str(entry["local_interface"]))
    return cast(Peer, entry)


@register(
    OS.CISCO_NXOS,
    r"show ip msdp peer(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip msdp peer [vrf <vrf>]",
)
class ShowIpMsdpPeerParser(
    BaseParser[ShowIpMsdpPeerResult, "ShowIpMsdpPeerResultWithNulls"]
):
    """Parse 'show ip msdp peer' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMsdpPeerResult:
        """Parse 'show ip msdp peer' output."""
        vrfs: dict[str, VrfEntry] = {}
        for header, body in blocks(lines(output), _HEADER):
            vrf = vrfs.setdefault(header[2], {"peers": {}})
            insert(vrf["peers"], header[1], _peer(body), header[0])
        if not vrfs:
            raise ValueError("No MSDP peers")
        return {"vrfs": vrfs}
