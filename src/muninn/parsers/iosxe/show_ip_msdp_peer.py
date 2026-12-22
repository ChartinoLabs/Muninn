"""Parse IOS-XE show ip msdp peer."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_msdp_peer import ShowIpMsdpPeerResultWithNulls


class Peer(TypedDict, total=False):
    """MSDP session and message statistics."""

    as_number: str
    state: str
    resets: int
    connection_source: str
    source_address: str
    uptime_downtime: str
    messages_sent: int
    messages_received: int
    output_messages_discarded: int
    cleared_ago: str
    time_since_last_message: str
    local_address: str
    local_port: int
    remote_port: int
    mesh_group: str
    ttl_threshold: int
    sas_learned: int
    established_transitions: int
    input_queue_size: int
    output_queue_size: int
    md5_signature_protection: str
    rpf_failure_count: int
    sa_messages_in: int
    sa_messages_out: int
    sa_requests_in: int
    sa_responses_out: int
    data_packets_in: int
    data_packets_out: int


class ShowIpMsdpPeerResult(TypedDict):
    """Peers by address."""

    peers: dict[NeighborAddress, Peer]


def _state(peer: Peer, line: str) -> None:
    match = re.fullmatch(
        r"State: ([^,]+), Resets: (\d+), Connection source: "
        r"(?:none configured|(\S+) \(([^)]+)\))",
        line,
    )
    if not match:
        raise ValueError(f"Invalid MSDP state: {line}")
    state, resets, source, address = match.groups("")
    peer["resets"] = int(resets)
    if not missing(state):
        peer["state"] = state
    if not missing(source):
        peer["connection_source"] = canonical_interface_name(source, os=OS.CISCO_IOSXE)
    if not missing(address):
        if not re.fullmatch(IPV4_ADDRESS, address):
            raise ValueError(f"Invalid MSDP source address: {address}")
        peer["source_address"] = address


def _connection(peer: Peer, line: str) -> None:
    if line.startswith("State:"):
        _state(peer, line)
    elif line.startswith("Uptime(Downtime):"):
        match = re.fullmatch(
            r"Uptime\(Downtime\): ([^,]+), Messages sent/received: (\d+)/(\d+)", line
        )
        if not match:
            raise ValueError(f"Invalid MSDP message totals: {line}")
        peer.update(
            messages_sent=int(match[2]),
            messages_received=int(match[3]),
        )
        if not missing(match[1]):
            peer["uptime_downtime"] = match[1]
    elif line.startswith("Connection and counters cleared "):
        value = (
            line.removeprefix("Connection and counters cleared ")
            .removesuffix(" ago")
            .strip()
        )
        if not missing(value):
            peer["cleared_ago"] = value
    elif line.startswith("Peer is member of mesh-group "):
        peer["mesh_group"] = line.split()[-1]
    elif line.startswith("Local Port:"):
        local, remote = line.removeprefix("Local Port: ").split(", Remote Port: ")
        peer.update(local_port=int(local), remote_port=int(remote))
    else:
        key, _, value = line.partition(": ")
        if not missing(value):
            _statistics(peer, key, value)


def _statistics(peer: Peer, key: str, value: str) -> None:
    match key:
        case "Output messages discarded":
            peer["output_messages_discarded"] = int(value)
        case "Elapsed time since last message":
            peer["time_since_last_message"] = value
        case "Local Address of connection":
            peer["local_address"] = value
        case "Peer ttl threshold":
            peer["ttl_threshold"] = int(value)
        case "SAs learned from this peer":
            peer["sas_learned"] = int(value)
        case "Number of connection transitions to Established state":
            peer["established_transitions"] = int(value)
        case "Input queue size":
            incoming, outgoing = value.split(", Output queue size: ")
            peer.update(input_queue_size=int(incoming), output_queue_size=int(outgoing))
        case "MD5 signature protection on MSDP TCP connection":
            peer["md5_signature_protection"] = value
        case _:
            _messages(peer, key, value)


def _messages(peer: Peer, key: str, value: str) -> None:
    match key:
        case "RPF Failure count":
            peer["rpf_failure_count"] = int(value)
        case "SA Messages in/out":
            incoming, outgoing = value.split("/")
            peer.update(sa_messages_in=int(incoming), sa_messages_out=int(outgoing))
        case "SA Requests in":
            peer["sa_requests_in"] = int(value)
        case "SA Responses out":
            peer["sa_responses_out"] = int(value)
        case "Data Packets in/out":
            incoming, outgoing = value.split("/")
            peer.update(data_packets_in=int(incoming), data_packets_out=int(outgoing))


@register(OS.CISCO_IOSXE, "show ip msdp peer")
@register(OS.CISCO_IOSXE, r"show ip msdp vrf (?P<vrf>\S+) peer")
class ShowIpMsdpPeerParser(
    BaseParser[ShowIpMsdpPeerResult, "ShowIpMsdpPeerResultWithNulls"]
):
    """Parse show ip msdp peer."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMsdpPeerResult:
        """Extract show ip msdp peer data."""
        peers: dict[str, Peer] = {}
        peer = None
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("MSDP Peer "):
                match = re.fullmatch(
                    rf"MSDP Peer ({IPV4_ADDRESS}) \([^)]+\), AS (\S+)", line
                )
                if not match:
                    raise ValueError(f"Invalid MSDP peer: {line}")
                peer = Peer()
                if not missing(match[2]):
                    if not re.fullmatch(r"\d+(?:\.\d+)?", match[2]):
                        raise ValueError(f"Invalid AS number: {line}")
                    peer["as_number"] = match[2]
                peers[match[1]] = peer
            elif peer is not None:
                _connection(peer, line)
        if not peers:
            raise ValueError("No MSDP peers found")
        return {"peers": peers}
