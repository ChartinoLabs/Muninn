"""Parse IOS-XR `show msdp peer`."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._multicast import ADDRESS, blocks, labels, present

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_msdp_peer import ResultWithNulls


class Peer(TypedDict):
    """MSDP session details."""

    as_number: str
    name: NotRequired[str]
    description: NotRequired[str]
    state: NotRequired[str]
    resets: NotRequired[int]
    connection_source: NotRequired[str]
    uptime_downtime: NotRequired[str]
    sa_messages_received: NotRequired[int]
    tlv_sent: NotRequired[int]
    tlv_received: NotRequired[int]
    output_messages_discarded: NotRequired[int]
    since_cleared: NotRequired[str]
    input_sg_filter: NotRequired[str]
    output_sg_filter: NotRequired[str]
    sending_sa_requests: NotRequired[str]
    ttl_threshold: NotRequired[int]
    input_queue_size: NotRequired[int]
    output_queue_size: NotRequired[int]
    keepalive_period: NotRequired[int]
    peer_timeout_period: NotRequired[int]
    nsr_state: NotRequired[str]
    nsr_oper_downs: NotRequired[int]
    nsr_uptime_downtime: NotRequired[str]


class Result(TypedDict):
    """Sessions by peer address."""

    peers: dict[NeighborAddress, Peer]


_HEADER = rf"MSDP Peer ({ADDRESS}) \(([^)]*)\), AS (\S+)"


def _session(peer: Peer, lines: list[str]) -> None:
    for line in lines:
        if line.startswith("State: ") and present(line.removeprefix("State: ")):
            state, _, counters = line.removeprefix("State: ").partition(", ")
            if counters.startswith("Oper-Downs: "):
                peer["nsr_state"] = state
                peer["nsr_oper_downs"] = int(counters.removeprefix("Oper-Downs: "))
            elif counters.startswith("Resets: "):
                resets, source = counters.removeprefix("Resets: ").split(
                    ", Connection Source: "
                )
                peer["state"] = state
                peer["resets"] = int(resets)
                if present(source):
                    peer["connection_source"] = source
        elif line.startswith("Connection and counters cleared "):
            peer["since_cleared"] = line.removeprefix(
                "Connection and counters cleared "
            ).removesuffix(" ago")


def _messages(peer: Peer, fields: dict[str, str]) -> None:
    if "Uptime(Downtime)" in fields:
        uptime, received = fields["Uptime(Downtime)"].split(", SA messages received: ")
        peer["uptime_downtime"] = uptime
        peer["sa_messages_received"] = int(received)
    if "TLV messages sent/received" in fields:
        sent, received = fields["TLV messages sent/received"].split("/")
        peer["tlv_sent"], peer["tlv_received"] = int(sent), int(received)
    if "Output messages discarded" in fields:
        peer["output_messages_discarded"] = int(fields["Output messages discarded"])
    if "Input queue size" in fields:
        incoming, outgoing = fields["Input queue size"].split(", Output queue size: ")
        peer["input_queue_size"], peer["output_queue_size"] = (
            int(incoming),
            int(outgoing),
        )


def _settings(peer: Peer, fields: dict[str, str]) -> None:
    if "Description" in fields:
        peer["description"] = fields["Description"]
    if "Input (S,G) filter" in fields:
        peer["input_sg_filter"] = fields["Input (S,G) filter"]
    if "Output (S,G) filter" in fields:
        peer["output_sg_filter"] = fields["Output (S,G) filter"]
    if "Sending SA-Requests to peer" in fields:
        peer["sending_sa_requests"] = fields["Sending SA-Requests to peer"]
    if "Peer ttl threshold" in fields:
        peer["ttl_threshold"] = int(fields["Peer ttl threshold"])
    if "KeepAlive timer period" in fields:
        peer["keepalive_period"] = int(fields["KeepAlive timer period"])
    if "Peer Timeout timer period" in fields:
        peer["peer_timeout_period"] = int(fields["Peer Timeout timer period"])
    if "NSR-Uptime(NSR-Downtime)" in fields:
        peer["nsr_uptime_downtime"] = fields["NSR-Uptime(NSR-Downtime)"]


@register(
    OS.CISCO_IOSXR,
    rf"show msdp(?: vrf (?P<vrf_name>\S+))? peer(?: (?P<peer>{ADDRESS}))?",
    doc_template="show msdp [vrf <vrf-name>] peer [<peer>]",
)
class ShowMsdpPeerParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show msdp peer."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract msdp peer data."""
        peers: dict[str, Peer] = {}
        for match, lines in blocks(
            output, _HEADER, rf"MSDP Peer (?:{ADDRESS}(?:\s|$)|\S+ \()"
        ):
            if match[1] in peers:
                raise ValueError("Repeated peer")
            peer: Peer = {"as_number": match[3]}
            if present(match[2]):
                peer["name"] = match[2]
            fields = labels(lines)
            _session(peer, lines)
            _messages(peer, fields)
            _settings(peer, fields)
            peers[match[1]] = peer
        return {"peers": peers}
