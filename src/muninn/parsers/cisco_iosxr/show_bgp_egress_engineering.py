"""IOS-XR BGP egress engineering peer sets."""

from typing import TYPE_CHECKING, ClassVar, Literal, Required, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._bgp_instance import fields
from ._cli_lines import Lines, check_new, placeholder, without_prompt
from ._mpls import IP_PREFIX

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_egress_engineering import ResultWithNulls


class PeerSet(TypedDict, total=False):
    """One peer set with parallel first-hop, NHID, and interface handle lists."""

    pointer: Required[str]
    next_hop: str
    version: int
    rn_version: int
    flags: str
    local_as: str
    remote_as: str
    local_router_id: str
    remote_router_id: str
    local_address: str
    first_hops: list[str]
    nhids: list[str]
    interface_handles: list[str]
    label: int
    refcount: int
    rpc_set: str
    rpc_set_id: str


class Result(TypedDict):
    """Peer sets by prefix."""

    peer_sets: dict[Prefix, PeerSet]


_FIELDS = (
    r"Nexthop: (?P<next_hop>\S+)",
    r"Version: (?P<n_version>\S+), rn_version: (?P<n_rn_version>\S+)",
    r"Flags: (?P<flags>\S+)",
    r"Local ASN: (?P<local_as>\S+)",
    r"Remote ASN: (?P<remote_as>\S+)",
    r"Local RID: (?P<local_router_id>\S+)",
    r"Remote RID: (?P<remote_router_id>\S+)",
    r"Local Address: (?P<local_address>\S+)",
    r"Label: (?P<n_label>\S+), Refcount: (?P<n_refcount>\S+)",
    r"rpc_set: (?P<rpc_set>[^,\s]+)(?:, ID: (?P<rpc_set_id>\S+))?",
)


_LISTS: dict[str, Literal["first_hops", "nhids", "interface_handles"]] = {
    "First Hop": "first_hops",
    "NHID": "nhids",
    "IFH": "interface_handles",
}


def _peer(lines: Lines, pointer: str) -> PeerSet:
    peer = PeerSet(pointer=pointer)
    while lines.line and not lines.line.startswith("Egress Engineering Peer Set:"):
        line = lines.require(r".+")[0]
        if fields(peer, line, _FIELDS):
            continue
        label, _, value = line.partition(": ")
        key = _LISTS.get(label)
        if not key or not value:
            raise ValueError(line)
        check_new(peer, key, line)
        if not placeholder(value):
            peer[key] = value.split(", ")
    if len(peer) == 1:
        raise ValueError(f"Missing peer set data for {pointer}")
    return peer


@register(OS.CISCO_IOSXR, "show bgp egress-engineering")
class ShowBgpEgressEngineeringParser(BaseParser[Result, "ResultWithNulls"]):
    """Read BGP egress engineering peer sets."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse each peer set in the output."""
        lines = Lines(without_prompt(output))
        peers: dict[str, PeerSet] = {}
        while lines.line:
            row = lines.require(
                rf"Egress Engineering Peer Set: ({IP_PREFIX}) \((\S+)\)"
            )
            check_new(peers, row[1], row[0])
            peers[row[1]] = _peer(lines, row[2])
        if not peers:
            raise ValueError("Missing peer sets")
        return {"peer_sets": peers}
