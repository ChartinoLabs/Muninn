"""Parser for 'show router bgp summary' on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nokia_sros._bgp import COUNTER_KEYS, BgpCounter, router_header
from muninn.parsers.nokia_sros._router_table import (
    after_headings,
    data_lines,
    is_placeholder,
    match_row,
    read_number,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_bgp_summary import (
        ShowRouterBgpSummaryResultWithNulls,
    )


class BgpFamilyRoutes(TypedDict):
    """Route counts in the Rcv/Act/Sent column."""

    routes_received: int
    routes_active: int
    routes_sent: int


class BgpNeighborEntry(TypedDict):
    """BGP peer with a state or per-family route counters."""

    dynamic: NotRequired[bool]
    description: NotRequired[str]
    autonomous_system: str
    packets_received: int
    packets_received_truncated: NotRequired[bool]
    packets_sent: NotRequired[int]
    packets_sent_truncated: NotRequired[bool]
    in_queue: int
    out_queue: NotRequired[int]
    up_down: str
    state: NotRequired[str]
    address_families: NotRequired[dict[AddressFamily, BgpFamilyRoutes]]


class ShowRouterBgpSummaryResult(TypedDict):
    """BGP summary statistics and neighbors by IP address."""

    router_id: str
    autonomous_system: str
    local_as: str
    admin_state: NotRequired[str]
    oper_state: NotRequired[str]
    total_peer_groups: NotRequired[int]
    total_peers: NotRequired[int]
    total_vpn_peer_groups: NotRequired[int]
    total_vpn_peers: NotRequired[int]
    current_internal_groups: NotRequired[int]
    max_internal_groups: NotRequired[int]
    total_bgp_paths: NotRequired[int]
    total_path_memory: NotRequired[int]
    counters: NotRequired[dict[BgpCounter, int]]
    neighbors: dict[NeighborAddress, BgpNeighborEntry]


_FIELDS = {
    "BGP Admin State": "admin_state",
    "BGP Oper State": "oper_state",
    "Total Peer Groups": "total_peer_groups",
    "Total Peers": "total_peers",
    "Total VPN Peer Groups": "total_vpn_peer_groups",
    "Total VPN Peers": "total_vpn_peers",
    "Current Internal Groups": "current_internal_groups",
    "Max Internal Groups": "max_internal_groups",
    "Total BGP Paths": "total_bgp_paths",
    "Total Path Memory": "total_path_memory",
}

_COUNTERS = {
    **COUNTER_KEYS,
    "Total FlowVpnv4 Rem Rts": "total_flowspec_vpnv4_remote_routes",
    "Total FlowVpnv4 Rem Act Rts": "total_flowspec_vpnv4_remote_active_routes",
    "Total FlowVpnv6 Rem Rts": "total_flowspec_vpnv6_remote_routes",
    "Total FlowVpnv6 Rem Act Rts": "total_flowspec_vpnv6_remote_active_routes",
    "Total SrPlcyIpv6 Rem Rts": "total_sr_policy_ipv6_remote_routes",
    "Total SrPlcyIpv6 Rem Act Rts": "total_sr_policy_ipv6_remote_active_routes",
}


def _summary_fields(lines: list[str]) -> dict[str, object]:
    fields: dict[str, object] = {}
    counters: dict[str, int] = {}
    for line in lines:
        pairs = match_row(r"([^:]+?)\s*:\s*(\S+)(?:\s+([^:]+?)\s*:\s*(\S+))?", line)
        for label, value in ((pairs[1], pairs[2]), (pairs[3], pairs[4])):
            if label is None or is_placeholder(value):
                continue
            if label in _FIELDS and _FIELDS[label] not in fields:
                fields[_FIELDS[label]] = (
                    value if label.startswith("BGP ") else read_number(value, line)
                )
            elif label in _COUNTERS and _COUNTERS[label] not in counters:
                counters[_COUNTERS[label]] = read_number(value, line)
            else:
                raise ValueError(f"Unexpected or duplicate BGP field: {line}")
    if counters:
        fields["counters"] = counters
    return fields


def _add_family(entry: BgpNeighborEntry, value: str, line: str) -> None:
    counts = re.fullmatch(r"(\d+)/(\d+)/(\d+)\s+\(([^)]+)\)", value)
    if not counts:
        raise ValueError(f"Invalid BGP route counts: {line}")
    families = entry.setdefault("address_families", {})
    if counts[4] in families:
        raise ValueError(f"Duplicate BGP address family: {line}")
    families[counts[4]] = BgpFamilyRoutes(
        routes_received=int(counts[1]),
        routes_active=int(counts[2]),
        routes_sent=int(counts[3]),
    )


def _peer_details(lines: list[str]) -> BgpNeighborEntry:
    received = match_row(
        r"(\d+(?:\.\d+)?)\s+(\d+)(\*?)\s+(\d+)\s+(\S+)\s+(.+)", lines[0]
    )
    entry = BgpNeighborEntry(
        autonomous_system=received[1],
        packets_received=int(received[2]),
        in_queue=int(received[4]),
        up_down=received[5],
    )
    if received[3]:
        entry["packets_received_truncated"] = True
    if re.match(r"\d+/", received[6]):
        _add_family(entry, received[6], lines[0])
    elif not is_placeholder(received[6]):
        entry["state"] = received[6]
    if len(lines) > 1:
        sent = match_row(r"(\d+)(\*?)\s+(\d+)(?:\s+(.+))?", lines[1])
        entry["packets_sent"] = int(sent[1])
        entry["out_queue"] = int(sent[3])
        if sent[2]:
            entry["packets_sent_truncated"] = True
        if sent[4]:
            _add_family(entry, sent[4], lines[1])
    for line in lines[2:]:
        _add_family(entry, line.strip(), line)
    return entry


_PEER = rf"({IPV4_ADDRESS}|[a-fA-F0-9]*:[a-fA-F0-9:]+)(\(D\))?"


def _neighbors(lines: list[str]) -> dict[str, BgpNeighborEntry]:
    peers: dict[str, BgpNeighborEntry] = {}
    index = 0
    while index < len(lines):
        peer = match_row(_PEER, lines[index])
        if peer[1] in peers:
            raise ValueError(f"Duplicate BGP neighbor: {lines[index]}")
        index += 1
        description = None
        if index < len(lines) and not lines[index][0].isspace():
            description = lines[index]
            if re.fullmatch(_PEER, description):
                raise ValueError(f"Missing BGP details for {peer[0]}")
            index += 1
        start = index
        while index < len(lines) and lines[index][0].isspace():
            index += 1
        if start == index:
            context = lines[index] if index < len(lines) else "end of table"
            raise ValueError(f"Missing BGP details for {peer[0]} before {context}")
        entry = _peer_details(lines[start:index])
        if peer[2]:
            entry["dynamic"] = True
        if description and not is_placeholder(description):
            entry["description"] = description
        peers[peer[1]] = entry
    return peers


@register(OS.NOKIA_SROS, "show router bgp summary")
class ShowRouterBgpSummaryParser(
    BaseParser[ShowRouterBgpSummaryResult, "ShowRouterBgpSummaryResultWithNulls"]
):
    """Parse 'show router bgp summary' on Nokia SR OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRouterBgpSummaryResult:
        """Read BGP summary fields and multiline peer records."""
        lines = data_lines(output)
        header = router_header(lines)
        start = lines.index("BGP Summary")
        fields = _summary_fields(lines[1:start])
        headings = (
            "Legend : D - Dynamic Neighbor",
            "Neighbor",
            "Description",
            "AS PktRcvd InQ Up/Down State|Rcv/Act/Sent (Addr Family)",
            "PktSent OutQ",
        )
        rows = after_headings(lines[start + 1 :], headings)
        if (
            rows
            and rows[-1]
            == "* indicates that the corresponding row element may have been truncated."
        ):
            rows.pop()
        if not rows:
            raise ValueError("Missing BGP neighbors")
        return {
            "router_id": header[1],
            "autonomous_system": header[2],
            "local_as": header[3],
            **fields,
            "neighbors": _neighbors(rows),
        }
