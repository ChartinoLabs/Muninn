"""Parse IOS-XE 'show adjacency tunnel <number> internal' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER, PLACEHOLDER
from ._fields import add, blocks, cli_lines, is_placeholder
from ._security import Lines
from .show_adjacency_detail import NextHopAddress

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_adjacency_tunnel_internal import (
        TunnelAdjacencyResultWithNulls,
    )


class NextAdjacency(TypedDict):
    """Outgoing adjacency reported in the chain or tunnel stack."""

    protocol: str
    interface: str
    address: NotRequired[str]
    pointer: NotRequired[str]


class NextChainElement(TypedDict, total=False):
    """Forwarding chain and local frame origin."""

    adjacency: NextAdjacency
    parent_oce: str
    frame_origin: str
    interface: str


class TunnelStack(TypedDict):
    """Tunnel destination and tracking details for a VRF."""

    protocol: str
    destination: NotRequired[str]
    vrf_id: NotRequired[str]
    nh_tracking: NotRequired[str]
    tracked_prefix: NotRequired[str]
    adjacency: NotRequired[NextAdjacency]


class TunnelAdjacency(TypedDict):
    """Internal tunnel adjacency details, pointers, and forwarding state."""

    protocol: str
    reference_count: NotRequired[int]
    packets: NotRequired[int]
    bytes: NotRequired[int]
    epoch: NotRequired[int]
    sev_epoch: NotRequired[int]
    encap_length_bytes: NotRequired[int]
    encapsulation: NotRequired[str]
    source: NotRequired[str]
    next_chain_element: NotRequired[NextChainElement]
    l3_mtu: NotRequired[int]
    mtu_update_from_interface: NotRequired[str]
    flags: NotRequired[str]
    fixup: NotRequired[str]
    fixup_flags: NotRequired[str]
    tunnel_type: NotRequired[str]
    hwidb_pointer: NotRequired[str]
    idb_pointer: NotRequired[str]
    ip_redirect: NotRequired[str]
    switching_vector: NotRequired[str]
    next_hop_inference: NotRequired[str]
    tunnel_stack: NotRequired[dict[VrfName, TunnelStack]]
    platform_adj_ids: NotRequired[list[str]]
    tun_qos_dpidx: NotRequired[int]
    adjacency_pointer: NotRequired[str]
    next_hop: NotRequired[str]


class TunnelAdjacencyResult(TypedDict):
    """Tunnel adjacencies by address and interface."""

    adjacencies: dict[NextHopAddress, dict[InterfaceName, TunnelAdjacency]]


_HEADER = rf"(\S+)\s+({INTERFACE_NAME})\s+(\S+)\(({NUMBER})\)"
_ADJ = rf"(\S+) adj out of ({INTERFACE_NAME}), addr (\S+)(?:\s+(\S+))?"


def _adjacency(row: re.Match[str]) -> NextAdjacency:
    entry: NextAdjacency = {
        "protocol": row[1],
        "interface": canonical_interface_name(row[2], os=OS.CISCO_IOSXE),
    }
    if not is_placeholder(row[3]):
        entry["address"] = row[3]
    if row[4] and not is_placeholder(row[4]):
        entry["pointer"] = row[4]
    return entry


def _chain(lines: Lines) -> NextChainElement:
    chain: NextChainElement = {}
    if row := lines.take(_ADJ):
        chain["adjacency"] = _adjacency(row)
    if pointer := lines.value(r"parent oce (\S+)"):
        chain["parent_oce"] = pointer
    if row := lines.take(rf"frame (.+) \(({INTERFACE_NAME})\)"):
        chain["frame_origin"] = row[1]
        chain["interface"] = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
    return chain


def _stacks(lines: Lines, entry: TunnelAdjacency) -> None:
    while row := lines.take(r"(\S+) Tunnel stack to (\S+) in (\S+) \((\S+)\)"):
        stack: TunnelStack = {"protocol": row[1]}
        if not is_placeholder(row[2]):
            stack["destination"] = row[2]
        if not is_placeholder(row[4]):
            stack["vrf_id"] = row[4]
        if tracking := lines.take(r"nh tracking ([^:]+)(?:: (\S+))?"):
            if not is_placeholder(tracking[1]):
                stack["nh_tracking"] = tracking[1]
            if tracking[2] and not is_placeholder(tracking[2]):
                stack["tracked_prefix"] = tracking[2]
        if adj := lines.take(_ADJ):
            stack["adjacency"] = _adjacency(adj)
        add(entry.setdefault("tunnel_stack", {}), row[3], stack, row[0])


def _counters(lines: Lines, entry: TunnelAdjacency) -> None:
    if row := lines.take(rf"({NUMBER}) packets, ({NUMBER}) bytes"):
        if row[1].isdecimal():
            entry["packets"] = int(row[1])
        if row[2].isdecimal():
            entry["bytes"] = int(row[2])
    if (epoch := lines.number(r"epoch (.+)")) is not None:
        entry["epoch"] = epoch
    if (epoch := lines.number(r"sourced in sev-epoch (.+)")) is not None:
        entry["sev_epoch"] = epoch


def _encapsulation(lines: Lines, entry: TunnelAdjacency) -> None:
    length = lines.number(r"Encap length (.+)")
    data = ""
    while chunk := lines.take(r"(?:[a-fA-F0-9]{2})+"):
        data += chunk[0]
    if length is not None:
        entry["encap_length_bytes"] = length
        if len(data) != length * 2:
            raise ValueError(
                f"Invalid adjacency encapsulation: {data} {lines.next_line}"
            )
    if data:
        entry["encapsulation"] = data
    if source := lines.value(r"(\S+)" if data else r"(\S+-ADJ)"):
        entry["source"] = source


def _fixup(lines: Lines, entry: TunnelAdjacency) -> None:
    if row := lines.take(r"Fixup (.+) \((\S+)\)"):
        if not is_placeholder(row[1]):
            entry["fixup"] = row[1]
        if not is_placeholder(row[2]):
            entry["fixup_flags"] = row[2]
    if kind := lines.value(r"(.+ tunnel)"):
        entry["tunnel_type"] = kind
    pointer = rf"({PLACEHOLDER}|[^/\s]+)"
    if row := lines.take(rf"HWIDB/IDB pointers {pointer}/{pointer}"):
        if not is_placeholder(row[1]):
            entry["hwidb_pointer"] = row[1]
        if not is_placeholder(row[2]):
            entry["idb_pointer"] = row[2]


def _forwarding(lines: Lines, entry: TunnelAdjacency) -> None:
    if (mtu := lines.number(r"L3 mtu (.+)")) is not None:
        entry["l3_mtu"] = mtu
    if state := lines.value(r"mtu update from interface (.+)"):
        entry["mtu_update_from_interface"] = state
    if flags := lines.value(r"Flags \((\S+)\)"):
        entry["flags"] = flags
    _fixup(lines, entry)
    if state := lines.value(r"IP redirect (.+)"):
        entry["ip_redirect"] = state
    if vector := lines.value(r"Switching vector: (.+)"):
        entry["switching_vector"] = vector
    if inference := lines.value(r"Next-hop (.+ inferred)"):
        entry["next_hop_inference"] = inference


def _details(body: list[str], entry: TunnelAdjacency) -> None:
    lines = Lines("\n".join(body))
    _counters(lines, entry)
    _encapsulation(lines, entry)
    if lines.take("Next chain element:"):
        entry["next_chain_element"] = _chain(lines)
    _forwarding(lines, entry)
    _stacks(lines, entry)
    if row := lines.take(rf"Platform adj-id: (\S+), (\S+), tun_qos_dpidx:({NUMBER})"):
        ids = [item for item in (row[1], row[2]) if not is_placeholder(item)]
        if ids:
            entry["platform_adj_ids"] = ids
        if row[3].isdecimal():
            entry["tun_qos_dpidx"] = int(row[3])
    if pointer := lines.value(r"Adjacency pointer (\S+)"):
        entry["adjacency_pointer"] = pointer
    if hop := lines.value(r"Next-hop (.+)"):
        entry["next_hop"] = hop
    lines.finish()


@register(
    OS.CISCO_IOSXE,
    r"show adjacency tunnel (?P<number>\d+) internal",
    doc_template="show adjacency tunnel <number> internal",
)
class ShowAdjacencyTunnelInternalParser(
    BaseParser[TunnelAdjacencyResult, "TunnelAdjacencyResultWithNulls"]
):
    """Parse internal tunnel adjacencies and their forwarding chains."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> TunnelAdjacencyResult:
        """Read each adjacency separately, preserving both outgoing adjacencies."""
        lines = cli_lines(output)
        if not lines or lines[0].split() != ["Protocol", "Interface", "Address"]:
            raise ValueError("Missing adjacency heading")
        adjacencies: dict[str, dict[str, TunnelAdjacency]] = {}
        for header, body in blocks(lines[1:], _HEADER):
            entry: TunnelAdjacency = {"protocol": header[1]}
            if header[4].isdecimal():
                entry["reference_count"] = int(header[4])
            interface = canonical_interface_name(header[2], os=OS.CISCO_IOSXE)
            add(adjacencies.setdefault(header[3], {}), interface, entry, header[0])
            _details(body, entry)
        if not adjacencies:
            raise ValueError("No tunnel adjacencies")
        return {"adjacencies": adjacencies}
