"""Parse IOS-XE show mpls mldp neighbors."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, LdpPeerId, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import LDP_ID, NUMBER, MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_mldp_neighbors import (
        ShowMplsMldpNeighborsResultWithNulls,
    )


class GracefulRestart(TypedDict):
    """LDP graceful restart state for one peer."""

    state: str
    reconnect_time_seconds: NotRequired[int]
    instance: NotRequired[str]


class Neighbor(TypedDict):
    """mLDP session, graceful restart, paths, and next hops.

    Each path maps an address and interface to the printed protocol.
    """

    uptime: NotRequired[str]
    state: str
    target_adj: NotRequired[str]
    session_handle: NotRequired[int]
    upstream_count: NotRequired[int]
    branch_count: NotRequired[int]
    ldp_gr: NotRequired[GracefulRestart]
    path_count: NotRequired[int]
    paths: NotRequired[dict[NeighborAddress, dict[InterfaceName, str]]]
    next_hop_count: NotRequired[int]
    next_hops: NotRequired[list[str]]


ShowMplsMldpNeighborsResult = dict[LdpPeerId, Neighbor]
_PEER = rf"MLDP peer ID\s*:\s*({LDP_ID}), uptime (\S+) (.+?),"
_PATH = rf"Path\(s\)\s*:\s*({IPV4_ADDRESS})\s+(\S+)\s+({INTERFACE_NAME})"


def _paths(lines: MplsLines, entry: Neighbor) -> None:
    if (count := lines.accept(rf"Path count\s*:\s*{NUMBER}")) and count[1]:
        entry["path_count"] = int(count[1])
        if not entry["path_count"]:
            entry["paths"] = {}
    while path := lines.accept(_PATH):
        interfaces = entry.setdefault("paths", {}).setdefault(path[1], {})
        name = canonical_interface_name(path[3], os=OS.CISCO_IOSXE)
        if name in interfaces:
            raise ValueError(f"Duplicate mLDP path: {path[0]}")
        interfaces[name] = path[2]
    if (hops := lines.accept(rf"Nhop count\s*:\s*{NUMBER}")) and hops[1]:
        entry["next_hop_count"] = int(hops[1])
    if addresses := lines.accept(
        rf"Nhop list\s*:\s*({IPV4_ADDRESS}(?:\s+{IPV4_ADDRESS})*)"
    ):
        entry["next_hops"] = addresses[1].split()
    elif entry.get("next_hop_count") == 0:
        entry["next_hops"] = []


def _neighbor(lines: MplsLines, uptime: str, state: str) -> Neighbor:
    entry = Neighbor(state=state)
    if has_value(uptime):
        entry["uptime"] = uptime
    if (target := lines.accept(r"Target Adj\s*:\s*(\S+)")) and has_value(target[1]):
        entry["target_adj"] = target[1]
    if (session := lines.accept(rf"Session hndl\s*:\s*{NUMBER}")) and session[1]:
        entry["session_handle"] = int(session[1])
    if (upstream := lines.accept(rf"Upstream count\s*:\s*{NUMBER}")) and upstream[1]:
        entry["upstream_count"] = int(upstream[1])
    if (branches := lines.accept(rf"Branch count\s*:\s*{NUMBER}")) and branches[1]:
        entry["branch_count"] = int(branches[1])
    if gr := lines.accept(r"LDP GR\s*:\s*(.+)"):
        entry["ldp_gr"] = _restart(lines, gr[1])
    _paths(lines, entry)
    return entry


def _restart(lines: MplsLines, state: str) -> GracefulRestart:
    restart = GracefulRestart(state=state)
    if (time := lines.accept(rf": Reconnect time: {NUMBER} Seconds")) and time[1]:
        restart["reconnect_time_seconds"] = int(time[1])
    if (instance := lines.accept(r": Instance: (\S+)")) and has_value(instance[1]):
        restart["instance"] = instance[1]
    return restart


@register(OS.CISCO_IOSXE, "show mpls mldp neighbors")
class ShowMplsMldpNeighborsParser(
    BaseParser[ShowMplsMldpNeighborsResult, "ShowMplsMldpNeighborsResultWithNulls"]
):
    """Parse mLDP peer state, paths, and next hops."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsMldpNeighborsResult:
        """Read mLDP peer state, paths, and next hops."""
        lines = MplsLines(output)
        result: ShowMplsMldpNeighborsResult = {}
        while lines.line:
            peer = lines.take(_PEER)
            if peer[1] in result:
                raise ValueError(f"Duplicate mLDP peer: {peer[0]}")
            result[peer[1]] = _neighbor(lines, peer[2], peer[3])
        if not result:
            raise ValueError("No mLDP peers")
        return result
