"""Parse Brocade NetIron 'show mpls vll detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.brocade_netiron._netiron_fields import (
    blocks,
    fields,
    insert,
    lines,
    port,
)
from muninn.parsers.brocade_netiron._vll import Endpoint, VllName, endpoint
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_mpls_vll_detail import (
        ShowMplsVllDetailResultWithNulls,
    )


class Peer(TypedDict, total=False):
    """Peer state, pseudowire parameters, and tunnel."""

    state: str
    remote_vc_type: str
    remote_vc_mtu: int
    local_label: int
    remote_label: int
    local_group_id: int
    remote_group_id: int
    tunnel_lsp: str
    tunnel_interface: str
    mct_status_tlv: str
    lsps_assigned: str


class Vll(TypedDict):
    """Virtual circuit and optional remote peers."""

    vc_id: int
    vll_index: int
    endpoint: NotRequired[Endpoint]
    endpoint_state: NotRequired[str]
    mct_state: NotRequired[str]
    ifl_id: NotRequired[int]
    local_vc_type: NotRequired[str]
    local_vc_mtu: NotRequired[int]
    extended_counters: NotRequired[str]
    counter: NotRequired[str]
    peers: NotRequired[dict[NeighborAddress, Peer]]


class ShowMplsVllDetailResult(TypedDict):
    """Virtual leased lines by name."""

    vlls: dict[VllName, Vll]


_LOCAL = {
    r"End-point\s*:\s*(.+)": ("endpoint",),
    r"End-Point state\s*:\s*(.+)": ("endpoint_state",),
    r"MCT state\s*:\s*(.+)": ("mct_state",),
    r"IFL-ID\s*:\s*(\S+)": ("ifl_id",),
    r"Local VC type\s*:\s*(.+)": ("local_vc_type",),
    r"Local VC MTU\s*:\s*(\S+)": ("local_vc_mtu",),
    r"COS\s*:\s*(\S+)": ("cos",),
    r"Extended Counters\s*:\s*(.+)": ("extended_counters",),
    r"Counter\s*:\s*(.+)": ("counter",),
}
_PEER = {
    r"State\s*:\s*(.+)": ("state",),
    r"Remote VC type\s*:\s*(\S+)\s+Remote VC MTU\s*:\s*(\S+)": (
        "remote_vc_type",
        "remote_vc_mtu",
    ),
    r"Local label\s*:\s*(\S+)\s+Remote label\s*:\s*(\S+)": (
        "local_label",
        "remote_label",
    ),
    r"Local group-id\s*:\s*(\S+)\s+Remote group-id\s*:\s*(\S+)": (
        "local_group_id",
        "remote_group_id",
    ),
    r"Tunnel LSP\s*:\s*(\S+)(?:\s+\((\S+)\))?": ("tunnel_lsp", "tunnel_interface"),
    r"MCT Status TLV\s*:\s*(.+)": ("mct_status_tlv",),
    r"LSPs assigned\s*:\s*(.+)": ("lsps_assigned",),
}


def _peers(rows: list[str]) -> dict[str, Peer]:
    peers: dict[str, Peer] = {}
    numbers = (
        "remote_vc_mtu",
        "local_label",
        "remote_label",
        "local_group_id",
        "remote_group_id",
    )
    for label, data in blocks(rows, rf"Vll-Peer\s*:\s*({IPV4_ADDRESS})"):
        peer = cast(Peer, fields(data, _PEER, numbers=numbers))
        if "tunnel_interface" in peer:
            peer["tunnel_interface"] = port(peer["tunnel_interface"])
        insert(peers, label[1], peer, label[0])
    return peers


def _vll(header: re.Match[str], rows: list[str]) -> Vll:
    entry = Vll(vc_id=int(header[2]), vll_index=int(header[3]))
    start = next(
        (i for i, row in enumerate(rows) if row.startswith("Vll-Peer")), len(rows)
    )
    data = fields(rows[:start], _LOCAL, numbers=("ifl_id", "local_vc_mtu", "cos"))
    if attachment := data.pop("endpoint", None):
        entry["endpoint"] = endpoint(str(attachment))
        if "cos" in data:
            entry["endpoint"]["cos"] = int(data.pop("cos"))
    if "cos" in data:
        raise ValueError(f"COS without endpoint: {rows}")
    cast(dict, entry).update(data)
    if start < len(rows):
        entry["peers"] = _peers(rows[start:])
    return entry


@register(OS.BROCADE_NETIRON, "show mpls vll detail")
class ShowMplsVllDetailParser(
    BaseParser[ShowMplsVllDetailResult, "ShowMplsVllDetailResultWithNulls"]
):
    """Parse 'show mpls vll detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowMplsVllDetailResult:
        """Parse the output of 'show mpls vll detail'."""
        vlls: dict[str, Vll] = {}
        for header, rows in blocks(
            lines(output, cls.command), r"VLL (.+), VC-ID (\d+), VLL-INDEX (\d+)"
        ):
            insert(vlls, header[1], _vll(header, rows), header[0])
        return {"vlls": vlls}
