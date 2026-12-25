"""Parse IOS-XE show l2vpn atom preferred-path."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

from ._l2vpn import VcId, insert, interface, table
from ._mpls import NUMBER, PLACEHOLDER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_atom_preferred_path import (
        ShowL2vpnAtomPreferredPathResultWithNulls,
    )


class PreferredPath(TypedDict):
    """Tunnel and reported bandwidth for a VC."""

    tunnel_interface: str
    total_bandwidth: NotRequired[int]
    available_bandwidth: NotRequired[int]
    reserved_bandwidth: NotRequired[int]


class ShowL2vpnAtomPreferredPathResult(TypedDict):
    """Preferred paths by VC ID and peer ID."""

    virtual_circuits: dict[VcId, dict[NeighborAddress, PreferredPath]]


_HEADER = r"Tunnel interface\s+Bandwidth Tot/Avail/Resv\s+Peer ID\s+VC ID"
_ROW = re.compile(
    rf"({INTERFACE_NAME})\s+(?:(?:{NUMBER}/{NUMBER}/{NUMBER}|{PLACEHOLDER})\s+)?"
    rf"({IPV4_ADDRESS})\s+(\d+)"
)


@register(OS.CISCO_IOSXE, "show l2vpn atom preferred-path")
class ShowL2vpnAtomPreferredPathParser(
    BaseParser[
        ShowL2vpnAtomPreferredPathResult, "ShowL2vpnAtomPreferredPathResultWithNulls"
    ]
):
    """Parse show l2vpn atom preferred-path."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnAtomPreferredPathResult:
        """Read show l2vpn atom preferred-path output."""
        circuits: dict[str, dict[str, PreferredPath]] = {}
        for line, _ in table(output, _HEADER):
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid preferred path: {line}")
            tunnel, total, available, reserved, peer, vc_id = match.groups()
            path = PreferredPath(tunnel_interface=interface(tunnel))
            if total:
                path["total_bandwidth"] = int(total)
            if available:
                path["available_bandwidth"] = int(available)
            if reserved:
                path["reserved_bandwidth"] = int(reserved)
            insert(circuits.setdefault(vc_id, {}), peer, path, line)
        if not circuits:
            raise ValueError("No preferred paths")
        return ShowL2vpnAtomPreferredPathResult(virtual_circuits=circuits)
