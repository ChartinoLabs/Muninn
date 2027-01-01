"""Parser for 'show dmvpn' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._columns import NUMBER
from ._dmvpn import Tunnel, ipv6_tunnel, summary_sections
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dmvpn import ShowDmvpnResultWithNulls

PeerTunnelAddress = Annotated[str, SchemaDoc("Peer's tunnel IP address.")]


class DmvpnPeerEntry(TypedDict):
    """Schema for a single DMVPN NHRP peer entry."""

    peer_nbma_address: NotRequired[str]
    peer_tunnel_address: str
    state: str
    uptime: str
    attribute: str
    entry_count: NotRequired[int]


class DmvpnInterfaceEntry(TypedDict):
    """Schema for a DMVPN tunnel interface."""

    type: NotRequired[str]
    nhrp_peer_count: NotRequired[int]
    peers: NotRequired[dict[PeerTunnelAddress, list[DmvpnPeerEntry]]]
    address_family: NotRequired[str]
    IPv6: NotRequired[Tunnel]


class ShowDmvpnResult(TypedDict):
    """Schema for 'show dmvpn' parsed output."""

    interfaces: dict[InterfaceName, DmvpnInterfaceEntry]


# Type line: "Type:Spoke, NHRP Peers:2,"
_TYPE_PATTERN = re.compile(
    rf"^Type:\s*(?P<type>\S+),\s*NHRP\s+Peers:\s*(?P<peer_count>{NUMBER})(?=,|\s|$)"
)

# A continuation omits the entry count and NBMA address.
_PEER_ROW_PATTERN = re.compile(
    rf"^(?:(?P<ent>{NUMBER})\s+(?P<nbma>\S+)\s+)?"
    rf"(?P<tunnel>{IPV4_ADDRESS})\s+"
    r"(?P<state>\S+)\s+(?P<uptime>\S+)\s+(?P<attrb>\S+)$"
)

# NBMA-only line (long address like IPv6 that wraps to next line)
_NBMA_ONLY_PATTERN = re.compile(rf"^(?P<ent>{NUMBER})\s+(?P<nbma>{IP_ADDRESS})$")


@register(OS.CISCO_IOSXE, "show dmvpn")
@register(OS.CISCO_IOS, "show dmvpn")
class ShowDmvpnParser(BaseParser[ShowDmvpnResult, "ShowDmvpnResultWithNulls"]):
    """Parser for 'show dmvpn' command.

    Example output:
        Interface: Tunnel100, IPv4 NHRP Details
        Type:Spoke, NHRP Peers:2,

         # Ent  Peer NBMA Addr Peer Tunnel Add State  UpDn Tm Attrb
         ----- --------------- --------------- ----- -------- -----
             1 10.200.0.3           10.253.0.1    UP 03:19:46     S
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowDmvpnResult:
        """Parse 'show dmvpn' output.

        Args:
            output: Raw CLI output from 'show dmvpn' command.

        Returns:
            Parsed DMVPN data keyed by tunnel interface.

        Raises:
            ValueError: If no DMVPN interfaces found in output.
        """
        interfaces: dict[str, DmvpnInterfaceEntry] = {}
        for name, family, rows in summary_sections(output):
            previous = name in interfaces
            entry = interfaces.setdefault(name, DmvpnInterfaceEntry())
            if family == "IPv6":
                entry["IPv6"] = ipv6_tunnel(rows)
                entry["address_family"] = "IPv4" if previous else "IPv6"
            else:
                _parse_peer_table(rows, entry)
                if "IPv6" in entry or family != "IPv4":
                    entry["address_family"] = family

        if not interfaces:
            msg = "No DMVPN interfaces found in output"
            raise ValueError(msg)

        return ShowDmvpnResult(interfaces=interfaces)


def _parse_peer_table(rows: list[str], entry: DmvpnInterfaceEntry) -> None:
    """Read IPv4 rows, retaining the NBMA address across wrapped tunnel lines."""
    peers: dict[str, list[DmvpnPeerEntry]] = {}
    nbma = None
    count = None
    for line in rows:
        if info := _TYPE_PATTERN.match(line):
            if "type" in entry:
                raise ValueError(f"Duplicate DMVPN type: {line}")
            entry["type"] = info["type"]
            if info["peer_count"].isdecimal():
                entry["nhrp_peer_count"] = int(info["peer_count"])
        elif wrapped := _NBMA_ONLY_PATTERN.match(line):
            nbma = wrapped["nbma"]
            count = int(wrapped["ent"]) if wrapped["ent"].isdecimal() else None
        elif match := _PEER_ROW_PATTERN.match(line):
            if match["ent"]:
                nbma = match["nbma"]
                count = int(match["ent"]) if match["ent"].isdecimal() else None
            _add_peer(peers, match, nbma, count)
        elif _INVALID_ROW.match(line):
            raise ValueError(f"Invalid DMVPN peer row: {line}")
    if peers or entry.get("nhrp_peer_count") == 0:
        entry["peers"] = peers


# Restrict errors to recognizable rows. Short messages can also start with
# an address or a number, and the released schema requires all three tail cells.
_INVALID_ROW = re.compile(
    rf"(?:\S+\s+{IP_ADDRESS}\s+{IPV4_ADDRESS}|\d+\s+{IP_ADDRESS}\s+\S+"
    rf"|{IPV4_ADDRESS})(?:\s+\S+){{3}}|Type:.*NHRP Peers:"
)


def _add_peer(
    peers: dict[str, list[DmvpnPeerEntry]],
    match: re.Match[str],
    nbma: str | None,
    count: int | None,
) -> None:
    """Store a full or continued peer row under its tunnel address."""
    tunnel = match["tunnel"]
    peer = DmvpnPeerEntry(
        peer_tunnel_address=tunnel,
        state=match["state"],
        uptime=match["uptime"],
        attribute=match["attrb"],
    )
    if nbma is not None:
        peer["peer_nbma_address"] = nbma
    if count is not None:
        peer["entry_count"] = count
    peers.setdefault(tunnel, []).append(peer)
