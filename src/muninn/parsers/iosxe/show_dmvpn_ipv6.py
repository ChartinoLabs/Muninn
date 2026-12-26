"""Parse IOS-XE show dmvpn ipv6 output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines
from ._security import IP_ADDRESS, NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dmvpn_ipv6 import ShowDmvpnIpv6ResultWithNulls


NbmaAddress = Annotated[str, SchemaDoc("Peer NBMA address.")]


class Target(TypedDict):
    """Tunnel and cache information for one IPv6 target."""

    peer_tunnel_address: NotRequired[str]
    entry_count: NotRequired[int]
    state: NotRequired[str]
    uptime: NotRequired[str]
    attribute: NotRequired[str]


class Peer(TypedDict):
    """Numbered peer and its target networks."""

    peer_number: int
    targets: dict[Prefix, Target]


class Tunnel(TypedDict):
    """NBMA peers on the tunnel."""

    type: str
    total_nbma_peers: NotRequired[int]
    peers: dict[NbmaAddress, Peer]


class ShowDmvpnIpv6Result(TypedDict):
    """Tunnel peers by interface and NHRP address family."""

    interfaces: dict[InterfaceName, dict[AddressFamily, Tunnel]]


def _target(lines: Lines) -> tuple[str, Target]:
    address = lines.value(r"Tunnel IPv6 Address:\s*(\S+)")
    network = lines.expect(r"IPv6 Target Network:\s*(\S+/\d+)")
    row = lines.expect(
        rf"# Ent: {NUMBER}, Status: (.*?), UpDn Time: (.*?), Cache Attrib:\s*(.*)"
    )
    entry = Target()
    if row[1]:
        entry["entry_count"] = int(row[1])
    if address:
        entry["peer_tunnel_address"] = address
    if has_value(row[2]):
        entry["state"] = row[2]
    if has_value(row[3]):
        entry["uptime"] = row[3]
    if has_value(row[4]):
        entry["attribute"] = row[4]
    return network[1], entry


def _tunnel(rows: list[str]) -> Tunnel:
    lines = Lines("\n".join(rows))
    info = lines.expect(rf"Type:\s*(\S+), Total NBMA Peers \(v4/v6\): {NUMBER}")
    tunnel = Tunnel(type=info[1], peers={})
    if info[2]:
        tunnel["total_nbma_peers"] = int(info[2])
    while lines.rows:
        header = lines.expect(rf"(\d+)\.Peer NBMA Address: ({IP_ADDRESS})")
        peer = Peer(peer_number=int(header[1]), targets={})
        add(tunnel["peers"], header[2], peer, header[0])
        while True:
            prefix, target = _target(lines)
            add(peer["targets"], prefix, target, prefix)
            if not lines.next_line.startswith(
                ("Tunnel IPv6 Address:", "IPv6 Target Network:")
            ):
                break
    if not tunnel["peers"] and tunnel.get("total_nbma_peers") != 0:
        raise ValueError(f"Missing peers: {info[0]}")
    return tunnel


@register(
    OS.CISCO_IOSXE,
    rf"show dmvpn ipv6 interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show dmvpn ipv6 interface <interface>",
)
@register(OS.CISCO_IOSXE, "show dmvpn ipv6")
class ShowDmvpnIpv6Parser(
    BaseParser[ShowDmvpnIpv6Result, "ShowDmvpnIpv6ResultWithNulls"]
):
    """Parse IPv6 DMVPN peer blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowDmvpnIpv6Result:
        """Parse show dmvpn ipv6 output."""
        lines = cli_lines(output)
        if lines and lines[0].startswith("Legend:"):
            while lines and not re.fullmatch("=+", lines[0]):
                if not re.search(r" (?:-|-->) ", lines[0]):
                    raise ValueError(f"Invalid DMVPN legend: {lines[0]}")
                lines.pop(0)
            if not lines:
                raise ValueError("Unterminated DMVPN legend")
            lines.pop(0)
        result = ShowDmvpnIpv6Result(interfaces={})
        for header, rows in blocks(
            lines, rf"Interface: ({INTERFACE_NAME}), (\S+) NHRP Details"
        ):
            interface = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            add(
                result["interfaces"].setdefault(interface, {}),
                header[2],
                _tunnel(rows),
                header[0],
            )
        if not result["interfaces"]:
            raise ValueError("Missing DMVPN interfaces")
        return result
