"""Read the NBMA peer and target blocks shared by DMVPN reports."""

import re
from collections.abc import Iterator
from typing import Annotated, NotRequired, TypedDict

from muninn.os import OS
from muninn.schema import Prefix, SchemaDoc
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines
from ._security import IP_ADDRESS, NUMBER, Lines, has_value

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


# Interface section header: "Interface: Tunnel100, IPv4 NHRP Details"
_INTERFACE_PATTERN = (
    r"Interface:\s*(?P<interface>\S+),\s*(?P<af>\S+)\s+NHRP\s+Details.*"
)

TUNNEL_TYPE = rf"Type:\s*(\S+), Total NBMA Peers \(v4/v6\): {NUMBER}"
_PEER = rf"(\d+)\.Peer NBMA Address: ({IP_ADDRESS})"
_NHRP_LINE = re.compile(
    r"Type:.*Total NBMA Peers|\S+\.Peer\b"
    r"|Tunnel IPv6 Address:|IPv6 Target Network:|# Ent:"
)


def summary_sections(output: str) -> Iterator[tuple[str, str, list[str]]]:
    """Skip the legend and separate families before reading any peer rows."""
    lines = cli_lines(output)
    start = next(
        (i for i, row in enumerate(lines) if re.fullmatch(_INTERFACE_PATTERN, row)),
        len(lines),
    )
    seen: set[tuple[str, str]] = set()
    for header, rows in blocks(lines[start:], _INTERFACE_PATTERN):
        name = canonical_interface_name(header["interface"], os=OS.CISCO_IOSXE)
        family = header["af"]
        if (name, family) in seen:
            raise ValueError(f"Duplicate DMVPN section: {header[0]}")
        seen.add((name, family))
        yield name, family, rows


def nhrp_lines(rows: list[str]) -> Lines:
    """Keep recognized labels in order even across unrelated messages."""
    return Lines.from_rows([row for row in rows if _NHRP_LINE.match(row)])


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


def ipv6_peers(lines: Lines) -> Iterator[tuple[str, Peer]]:
    """Collect all targets under each numbered heading."""
    while lines.rows:
        header = lines.expect(_PEER)
        peer = Peer(peer_number=int(header[1]), targets={})
        while True:
            prefix, target = _target(lines)
            add(peer["targets"], prefix, target, prefix)
            if not lines.next_line.startswith(
                ("Tunnel IPv6 Address:", "IPv6 Target Network:")
            ):
                break
        yield header[2], peer


def ipv6_tunnel(rows: list[str]) -> Tunnel:
    """Read one summary section with one numbered heading per NBMA peer."""
    lines = nhrp_lines(rows)
    info = lines.expect(TUNNEL_TYPE)
    tunnel = Tunnel(type=info[1], peers={})
    if info[2]:
        tunnel["total_nbma_peers"] = int(info[2])
    for nbma, peer in ipv6_peers(lines):
        add(tunnel["peers"], nbma, peer, nbma)
    if not tunnel["peers"] and tunnel.get("total_nbma_peers") != 0:
        raise ValueError(f"Missing peers: {info[0]}")
    return tunnel
