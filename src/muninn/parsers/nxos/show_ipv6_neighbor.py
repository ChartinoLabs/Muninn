"""Parse 'show ipv6 neighbor' on NX-OS."""

import re
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import COUNT, aligned
from muninn.parsers.nxos._routing import (
    blocks,
    insert,
    interface_name,
    lines_of,
    present,
    row_fields,
)
from muninn.parsers.nxos._tables import wrapped
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_neighbor import ShowIpv6NeighborResultWithNulls


class Adjacency(TypedDict, total=False):
    """Neighbor attributes on a local interface."""

    age: str
    mac_address: str
    pref: int
    source: str


class AdjacencyTable(TypedDict):
    """IPv6 neighbors by address and local interface."""

    total_entries: NotRequired[int]
    neighbors: dict[NeighborAddress, dict[InterfaceName, Adjacency]]


class ShowIpv6NeighborResult(TypedDict):
    """IPv6 adjacency tables by VRF."""

    vrfs: dict[VrfName, AdjacencyTable]


_HEADER = re.compile(r"IPv6 Adjacency Table for VRF (\S+)")
_ROW = re.compile(
    r"(\S+)\s+(?P<age>\S+)\s+(?P<mac_address>\S+)\s+"
    rf"(?P<pref>{COUNT})\s+(?P<source>\S+)\s+({INTERFACE_NAME})"
)


def _adjacencies(rows: list[str]) -> AdjacencyTable:
    table: AdjacencyTable = {"neighbors": {}}
    if not rows or not (
        count := re.fullmatch(rf"Total number of entries: ({COUNT})", rows[0])
    ):
        raise ValueError(f"Expected adjacency count: {rows[:1]}")
    if present(count[1]):
        table["total_entries"] = int(count[1])
    if (
        len(rows) < 2
        or " ".join(rows[1].split()) != "Address Age MAC Address Pref Source Interface"
    ):
        raise ValueError(f"Expected adjacency columns: {rows[1:2]}")
    columns = ("Address", "Age", "MAC", "Pref", "Source", "Interface")
    starts = tuple(rows[1].index(name) for name in columns)
    for line in wrapped(rows[2:], _ROW.pattern):
        end = starts[1]
        if len(line.split()) == 5 and re.match(
            r"\S\d{2}:\d{2}:\d{2}\s", line[end - 1 :]
        ):
            line = line[:end] + " " + line[end:]
        if not (match := _ROW.fullmatch(aligned(line, starts, r"(?i:not set)|\S+"))):
            raise ValueError(f"Invalid IPv6 adjacency: {line}")
        try:
            IPv6Address(match[1])
        except ValueError as exc:
            raise ValueError(f"Invalid IPv6 address: {line}") from exc
        ports = table["neighbors"].setdefault(match[1], {})
        insert(
            ports,
            interface_name(match[6]),
            cast(Adjacency, row_fields(match, pref=int)),
            line,
        )
    return table


@register(OS.CISCO_NXOS, "show ipv6 neighbor")
class ShowIpv6NeighborParser(
    BaseParser[ShowIpv6NeighborResult, "ShowIpv6NeighborResultWithNulls"]
):
    """Parse 'show ipv6 neighbor' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6NeighborResult:
        """Parse 'show ipv6 neighbor' output."""
        rows = lines_of(output)
        if rows and rows[0].startswith("Flags:"):
            while rows and re.fullmatch(r"(?:Flags: )?\S+ - .+", rows[0]):
                rows.pop(0)
        vrfs: dict[str, AdjacencyTable] = {}
        for header, lines in blocks(rows, _HEADER):
            insert(vrfs, header[1], _adjacencies(lines), header[0])
        return {"vrfs": vrfs}
