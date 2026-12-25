"""Parse NX-OS 'show ip adjacency' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._tables import NUMBER, blocks, insert, lines, present, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_adjacency import ShowIpAdjacencyResultWithNulls


class Adjacency(TypedDict):
    """One IP adjacency."""

    mac_address: NotRequired[str]
    preference: NotRequired[int]
    source: NotRequired[str]
    flags: NotRequired[str]


class AdjacencyTable(TypedDict):
    """IP adjacencies in one VRF."""

    total_entries: int
    adjacencies: dict[NeighborAddress, dict[InterfaceName, Adjacency]]


class ShowIpAdjacencyResult(TypedDict):
    """IPv4 adjacencies grouped by VRF."""

    vrfs: dict[VrfName, AdjacencyTable]


_COLUMNS = {"Address MAC Address Pref Source Interface": (0, 16, 32, 37, 48, 65)}


def _table(rows: list[str]) -> AdjacencyTable:
    total = rows.pop(0) if rows else ""
    if not (match := re.fullmatch(r"Total number of entries: (\d+)", total)):
        raise ValueError(f"Expected adjacency count: {total}")
    table = AdjacencyTable(total_entries=int(match[1]), adjacencies={})
    pattern = rf"({IPV4_ADDRESS}) (\S+) ({NUMBER}) (\S+) ({INTERFACE_NAME})(?: (\S+))?"
    for row in wrapped(rows, pattern):
        if row in _COLUMNS:
            continue
        if not (m := re.fullmatch(pattern, row)):
            raise ValueError(f"Invalid adjacency: {row}")
        entry = Adjacency()
        if present(m[4]):
            entry["source"] = m[4]
        if present(m[3]):
            entry["preference"] = int(m[3])
        if present(m[2]):
            entry["mac_address"] = m[2]
        if present(m[6]):
            entry["flags"] = m[6]
        interface = canonical_interface_name(m[5], os=OS.CISCO_NXOS)
        insert(table["adjacencies"].setdefault(m[1], {}), interface, entry)
    return table


@register(OS.CISCO_NXOS, "show ip adjacency")
class ShowIpAdjacencyParser(
    BaseParser[ShowIpAdjacencyResult, "ShowIpAdjacencyResultWithNulls"]
):
    """Parse show ip adjacency on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpAdjacencyResult:
        """Parse the CLI output."""
        vrfs: dict[str, AdjacencyTable] = {}
        rows = (
            line
            for line in lines(output, _COLUMNS)
            if line
            not in {
                "Flags: # - Adjacencies Throttled for Glean",
                "G - Adjacencies of vPC peer with G/W bit",
            }
        )
        for header, body in blocks(rows, r"IP Adjacency Table for VRF (\S+)"):
            insert(vrfs, header[1], _table(body))
        return {"vrfs": vrfs}
