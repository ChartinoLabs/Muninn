"""Parse NX-OS 'show ip arp detail' for a named context."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._tables import blocks, insert, lines, present, wrapped
from .show_ip_arp_detail_vrf_all import ArpAddress

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_arp_detail import ShowIpArpDetailResultWithNulls


class ArpDetailEntry(TypedDict, total=False):
    """Details for a single ARP entry."""

    physical_interface: str
    age: str
    mac_address: str
    state: str
    flags: str


class ArpTable(TypedDict):
    """ARP entries with and without a reported interface."""

    total_entries: int
    interfaces: dict[InterfaceName, dict[ArpAddress, ArpDetailEntry]]
    unassigned: NotRequired[dict[ArpAddress, ArpDetailEntry]]


class ShowIpArpDetailResult(TypedDict):
    """ARP tables keyed by the printed context."""

    vrfs: dict[VrfName, ArpTable]


_COLUMNS = {
    "Address Age MAC Address Interface Physical Interface": (0, 15, 25, 41, 58, 75)
}
_ROW = (
    rf"({IPV4_ADDRESS}) (\d+:\d+:\d+|\d+\.\d+|--?|N/A|never) "
    rf"(\S+) ({INTERFACE_NAME}|--?|N/A)"
    rf"(?: ({INTERFACE_NAME}|--?|N/A))?(?: ([*+#]+|--?))?"
)


def _entry(match: re.Match[str]) -> ArpDetailEntry:
    entry = ArpDetailEntry()
    if present(match[2]):
        entry["age"] = match[2]
    if re.fullmatch(MAC_ADDRESS, match[3]):
        entry["mac_address"] = match[3].lower()
    elif present(match[3]):
        entry["state"] = match[3]
    if present(match[5]):
        entry["physical_interface"] = canonical_interface_name(
            match[5], os=OS.CISCO_NXOS
        )
    if present(match[6]):
        entry["flags"] = match[6]
    return entry


def _table(rows: list[str]) -> ArpTable:
    if not rows or not (m := re.fullmatch(r"Total number of entries: (\d+)", rows[0])):
        raise ValueError(f"Expected ARP total: {rows[:1]}")
    if len(rows) < 2 or rows[1] not in _COLUMNS:
        raise ValueError(f"Invalid ARP columns: {rows[1:2]}")
    table = ArpTable(total_entries=int(m[1]), interfaces={})
    for line in wrapped(rows[2:], _ROW):
        if not (match := re.fullmatch(_ROW, line)):
            raise ValueError(f"Invalid ARP entry: {line}")
        if present(match[4]):
            interface = canonical_interface_name(match[4], os=OS.CISCO_NXOS)
            addresses = table["interfaces"].setdefault(interface, {})
        else:
            addresses = table.setdefault("unassigned", {})
        insert(addresses, match[1], _entry(match))
    return table


@register(
    OS.CISCO_NXOS,
    r"show ip arp detail(?: vrf (?P<vrf>(?!all$)[^\s|]+))?",
    doc_template="show ip arp detail [vrf <vrf>]",
)
class ShowIpArpDetailParser(
    BaseParser[ShowIpArpDetailResult, "ShowIpArpDetailResultWithNulls"]
):
    """Parse the context form, leaving the released VRF-all schema intact."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIpArpDetailResult:
        """Parse the CLI output."""
        vrfs: dict[str, ArpTable] = {}
        rows = (
            line
            for line in lines(output, _COLUMNS)
            if not re.fullmatch(r"(?:Flags: )?[*+#] - Adjacencies .+", line)
        )
        for header, body in blocks(rows, r"IP ARP Table for context (\S+)"):
            insert(vrfs, header[1], _table(body))
        return {"vrfs": vrfs}
