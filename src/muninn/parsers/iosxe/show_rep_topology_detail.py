"""Parse IOS-XE 'show rep topology detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._timing import Fields, add, blocks, interface, lines, present, read_field
from .show_rep_topology import BridgeName, SegmentId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_rep_topology_detail import (
        ShowRepTopologyDetailResultWithNulls,
    )


class RepPortDetail(TypedDict):
    """Port properties and neighbor positions from both ends of a segment."""

    edge: NotRequired[str]
    role: NotRequired[str]
    vlan_status: NotRequired[str]
    bridge_mac: NotRequired[str]
    port_number: NotRequired[str]
    port_priority: NotRequired[str]
    effective_port_priority: NotRequired[str]
    neighbor_number: NotRequired[int]
    reverse_neighbor_number: NotRequired[int]


class ShowRepTopologyDetailResult(TypedDict):
    """Detailed REP topology by segment, bridge, and port name."""

    segments: dict[SegmentId, dict[BridgeName, dict[InterfaceName, RepPortDetail]]]


_FIELDS: Fields = {
    "Bridge MAC": ("bridge_mac", str),
    "Port Number": ("port_number", str),
    "Port Priority": ("port_priority", str),
    "Effective Port Priority": ("effective_port_priority", str),
}


def _port(edge: str, rows: list[str]) -> RepPortDetail:
    entry: dict[str, object] = {}
    if present(edge):
        entry["edge"] = edge
    for line in rows:
        if match := re.fullmatch(r"(.+) Port,\s*(.+)", line):
            if present(match[1]):
                add(entry, "role", match[1], line)
            if present(match[2]):
                add(entry, "vlan_status", match[2], line)
        elif match := re.fullmatch(r"Neighbor Number:\s*(.+?)\s*/\s*\[(.+)\]", line):
            for key, number in zip(
                ("neighbor_number", "reverse_neighbor_number"),
                match.groups(),
                strict=True,
            ):
                if present(number):
                    try:
                        add(entry, key, int(number), line)
                    except ValueError as exc:
                        raise ValueError(f"Invalid neighbor number: {line}") from exc
        else:
            read_field(entry, _FIELDS, line)
    return cast(RepPortDetail, entry)


def _ports(rows: list[str]) -> dict[str, dict[str, RepPortDetail]]:
    bridges: dict[str, dict[str, RepPortDetail]] = {}
    for header, body in blocks(rows, rf"([^,]+),\s*({INTERFACE_NAME})\s+\((.+)\)"):
        ports = bridges.setdefault(header[1], {})
        add(ports, interface(header[2]), _port(header[3], body), header[0])
    if not bridges:
        raise ValueError("Missing REP port details")
    return bridges


@register(OS.CISCO_IOSXE, "show rep topology detail")
class ShowRepTopologyDetailParser(
    BaseParser[ShowRepTopologyDetailResult, "ShowRepTopologyDetailResultWithNulls"]
):
    """Parse show rep topology detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRepTopologyDetailResult:
        """Read the reported rep topology detail data."""
        result = ShowRepTopologyDetailResult(segments={})
        for header, rows in blocks(lines(output, cls.command), r"REP Segment (\d+)"):
            add(result["segments"], header[1], _ports(rows), header[0])
        if not result["segments"]:
            raise ValueError("Missing REP segments")
        return result
