"""Parse IOS-XE show clns is-neighbors detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, labeled_field, reported
from muninn.parsers.iosxe._isis import sections, table_rows
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    IsisInstance,
    LocalInterface,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_clns_is_neighbors_detail import (
        ShowClnsIsNeighborsDetailResultWithNulls,
    )


NeighborSystem = Annotated[str, SchemaDoc("Neighbor system ID or hostname.")]
AdjacencyType = Annotated[str, SchemaDoc("CLNS adjacency type.")]


class Adjacency(TypedDict, total=False):
    """CLNS adjacency and optional address and capability lines."""

    state: str
    priority: int | str
    circuit_id: str
    format: str
    area_addresses: list[str]
    ip_addresses: list[str]
    ipv6_addresses: list[str]
    uptime: str
    nsf_capable: bool
    topology: list[str]
    bfd_enabled: dict[AddressFamily, int]
    interface_name: str


class InterfaceEntry(TypedDict):
    """Adjacencies on this interface by type."""

    adjacencies: dict[AdjacencyType, Adjacency]


class Neighbor(TypedDict):
    """Local interfaces for one neighbor."""

    interfaces: dict[LocalInterface, InterfaceEntry]


class ShowClnsIsNeighborsDetailResult(TypedDict, total=False):
    """CLNS neighbors with and without a printed tag."""

    tags: dict[IsisInstance, dict[NeighborSystem, Neighbor]]
    neighbors: dict[NeighborSystem, Neighbor]


_HEADER = "System Id Interface State Type Priority Circuit Id Format"
# Treat the two words of a format like Phase V as a single column.
_ROW = re.compile(
    rf"(\S+)\s+({INTERFACE_NAME})\s+(\S+)\s+(\S+)\s+"
    r"(\d+\s*/\s*\d+|\S+)\s+((?!Phase\s|/)\S+)\s+(.+)"
)
_LISTS = {
    "Area Address(es)": "area_addresses",
    "IP Address(es)": "ip_addresses",
    "IPv6 Address(es)": "ipv6_addresses",
    "Topology": "topology",
}


def _detail(entry: dict, line: str) -> None:
    label, _, value = line.partition(":")
    value = value.strip()
    if line == "NSF capable":
        add(entry, "nsf_capable", True, line)
    elif match := re.fullmatch(r"BFD enabled: \(MTID:(\d+),\s*(\S+)\)", line):
        add(entry.setdefault("bfd_enabled", {}), match[2], int(match[1]), line)
    elif label in _LISTS and value:
        if reported(value):
            add(
                entry,
                _LISTS[label],
                [item for item in re.split(r"[,\s]+", value) if reported(item)],
                line,
            )
    elif label == "Interface name" and value:
        if reported(value):
            add(
                entry,
                "interface_name",
                canonical_interface_name(value, os=OS.CISCO_IOSXE),
                line,
            )
    else:
        labeled_field(entry, line, {"Uptime": "uptime"}, set())


def _neighbors(lines: list[str]) -> dict[str, Neighbor]:
    if not lines or " ".join(lines[0].split()) != _HEADER:
        raise ValueError(f"Invalid CLNS heading: {lines[:1]}")
    neighbors: dict = {}
    if len(lines) == 1:
        return neighbors
    columns = [
        lines[0].index(key)
        for key in (
            "System",
            "Interface",
            "State",
            "Type",
            "Priority",
            "Circuit",
            "Format",
        )
    ]
    for row, body in sections(table_rows(lines[1:], _ROW, columns), _ROW):
        if not reported(row[4]):
            raise ValueError(f"Missing CLNS type: {row[0]}")
        entry: dict = {}
        for key, value in (
            ("state", row[3]),
            ("circuit_id", row[6]),
            ("format", row[7]),
        ):
            if reported(value):
                entry[key] = value
        if reported(row[5]):
            priority = re.sub(r"\s+", "", row[5])
            entry["priority"] = int(priority) if priority.isdecimal() else priority
        for line in body:
            _detail(entry, line)
        interface = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
        interfaces = neighbors.setdefault(row[1], {"interfaces": {}})["interfaces"]
        types = interfaces.setdefault(interface, {"adjacencies": {}})["adjacencies"]
        add(types, row[4], entry, row[0])
    return neighbors


@register(OS.CISCO_IOSXE, "show clns is-neighbors detail")
class ShowClnsIsNeighborsDetailParser(
    BaseParser[
        ShowClnsIsNeighborsDetailResult, "ShowClnsIsNeighborsDetailResultWithNulls"
    ]
):
    """Parse show clns is-neighbors detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowClnsIsNeighborsDetailResult:
        """Read the reported clns is-neighbors detail data."""
        lines = cli_lines(output)
        if lines and not lines[0].startswith("Tag "):
            return ShowClnsIsNeighborsDetailResult(neighbors=_neighbors(lines))
        tags: dict[str, dict[str, Neighbor]] = {}
        for header, body in blocks(lines, r"Tag (\S+):"):
            add(tags, header[1], _neighbors(body), header[0])
        if not tags:
            raise ValueError("Missing CLNS neighbors")
        return ShowClnsIsNeighborsDetailResult(tags=tags)
