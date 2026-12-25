"""Parse 'show clns neighbors detail' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    TAG,
    SystemId,
    check_key,
    fields,
    interface,
    lines,
    reported,
    sections,
    table_rows,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import IsisInstance, LocalInterface, SchemaDoc
from muninn.tags import ParserTag

AdjacencyType = Annotated[str, SchemaDoc("CLNS adjacency type.")]

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_clns_neighbors_detail import (
        ShowClnsNeighborsDetailResultWithNulls,
    )


class ClnsAdjacency(TypedDict):
    """Neighbor state and optional address and capability lines."""

    state: NotRequired[str]
    protocol: NotRequired[str]
    snpa: NotRequired[str]
    holdtime: NotRequired[str | int]
    area_addresses: NotRequired[list[str]]
    ip_addresses: NotRequired[list[str]]
    ipv6_addresses: NotRequired[list[str]]
    uptime: NotRequired[str]
    nsf_capable: NotRequired[bool]
    topologies: NotRequired[list[str]]
    interface_name: NotRequired[str]
    bfd_enabled: NotRequired[bool]
    bfd_mtid: NotRequired[int]
    bfd_address_family: NotRequired[str]


class Neighbor(TypedDict):
    """Adjacencies by interface and adjacency type."""

    interfaces: dict[LocalInterface, dict[AdjacencyType, ClnsAdjacency]]


class ShowClnsNeighborsDetailResult(TypedDict):
    """CLNS neighbors in each IS-IS instance."""

    tags: dict[IsisInstance, dict[SystemId, Neighbor]]


_HEADER = "System Id Interface SNPA State Holdtime Type Protocol"
_NEIGHBOR = re.compile(
    rf"(\S+)\s+({INTERFACE_NAME})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
)
_LISTS = {
    "Area Address(es)": "area_addresses",
    "IP Address(es)": "ip_addresses",
    "IPv6 Address(es)": "ipv6_addresses",
    "Topology": "topologies",
}


def _detail(entry: ClnsAdjacency, row: str) -> None:
    label, _, value = row.partition(": ")
    value = value.strip()
    if label in _LISTS and value:
        if not reported(value):
            return
        items = [item for item in re.split(r"[,\s]+", value) if reported(item)]
        if items:
            fields(entry, row, **{_LISTS[label]: items})
    elif label == "Interface name" and value:
        if reported(value):
            fields(entry, row, interface_name=interface(value))
    elif label == "Uptime" and value:
        fields(entry, row, uptime=value)
    elif row == "NSF capable":
        fields(entry, row, nsf_capable=True)
    elif match := re.fullmatch(r"BFD enabled: \(MTID:(\d+), (\S+)\)", row):
        fields(
            entry,
            row,
            bfd_enabled=True,
            bfd_mtid=int(match[1]),
            bfd_address_family=match[2],
        )
    else:
        raise ValueError(f"Invalid CLNS detail: {row}")


def _neighbors(rows: list[str]) -> dict[str, Neighbor]:
    if not rows or " ".join(rows[0].split()) != _HEADER:
        raise ValueError(f"Missing CLNS header before {rows[:1]}")
    neighbors: dict[str, Neighbor] = {}
    if len(rows) == 1:
        return neighbors
    columns = [
        rows[0].index(label)
        for label in (
            "System",
            "Interface",
            "SNPA",
            "State",
            "Holdtime",
            "Type",
            "Protocol",
        )
    ]
    for header, details in sections(
        table_rows(rows[1:], _NEIGHBOR, columns), _NEIGHBOR
    ):
        system, name, snpa, state, holdtime, kind, protocol = header.groups()
        if not reported(kind):
            raise ValueError(f"Missing adjacency type: {header[0]}")
        neighbor = neighbors.setdefault(system, {"interfaces": {}})
        entries = neighbor["interfaces"].setdefault(interface(name), {})
        check_key(entries, kind, header[0])
        entry = ClnsAdjacency()
        fields(
            entry,
            header[0],
            state=state,
            protocol=protocol,
            snpa=snpa,
            holdtime=int(holdtime) if holdtime.isdecimal() else holdtime,
        )
        for row in details:
            _detail(entry, row)
        entries[kind] = entry
    return neighbors


@register(OS.CISCO_IOSXE, "show clns neighbors detail")
class ShowClnsNeighborsDetailParser(
    BaseParser[ShowClnsNeighborsDetailResult, "ShowClnsNeighborsDetailResultWithNulls"]
):
    """Parser for 'show clns neighbors detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowClnsNeighborsDetailResult:
        """Parse show clns neighbors detail output."""
        tags: dict[str, dict[str, Neighbor]] = {}
        for header, rows in sections(lines(output), TAG):
            check_key(tags, header[1], header[0])
            tags[header[1]] = _neighbors(rows)
        return {"tags": tags}
