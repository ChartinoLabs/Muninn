"""Parse Brocade NetIron 'show metro' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    blocks,
    cells,
    heading,
    insert,
    lines,
    match,
    port,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_metro import (
        ShowMetroResultWithNulls,
    )


RingId = Annotated[str, SchemaDoc("Metro ring ID.")]


class RingInterface(TypedDict, total=False):
    """Ring port parameters."""

    role: str
    state: str
    type: str


class Ring(TypedDict):
    """Metro ring status, participating interfaces, and counters."""

    vlan_type: str
    name: NotRequired[str]
    state: NotRequired[str]
    role: NotRequired[str]
    master_vlan: NotRequired[int]
    topology_group: NotRequired[int]
    hello_time_ms: NotRequired[int]
    prefwing_time_ms: NotRequired[int]
    interfaces: dict[InterfaceName, RingInterface]
    rhps_sent: NotRequired[int]
    rhps_received: NotRequired[int]
    tc_received: NotRequired[int]
    tc_sent: NotRequired[int]
    state_changes: NotRequired[int]


class ShowMetroResult(TypedDict):
    """Metro rings by ID."""

    rings: dict[RingId, Ring]


def _ring(label: re.Match[str], rows: list[str]) -> Ring:
    data = heading(
        rows,
        "==============",
        "Ring State Ring Master Topo Hello Prefwing",
        "id role vlan group time(ms) time(ms)",
    )
    info = match(r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", data[0])
    if info[1] != label[1]:
        raise ValueError(f"Inconsistent ring ID: {data[0]}")
    links = heading(
        data[1:], "Ring interfaces Interface role Interface state interface type"
    )
    stats_label = "RHPs sent RHPs rcvd TC rcvd TC sent State changes"
    headings = [
        i for i, row in enumerate(links) if " ".join(row.split()) == stats_label
    ]
    if len(links) < 3 or headings != [len(links) - 2]:
        raise ValueError(f"Invalid ring statistics: {links}")
    stats = match(r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", links[-1])
    ring = Ring(
        vlan_type=label[2],
        interfaces={},
    )
    timers = ("master_vlan", "topology_group", "hello_time_ms", "prefwing_time_ms")
    counters = ("rhps_sent", "rhps_received", "tc_received", "tc_sent", "state_changes")
    cast(dict, ring).update(
        cells(data[0], ("state", "role", *timers), info.groups()[1:], numbers=timers)
    )
    cast(dict, ring).update(
        cells(links[-1], counters, stats.groups(), numbers=counters)
    )
    if populated(label[3]):
        ring["name"] = label[3]
    for row in links[:-2]:
        name, role, state, kind = match(
            r"(ethernet \d+/\d+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?", row
        ).groups()
        insert(
            ring["interfaces"],
            port(name),
            cast(
                RingInterface,
                cells(row, ("role", "state", "type"), (role, state, kind)),
            ),
            row,
        )
    return ring


@register(OS.BROCADE_NETIRON, "show metro")
class ShowMetroParser(BaseParser[ShowMetroResult, "ShowMetroResultWithNulls"]):
    """Parse 'show metro'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMetroResult:
        """Parse the output of 'show metro'."""
        rings: dict[str, Ring] = {}
        for label, rows in blocks(
            lines(output, cls.command),
            r"Metro Ring (\d+) - VLAN Type (\S+)(?: - (.+))?",
        ):
            insert(rings, label[1], _ring(label, rows), label[0])
        return {"rings": rings}
