"""Parse Ruckus FastIron 'show metro' output."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    columns,
    fields,
    insert,
    lines,
    port,
    take,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_metro import ShowMetroResultWithNulls


RingId = Annotated[str, SchemaDoc("Metro ring ID.")]


class RingInterface(TypedDict, total=False):
    """Role and forwarding state of a ring interface."""

    role: str
    forwarding_state: str
    active_interface: str
    interface_type: str


class Ring(TypedDict, total=False):
    """Metro ring configuration and protocol counters."""

    name: str
    state: str
    role: str
    master_vlan: int
    topology_group: int
    hello_time_ms: int
    prefwing_time_ms: int
    interfaces: dict[InterfaceName, RingInterface]
    rhps_sent: int
    rhps_received: int
    tc_rbpdus_received: int
    state_changes: int


class ShowMetroResult(TypedDict):
    """Metro Ring Protocol entries by ring ID."""

    total_mrp_entries_configured: NotRequired[int]
    rings: dict[RingId, Ring]


def _interfaces(rows: list[str]) -> dict[str, RingInterface]:
    heading = take(
        rows,
        "Ring interfaces Interface role Forwarding state "
        "Active interface interface type",
    )
    # Each of the five headings spans two words.
    labels = re.sub(r"(\w+) (\w+)", r"\1_\2", heading[0])
    interfaces: dict[str, RingInterface] = {}
    while rows and not rows[0].startswith("RHPs sent"):
        row = rows.pop(0)
        full = re.fullmatch(
            r"(ethernet \S+)\s+(\S+)\s+(\S+)\s+(ethernet \S+)\s+(\S+)", row
        )
        name, role, state, active, kind = (
            full.groups() if full else columns(row, labels, text=(0, 3))
        )
        if not name.startswith("ethernet ") or not any((role, state, active, kind)):
            raise ValueError(f"Invalid ring interface: {row}")
        entry = cast(
            RingInterface,
            fields(row, "role forwarding_state interface_type", (role, state, kind)),
        )
        if populated(active):
            entry["active_interface"] = port(active, row)
        insert(interfaces, port(name, row), entry, row)
    if not interfaces:
        raise ValueError("Missing ring interfaces")
    return interfaces


def _ring(header: re.Match[str], rows: list[str]) -> Ring:
    take(rows, "={3,}")
    heading = take(rows, r"Ring\s+State\s+Ring\s+Master\s+Topo\s+Hello\s+Prefwing")
    take(rows, r"id\s+role\s+vlan\s+group\s+time\(ms\)\s+time\(ms\)")
    row = take(rows, r".+")[0]
    values = row.split()
    if len(values) != 7:
        values = columns(row, heading[0])
    if values[0] != header[1] or not any(values[1:]):
        raise ValueError(f"Invalid ring row: {row}")
    entry = fields(
        row,
        "name state role master_vlan topology_group hello_time_ms prefwing_time_ms",
        (header[2], *values[1:]),
        numbers=("master_vlan", "topology_group", "hello_time_ms", "prefwing_time_ms"),
    )
    if rows and rows[0].startswith("Ring interfaces"):
        entry["interfaces"] = _interfaces(rows)
    if not rows:
        return cast(Ring, entry)
    heading = take(rows, r"RHPs sent\s+RHPs rcvd\s+TC RBPDUs rcvd\s+State changes")
    counters = take(rows, r".+")[0]
    values = counters.split()
    if len(values) != 4:
        labels = (
            heading[0]
            .replace("RHPs ", "RHPs_")
            .replace("TC RBPDUs rcvd", "TC_RBPDUs_rcvd")
            .replace("State changes", "State_changes")
        )
        values = columns(counters, labels)
    keys = "rhps_sent rhps_received tc_rbpdus_received state_changes"
    entry.update(fields(counters, keys, values, numbers=tuple(keys.split())))
    if rows:
        raise ValueError(f"Unexpected ring row: {rows[0]}")
    return cast(Ring, entry)


@register(OS.RUCKUS_FASTIRON, "show metro")
class ShowMetroParser(BaseParser[ShowMetroResult, "ShowMetroResultWithNulls"]):
    """Parse 'show metro'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowMetroResult:
        """Parse the output of 'show metro'."""
        rows = lines(output, cls.command, aligned=True)
        result = ShowMetroResult(rings={})
        if rows[0].startswith("Total MRP"):
            result["total_mrp_entries_configured"] = int(
                take(rows, r"Total MRP entries configured = (\d+)")[1]
            )
        for header, body in blocks(rows, r"Metro Ring (\d+)(?: - (.+))?"):
            insert(result["rings"], header[1], _ring(header, body), header[0])
        return result
