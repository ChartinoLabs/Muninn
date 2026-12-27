"""Parse Huawei VRP 'display isis peer' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    columns,
    count,
    insert,
    lines,
    port_name,
)
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_isis_peer import DisplayIsisPeerResultWithNulls


SystemId = Annotated[str, SchemaDoc("IS-IS peer system ID.")]


class Peer(TypedDict, total=False):
    """Adjacency state on an interface."""

    circuit_id: str
    state: str
    hold_time_seconds: int
    type: str
    priority: int


class Instance(TypedDict):
    """Peers and printed count in one process."""

    peers: dict[SystemId, dict[InterfaceName, Peer]]
    total_peers: NotRequired[int]


class DisplayIsisPeerResult(TypedDict):
    """IS-IS adjacencies by instance."""

    instances: dict[IsisInstance, Instance]


def _peer(instance: Instance, line: str, continuation: str, heading: str) -> None:
    parts = line.split()
    if len(parts) < 7:
        parts = columns(line, heading.replace(" Id", "_Id"))
    if len(parts) != 7 or any(" " in part for part in parts) or not parts[0]:
        raise ValueError(f"Invalid IS-IS peer: {line}")
    system, port, circuit, state, hold, kind, priority = parts
    entry = Peer()
    if populated(circuit):
        entry["circuit_id"] = circuit
    if populated(state):
        entry["state"] = state
    if populated(kind):
        entry["type"] = kind
    if (seconds := count(hold.removesuffix("s"), line)) is not None:
        entry["hold_time_seconds"] = seconds
    if (number := count(priority, line)) is not None:
        entry["priority"] = number
    links = instance["peers"].setdefault(system + continuation, {})
    insert(links, port_name(port, line), entry, line)


def _instance(rows: list[str]) -> Instance:
    heading = "System Id Interface Circuit Id State HoldTime Type PRI"
    if len(rows) < 2 or " ".join(rows[0].split()) != heading:
        raise ValueError(f"Invalid IS-IS header: {rows[:1]}")
    total = re.fullmatch(r"Total Peer\(s\):\s*(\S+)", rows[-1].strip())
    if not total:
        raise ValueError(f"Missing IS-IS total: {rows[-1]}")
    entry = Instance(peers={})
    if (number := count(total[1], total[0])) is not None:
        entry["total_peers"] = number
    i = 1
    while i < len(rows) - 1:
        line = rows[i]
        i += 1
        tail = ""
        # VRP wraps system names after the first 15 characters.
        if len(line.split()[0]) == 15 and re.fullmatch(r"\S+", rows[i]):
            tail = rows[i]
            i += 1
        _peer(entry, line, tail, rows[0])
    return entry


@register(OS.HUAWEI_VRP, "display isis peer")
class DisplayIsisPeerParser(
    BaseParser[DisplayIsisPeerResult, "DisplayIsisPeerResultWithNulls"]
):
    """Parse 'display isis peer'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayIsisPeerResult:
        """Parse the output of 'display isis peer'."""
        result = DisplayIsisPeerResult(instances={})
        header = re.compile(r"\s*Peer information for ISIS\((\S+)\)")
        for match, rows in blocks(lines(output, aligned=True), header):
            insert(result["instances"], match[1], _instance(rows), match[0])
        return result
