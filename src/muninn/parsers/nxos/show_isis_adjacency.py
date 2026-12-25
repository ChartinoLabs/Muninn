"""Parse NX-OS 'show isis adjacency' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import IsisInstance, LocalInterface, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._isis import Level, process_tables
from ._tables import insert, present, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_isis_adjacency import ShowIsisAdjacencyResultWithNulls


SystemId = Annotated[str, SchemaDoc("IS-IS system ID or hostname.")]


class Adjacency(TypedDict):
    """Neighbor status on one circuit and level."""

    snpa: NotRequired[str]
    state: str
    hold_time: NotRequired[str]


class IsisVrf(TypedDict):
    """Neighbors by system, interface, and level."""

    adjacencies: dict[SystemId, dict[LocalInterface, dict[Level, Adjacency]]]


class IsisProcess(TypedDict):
    """IS-IS adjacency databases by VRF."""

    vrfs: dict[VrfName, IsisVrf]


class ShowIsisAdjacencyResult(TypedDict):
    """IS-IS adjacencies by process."""

    processes: dict[IsisInstance, IsisProcess]


_HEADINGS = {
    "IS-IS adjacency database:",
    "Legend: '!': No AF level connectivity in given topology",
    "System ID SNPA Level State Hold Time Interface",
}


def parse_adjacencies(rows: list[str]) -> IsisVrf:
    """Read an adjacency table shared by routed and FabricPath IS-IS."""
    vrf = IsisVrf(adjacencies={})
    # A name filling the 16-character system column may touch the SNPA.
    pattern = (
        rf"(\S+?)(?: ({MAC_ADDRESS}|N/A|--?|unknown|None)|"
        rf"(?<=\S{{16}})({MAC_ADDRESS}|N/A))?"
        rf" (\d+(?:-\d+)?) (\S+)(?: (\S+))? ({INTERFACE_NAME})"
    )
    for line in wrapped(rows, pattern):
        if line in _HEADINGS:
            continue
        if not (m := re.fullmatch(pattern, line)):
            raise ValueError(f"Invalid IS-IS adjacency: {line}")
        system, snpa, joined, level, state, hold, name = m.groups()
        entry = Adjacency(state=state)
        if present(snpa or joined):
            entry["snpa"] = snpa or joined
        if present(hold):
            entry["hold_time"] = hold
        interface = canonical_interface_name(name, os=OS.CISCO_NXOS)
        levels = vrf["adjacencies"].setdefault(system, {}).setdefault(interface, {})
        insert(levels, level, entry)
    return vrf


@register(
    OS.CISCO_NXOS,
    r"show isis adjacency(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show isis adjacency [vrf <vrf>]",
)
class ShowIsisAdjacencyParser(
    BaseParser[ShowIsisAdjacencyResult, "ShowIsisAdjacencyResultWithNulls"]
):
    """Parse show isis adjacency on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisAdjacencyResult:
        """Parse the CLI output."""
        processes: dict[str, IsisProcess] = {}
        for process, vrf, rows in process_tables(output):
            vrfs = processes.setdefault(process, {"vrfs": {}})["vrfs"]
            insert(vrfs, vrf, parse_adjacencies(rows))
        return {"processes": processes}
