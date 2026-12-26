"""Parse detailed IS-IS adjacencies on Nokia SR OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._router_table import read_number
from ._tables import add_entry, reported, table_lines
from .show_router_isis_adjacency import SystemId

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.show_router_isis_adjacency_detail import (
        ShowRouterIsisAdjacencyDetailResultWithNulls,
    )

RouterContext = Annotated[str, SchemaDoc("SR OS router context.")]


class Adjacency(TypedDict):
    """IS-IS neighbor state, addressing, and restart information."""

    hostname: NotRequired[str]
    snpa: NotRequired[str]
    up_time: NotRequired[str]
    state: str
    priority: NotRequired[int]
    neighbor_system_type: NotRequired[str]
    local_circuit_type: NotRequired[str]
    hold_time: NotRequired[int]
    max_hold: NotRequired[int]
    adj_level: NotRequired[str]
    mt_enabled: NotRequired[str]
    topology: NotRequired[str]
    ipv6_neighbor: NotRequired[str]
    ipv4_neighbor: NotRequired[str]
    ipv4_adj_sid: NotRequired[str]
    restart_support: NotRequired[str]
    restart_status: NotRequired[str]
    restart_suppressed: NotRequired[str]
    number_of_restarts: NotRequired[int]
    last_restart_at: NotRequired[str]


Adjacencies = dict[SystemId, dict[InterfaceName, Adjacency]]


class ShowRouterIsisAdjacencyDetailResult(TypedDict):
    """Adjacencies by router context, instance, system ID, and interface."""

    routers: dict[RouterContext, dict[IsisInstance, Adjacencies]]


_TITLE = re.compile(r"Rtr (\S+) ISIS Instance (\d+) Adjacency \(detail\)")
_LABELS = {
    "Hostname": "hostname",
    "SystemID": "system_id",
    "SNPA": "snpa",
    "Interface": "interface",
    "Up Time": "up_time",
    "State": "state",
    "Priority": "priority",
    "Nbr Sys Typ": "neighbor_system_type",
    "L. Circ Typ": "local_circuit_type",
    "Hold Time": "hold_time",
    "Max Hold": "max_hold",
    "Adj Level": "adj_level",
    "MT Enabled": "mt_enabled",
    "Topology": "topology",
    "IPv6 Neighbor": "ipv6_neighbor",
    "IPv4 Neighbor": "ipv4_neighbor",
    "IPv4 Adj SID": "ipv4_adj_sid",
    "Restart Support": "restart_support",
    "Restart Status": "restart_status",
    "Restart Supressed": "restart_suppressed",
    "Number of Restarts": "number_of_restarts",
    "Last Restart at": "last_restart_at",
}
_NUMBERS = {"priority", "hold_time", "max_hold", "number_of_restarts"}


_PAIRED = re.compile(
    r"\s+(?=(?:SNPA|Up Time|Priority|L\. Circ Typ|Max Hold|MT Enabled)\s*:)"
)


def _store(entries: Adjacencies, lines: list[str]) -> None:
    fields: dict[str, str | int] = {}
    seen = set()
    for line in lines:
        # A second label can share the line. Colons also occur inside addresses.
        for cell in _PAIRED.split(line):
            label, sep, value = cell.partition(":")
            key = _LABELS.get(label.strip())
            if not sep or not key or key in seen:
                raise ValueError(f"Unexpected adjacency field: {line}")
            seen.add(key)
            if reported(value.strip()):
                fields[key] = (
                    read_number(value.strip(), line)
                    if key in _NUMBERS
                    else value.strip()
                )
    if not {"system_id", "interface", "state"} <= fields.keys():
        raise ValueError(f"Incomplete adjacency: {lines}")
    system = str(fields.pop("system_id"))
    name = canonical_interface_name(str(fields.pop("interface")), os=OS.NOKIA_SROS)
    add_entry(entries.setdefault(system, {}), name, cast(Adjacency, fields), lines[0])


@register(OS.NOKIA_SROS, "show router isis adjacency detail")
class ShowRouterIsisAdjacencyDetailParser(
    BaseParser[
        ShowRouterIsisAdjacencyDetailResult,
        "ShowRouterIsisAdjacencyDetailResultWithNulls",
    ]
):
    """Read adjacency records across multiple IS-IS instances."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouterIsisAdjacencyDetailResult:
        """Keep the same system on separate interfaces or in different instances."""
        result = ShowRouterIsisAdjacencyDetailResult(routers={})
        entries: Adjacencies | None = None
        lines: list[str] = []
        # Some captures end in the empty SR OS context marker.
        for raw in table_lines(output, "[]"):
            line = raw.strip()
            title = _TITLE.fullmatch(line)
            new_system = line.startswith("SystemID ") and any(
                row.startswith("SystemID ") for row in lines
            )
            if (
                entries is not None
                and lines
                and (title or line.startswith("Hostname ") or new_system)
            ):
                _store(entries, lines)
                lines = []
            if title:
                if entries == {}:
                    raise ValueError(f"Missing adjacency before: {line}")
                entries = {}
                add_entry(
                    result["routers"].setdefault(title[1], {}), title[2], entries, line
                )
            elif entries is None:
                raise ValueError(f"Expected IS-IS instance: {line}")
            else:
                lines.append(line)
        if entries is None or not lines:
            raise ValueError("Missing IS-IS adjacency")
        _store(entries, lines)
        return result
