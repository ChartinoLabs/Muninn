"""Parse Huawei VRP 'display ip routing-table verbose' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    count,
    insert,
    lines,
    paired_fields,
    port_name,
    totals,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_ip_routing_table_verbose import (
        DisplayIpRoutingTableVerboseResultWithNulls,
    )


TableName = Annotated[str, SchemaDoc("Routing table name.")]
Destination = Annotated[
    str, SchemaDoc("Destination prefix or IPv6 destination address.")
]
ProcessId = Annotated[str, SchemaDoc("Routing process ID.")]
Protocol = Annotated[str, SchemaDoc("Routing protocol name.")]
NextHop = Annotated[str, SchemaDoc("Next hop address.")]


class Route(TypedDict, total=False):
    """Attributes of a route through one next hop."""

    prefix_length: int
    preference: int
    cost: int
    neighbour: str
    state: str
    age: str
    age_seconds: int
    tag: int
    priority: str
    label: str
    qos_info: str
    indirect_id: str
    relay_next_hop: str
    interface: str
    tunnel_id: str
    flags: str
    entry_id: str
    entry_flags: str
    reference_count: int


class Table(TypedDict):
    """Paths grouped under each destination, process and protocol."""

    destinations: NotRequired[int]
    routes: NotRequired[int]
    entries: dict[Destination, dict[ProcessId, dict[Protocol, dict[NextHop, Route]]]]


class DisplayIpRoutingTableVerboseResult(TypedDict):
    """Verbose routes by routing table."""

    routing_tables: dict[TableName, Table]


_LABELS = {
    "Destination": "destination",
    "PrefixLength": "prefix_length",
    "Protocol": "protocol",
    "Process ID": "process_id",
    "ProcessID": "process_id",
    "Preference": "preference",
    "Cost": "cost",
    "NextHop": "next_hop",
    "Neighbour": "neighbour",
    "State": "state",
    "Age": "age",
    "Tag": "tag",
    "Priority": "priority",
    "Label": "label",
    "QoSInfo": "qos_info",
    "IndirectID": "indirect_id",
    "RelayNextHop": "relay_next_hop",
    "Interface": "interface",
    "TunnelID": "tunnel_id",
    "Flags": "flags",
    "Entry ID": "entry_id",
    "EntryFlags": "entry_flags",
    "Reference Cnt": "reference_count",
}
_NUMBERS = ("prefix_length", "preference", "cost", "tag", "reference_count")


def _route(table: Table, rows: list[str]) -> None:
    values = paired_fields(rows, _LABELS, numbers=_NUMBERS)
    keys = ("destination", "process_id", "protocol", "next_hop")
    if not all(key in values for key in keys):
        raise ValueError(f"Missing route identifiers: {rows}")
    dest, process, protocol, hop = (str(values.pop(key)) for key in keys)
    if values.get("label") == "NULL":
        del values["label"]
    if "interface" in values:
        values["interface"] = port_name(str(values["interface"]), str(rows))
    age = str(values.get("age", ""))
    if age.endswith("sec"):
        del values["age"]
        if (number := count(age[:-3], str(rows))) is not None:
            values["age_seconds"] = number
    processes = table["entries"].setdefault(dest, {})
    hops = processes.setdefault(process, {}).setdefault(protocol, {})
    insert(hops, hop, cast(Route, values), str(rows))


@register(OS.HUAWEI_VRP, "display ip routing-table verbose")
class DisplayIpRoutingTableVerboseParser(
    BaseParser[
        DisplayIpRoutingTableVerboseResult,
        "DisplayIpRoutingTableVerboseResultWithNulls",
    ]
):
    """Parse 'display ip routing-table verbose'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> DisplayIpRoutingTableVerboseResult:
        """Parse the output of 'display ip routing-table verbose'."""
        rows = lines(output)
        if rows[0].startswith("Route Flags: "):
            rows.pop(0)
        result = DisplayIpRoutingTableVerboseResult(routing_tables={})
        for match, data in blocks(rows, re.compile(r"Routing Tables?\s*:\s*(\S+)")):
            if not data:
                raise ValueError(f"Missing table counts: {match[0]}")
            table = cast(Table, totals(data.pop(0), ("Destinations", "Routes")))
            table["entries"] = {}
            for dest, details in blocks(data, re.compile(r"Destination\s*:.+")):
                _route(table, [dest[0], *details])
            insert(result["routing_tables"], match[1], table, match[0])
        if not result["routing_tables"]:
            raise ValueError("Missing routing tables")
        return result
