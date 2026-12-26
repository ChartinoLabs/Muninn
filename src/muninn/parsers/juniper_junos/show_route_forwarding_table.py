"""Parser for 'show route forwarding-table' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    Destination,
    TableName,
    blocks,
    counters,
    insert_unique,
    output_lines,
)
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_route_forwarding_table import (
        ShowRouteForwardingTableResultWithNulls,
    )


RouteType = Annotated[str, SchemaDoc("Forwarding route type.")]


class ForwardingEntry(TypedDict):
    """Destination, reference counts, and forwarding next hop."""

    type: str
    rt_ref: NotRequired[int]
    next_hop: NotRequired[str]
    next_hop_type: str
    index: NotRequired[int]
    nh_ref: NotRequired[int]
    interface: NotRequired[str]


class FamilyEntry(TypedDict):
    """Enabled protocols and summary or destination rows for a family."""

    enabled_protocols: NotRequired[list[str]]
    route_counts: NotRequired[dict[RouteType, int]]
    destinations: NotRequired[dict[Destination, ForwardingEntry]]


ShowRouteForwardingTableResult = dict[TableName, dict[AddressFamily, FamilyEntry]]

_HEADER = "Destination Type RtRef Next hop Type Index NhRef Netif"
_LABEL = re.compile(
    rf"(\S+)\s+(\S+)\s+({COUNT})\s+(?:(\S+)\s+)?(\S+)\s+({COUNT})\s+({COUNT})(?:\s+(\S+))?"
)


def _destination(m: re.Match[str]) -> ForwardingEntry:
    counts = counters(("rt_ref", "index", "nh_ref"), (m[3], m[6], m[7]))
    route = cast(ForwardingEntry, {"type": m[2], "next_hop_type": m[5], **counts})
    if populated(m[4]):
        route["next_hop"] = m[4]
    if populated(m[8]):
        route["interface"] = canonical_interface_name(m[8], os=OS.JUNIPER_JUNOS)
    return route


def _family(rows: list[str]) -> FamilyEntry:
    entry = FamilyEntry()
    if rows and (m := re.fullmatch(r"Enabled protocols:\s+(.+)", rows[0])):
        entry["enabled_protocols"] = [p.strip() for p in m[1].rstrip(",").split(",")]
        rows = rows[1:]
    if rows and " ".join(rows[0].split()) == _HEADER:
        entry["destinations"] = {}
        for line in rows[1:]:
            if not (m := _LABEL.fullmatch(line)):
                raise ValueError(f"Invalid forwarding destination: {line}")
            insert_unique(entry["destinations"], m[1], _destination(m), line)
    else:
        for line in rows:
            if not (m := re.fullmatch(rf"(\S+):\s+({COUNT}) routes?", line)):
                raise ValueError(f"Invalid forwarding route count: {line}")
            if populated(m[2]):
                insert_unique(
                    entry.setdefault("route_counts", {}), m[1], int(m[2]), line
                )
    if not entry:
        raise ValueError("Missing forwarding table data")
    return entry


@register(
    OS.JUNIPER_JUNOS,
    r"show route forwarding-table label (?P<label>\d+)",
    doc_template="show route forwarding-table label <label>",
)
@register(OS.JUNIPER_JUNOS, "show route forwarding-table summary")
class ShowRouteForwardingTableParser(
    BaseParser[
        ShowRouteForwardingTableResult, "ShowRouteForwardingTableResultWithNulls"
    ]
):
    """Parse Junos forwarding table summaries and label lookups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRouteForwardingTableResult:
        """Parse Junos forwarding table summaries and label lookups."""
        result: ShowRouteForwardingTableResult = {}
        for header, rows in blocks(
            output_lines(output), re.compile(r"Routing table:\s+(\S+)")
        ):
            families: dict[str, FamilyEntry] = {}
            for family, lines in blocks(rows, re.compile(r"([^:]+):")):
                insert_unique(families, family[1], _family(lines), family[0])
            if not families:
                raise ValueError(f"Missing address family for {header[0]}")
            insert_unique(result, header[1], families, header[0])
        return result
