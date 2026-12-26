"""Parser for 'show ted database' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    blocks,
    counters,
    insert_unique,
    output_lines,
    unwrap,
)
from muninn.parsers.juniper_junos.show_ted_database_extensive import (
    LinkDestination,
    LinkEntry,
    NodeId,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ted_database import (
        ShowTedDatabaseResultWithNulls,
    )


LocalAddress = Annotated[str, SchemaDoc("Local address of the link to this node.")]


class NodeEntry(TypedDict, total=False):
    """Summary row and links by destination and local endpoint."""

    node_type: str
    age_secs: int
    link_in: int
    link_out: int
    protocol: str
    links: dict[LinkDestination, dict[LocalAddress, LinkEntry]]


class TedSummary(TypedDict, total=False):
    """TED node counts by family."""

    isis_nodes: int
    inet_nodes: int


class ShowTedDatabaseResult(TypedDict):
    """TED summary and the requested nodes."""

    summary: TedSummary
    nodes: dict[NodeId, NodeEntry]


_SUMMARY = re.compile(rf"TED database:\s+({COUNT}) ISIS nodes\s+({COUNT}) INET nodes")
_NODE_COLUMNS = rf"(\S+)\s+({COUNT})\s+({COUNT})\s+({COUNT})(?:\s+(.+))?"
_NODE = re.compile(r"(\S+)\s+" + _NODE_COLUMNS)
_LINK = re.compile(r"To:\s+(\S+),\s+Local:\s+(\S+),\s+Remote:\s+(\S+)")
_INDEX = re.compile(
    rf"Local interface index:\s+({COUNT}),\s+Remote interface index:\s+({COUNT})"
)


def _node(m: re.Match[str], rows: list[str]) -> NodeEntry:
    node = cast(
        NodeEntry, counters(("age_secs", "link_in", "link_out"), m.groups()[2:5])
    )
    if populated(m[2]) and m[2] != "---":
        node["node_type"] = m[2]
    if populated(m[6]):
        node["protocol"] = m[6]
    for link, details in blocks(rows, _LINK):
        entry = LinkEntry(local_address=link[2], remote_address=link[3])
        if details:
            if len(details) != 1 or not (indices := _INDEX.fullmatch(details[0])):
                raise ValueError(f"Invalid link indices: {details}")
            if populated(indices[1]):
                entry["local_interface_index"] = int(indices[1])
            if populated(indices[2]):
                entry["remote_interface_index"] = int(indices[2])
        endpoints = node.setdefault("links", {}).setdefault(link[1], {})
        insert_unique(endpoints, link[2], entry, link[0])
    return node


@register(
    OS.JUNIPER_JUNOS,
    r"show ted database (?P<address>[\da-f.:]+)",
    doc_template="show ted database <address>",
)
class ShowTedDatabaseParser(
    BaseParser[ShowTedDatabaseResult, "ShowTedDatabaseResultWithNulls"]
):
    """Parse Junos TED node and link output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowTedDatabaseResult:
        """Read the node summary and associated links."""
        lines = output_lines(output)
        if len(lines) < 3 or not (m := _SUMMARY.fullmatch(lines[0])):
            raise ValueError(f"Invalid TED summary: {lines[0]}")
        if " ".join(lines[1].split()) != "ID Type Age(s) LnkIn LnkOut Protocol":
            raise ValueError(f"Invalid TED heading: {lines[1]}")
        summary = cast(TedSummary, counters(("isis_nodes", "inet_nodes"), m.groups()))
        result = ShowTedDatabaseResult(summary=summary, nodes={})
        for match, rows in blocks(
            list(unwrap(lines[2:], r"\S+", _NODE_COLUMNS)), _NODE
        ):
            insert_unique(result["nodes"], match[1], _node(match, rows), match[0])
        return result
