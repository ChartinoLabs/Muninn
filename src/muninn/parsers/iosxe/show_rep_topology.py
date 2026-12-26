"""Parse IOS-XE 'show rep topology' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._timing import add, blocks, interface, lines, present, table

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_rep_topology import ShowRepTopologyResultWithNulls


SegmentId = Annotated[str, SchemaDoc("REP segment number.")]
BridgeName = Annotated[str, SchemaDoc("Bridge name in the REP segment.")]


class RepPort(TypedDict):
    """Edge designation and role of a REP port."""

    edge: NotRequired[str]
    role: NotRequired[str]


class ShowRepTopologyResult(TypedDict):
    """REP topology by segment, bridge, and port name."""

    segments: dict[SegmentId, dict[BridgeName, dict[InterfaceName, RepPort]]]


def _ports(rows: list[str]) -> dict[str, dict[str, RepPort]]:
    bridges: dict[str, dict[str, RepPort]] = {}
    for line, fields in table(
        rows, ("BridgeName", "PortName", "Edge", "Role"), second_id=INTERFACE_NAME
    ):
        bridge, port, edge, role = fields
        if (
            not present(bridge)
            or " " in bridge
            or not INTERFACE_NAME_RE.fullmatch(port)
        ):
            raise ValueError(f"Invalid REP row: {line}")
        entry = RepPort()
        if present(edge):
            entry["edge"] = edge
        if present(role):
            entry["role"] = role
        add(bridges.setdefault(bridge, {}), interface(port), entry, line)
    if not bridges:
        raise ValueError("Missing REP ports")
    return bridges


@register(
    OS.CISCO_IOSXE,
    r"show rep topology segment (?P<segment>\d+)",
    doc_template="show rep topology segment <segment>",
)
@register(OS.CISCO_IOS, "show rep topology")
@register(OS.CISCO_IOSXE, "show rep topology")
class ShowRepTopologyParser(
    BaseParser[ShowRepTopologyResult, "ShowRepTopologyResultWithNulls"]
):
    """Parse show rep topology."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRepTopologyResult:
        """Read the reported rep topology data."""
        result = ShowRepTopologyResult(segments={})
        for header, rows in blocks(
            lines(output, r"show rep topology(?: segment \d+)?", aligned=True),
            r"\s*REP Segment (\d+)",
        ):
            add(result["segments"], header[1], _ports(rows), header[0])
        if not result["segments"]:
            raise ValueError("Missing REP segments")
        return result
