"""Parse IOS-XE show segment-routing mpls lb assigned-sids."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import MplsLines, has_value
from ._segment_routing import check_key, columns, sr_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_lb_assigned_sids import (
        ShowSegmentRoutingMplsLbAssignedSidsResultWithNulls,
    )

SegmentId = Annotated[str, SchemaDoc("Adjacency segment ID.")]


class Adjacency(TypedDict):
    """An assigned SID, which may only have a state."""

    state: NotRequired[str]
    protocol: NotRequired[str]
    topology_id: NotRequired[int]
    lan: NotRequired[str]
    pro: NotRequired[str]
    neighbor: NotRequired[str]
    interface: NotRequired[str]


class ShowSegmentRoutingMplsLbAssignedSidsResult(TypedDict):
    """Adjacency SID database for the local block."""

    sids: dict[SegmentId, Adjacency]


def _adjacency(lines: MplsLines, header: str, sids: dict[str, Adjacency]) -> None:
    raw = lines.raw
    row = lines.take(r"(\d+)\s+.+")
    check_key(sids, row[1], row[0])
    sid, state, protocol, topology, lan, pro, neighbor, interface = columns(header, raw)
    if sid != row[1] or (has_value(topology) and not topology.isdecimal()):
        raise ValueError(f"Invalid adjacency: {raw}")
    entry = Adjacency()
    if has_value(state):
        entry["state"] = state
    if has_value(protocol):
        entry["protocol"] = protocol
    if has_value(topology):
        entry["topology_id"] = int(topology)
    if has_value(lan):
        entry["lan"] = lan
    if has_value(pro):
        entry["pro"] = pro
    if has_value(neighbor):
        entry["neighbor"] = neighbor
    if not interface and (wrapped := lines.accept(INTERFACE_NAME)):
        interface = wrapped[0]
    if has_value(interface):
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    sids[sid] = entry


@register(OS.CISCO_IOSXE, "show segment-routing mpls lb assigned-sids")
class ShowSegmentRoutingMplsLbAssignedSidsParser(
    BaseParser[
        ShowSegmentRoutingMplsLbAssignedSidsResult,
        "ShowSegmentRoutingMplsLbAssignedSidsResultWithNulls",
    ]
):
    """Parse show segment-routing mpls lb assigned-sids on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsLbAssignedSidsResult:
        """Read full and state-only SID rows."""
        lines = sr_lines(output)
        lines.take("Adjacency SID Database")
        lines.take("C=> In conflict")
        lines.take("S=> Shared")
        lines.take("R=> In range")
        header = lines.take(
            r"SID\s+STATE\s+PROTOCOL\s+TOPOID\s+LAN\s+PRO\s+NEIGHBOR\s+INTERFACE"
        )
        sids: dict[str, Adjacency] = {}
        while lines.line:
            _adjacency(lines, header[0], sids)
        if not sids:
            raise ValueError("Missing adjacency SID rows")
        return {"sids": sids}
