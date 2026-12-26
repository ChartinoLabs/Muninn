"""Parse IOS-XE show segment-routing traffic-eng first-hop-resolution."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value
from ._segment_routing import check_key, sr_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_traffic_eng_first_hop_resolution import (  # noqa: E501
        ShowSegmentRoutingTrafficEngFirstHopResolutionResultWithNulls,
    )

EntryLabel = Annotated[str, SchemaDoc("Label of the first-hop resolution entry.")]


class Hop(TypedDict, total=False):
    """Forwarding information for a primary or repair hop."""

    next_hop: str
    interface: str
    labels: str


class RouteEntry(TypedDict, total=False):
    """Current or previous route and its optional repair path."""

    primary: Hop
    repair: Hop
    weight: int


class Resolution(TypedDict, total=False):
    """Resolution state, source, and any reported routes."""

    state: str
    via: str
    route_entry: RouteEntry
    old_route_entry: RouteEntry


class ShowSegmentRoutingTrafficEngFirstHopResolutionResult(TypedDict):
    """First-hop resolution entries by label."""

    entries: dict[EntryLabel, Resolution]


_HOP = rf"({PLACEHOLDER}|\S+)\s+via(?:\s+({PLACEHOLDER}|\S+))?"


def _hop(lines: MplsLines, address: str, interface: str | None) -> Hop:
    hop = Hop()
    if has_value(address):
        hop["next_hop"] = address
    if not interface and (wrapped := lines.accept(INTERFACE_NAME)):
        interface = wrapped[0]
    if interface and has_value(interface):
        hop["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    if (labels := lines.accept(r"Labels:\s*(.*)")) and has_value(labels[1]):
        hop["labels"] = labels[1]
    return hop


def _route(lines: MplsLines) -> RouteEntry:
    route = RouteEntry()
    if primary := lines.accept("Primary: " + _HOP):
        route["primary"] = _hop(lines, primary[1], primary[2])
    if repair := lines.accept("Repair: " + _HOP):
        route["repair"] = _hop(lines, repair[1], repair[2])
    if (weight := lines.accept(rf"Weight:\s+{NUMBER}")) and weight[1]:
        route["weight"] = int(weight[1])
    return route


@register(OS.CISCO_IOSXE, "show segment-routing traffic-eng first-hop-resolution")
class ShowSegmentRoutingTrafficEngFirstHopResolutionParser(
    BaseParser[
        ShowSegmentRoutingTrafficEngFirstHopResolutionResult,
        "ShowSegmentRoutingTrafficEngFirstHopResolutionResultWithNulls",
    ]
):
    """Parse first-hop resolution on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingTrafficEngFirstHopResolutionResult:
        """Keep unresolved labels even when neither route is printed."""
        lines = sr_lines(output)
        entries: dict[str, Resolution] = {}
        while lines.line:
            row = lines.take(r"Entry:\s+(\d+),\s+(.+?) via (.+)")
            check_key(entries, row[1], row[0])
            entry = Resolution()
            if has_value(row[2]):
                entry["state"] = row[2]
            if has_value(row[3]):
                entry["via"] = row[3]
            if lines.accept("Route entry:"):
                entry["route_entry"] = _route(lines)
            if lines.accept("Old Route entry:"):
                entry["old_route_entry"] = _route(lines)
            entries[row[1]] = entry
        if not entries:
            raise ValueError("Missing first-hop resolution entries")
        return {"entries": entries}
