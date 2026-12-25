"""Parse 'show segment-routing mpls' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import Field, cli_lines, read_fields, reported

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_segment_routing_mpls import (
        ShowSegmentRoutingMplsResultWithNulls,
    )


class Srgb(TypedDict, total=False):
    """Inclusive segment routing global block bounds."""

    start: int
    end: int


class ShowSegmentRoutingMplsResult(TypedDict, total=False):
    """Global MPLS segment routing service and label allocation."""

    service_name: str
    state: str
    process_id: int
    configured_srgb: Srgb
    srgb_allocation_status: str
    current_srgb: Srgb
    cleanup_interval: int
    retry_interval: int


def _srgb(value: str) -> Srgb | None:
    start, end = value.split(" - ")
    block = Srgb()
    if reported(start.strip()):
        block["start"] = int(start)
    if reported(end.strip()):
        block["end"] = int(end)
    return block or None


_FIELDS: dict[str, Field] = {
    "Service Name": ("service_name", str),
    "State": ("state", str),
    "Process Id": ("process_id", int),
    "Configured SRGB": ("configured_srgb", _srgb),
    "SRGB Allocation status": ("srgb_allocation_status", str),
    "Current SRGB": ("current_srgb", _srgb),
    "Cleanup Interval": ("cleanup_interval", int),
    "Retry Interval": ("retry_interval", int),
}


@register(OS.CISCO_NXOS, "show segment-routing mpls")
class ShowSegmentRoutingMplsParser(
    BaseParser[ShowSegmentRoutingMplsResult, "ShowSegmentRoutingMplsResultWithNulls"]
):
    """Parse 'show segment-routing mpls' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsResult:
        """Read the global service information and any reported label ranges."""
        lines = [line.strip() for line in cli_lines(output) if line.strip()]
        if not lines or lines[0] != "Segment-Routing Mpls Global info":
            raise ValueError("Missing segment routing global heading")
        fields = read_fields(lines[1:], _FIELDS)
        if not fields:
            raise ValueError("Missing segment routing service details")
        return cast(ShowSegmentRoutingMplsResult, fields)
