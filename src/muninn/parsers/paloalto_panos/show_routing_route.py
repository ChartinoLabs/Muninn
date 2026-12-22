"""Parser for 'show routing route' command on Palo Alto PAN-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.paloalto_panos.show_routing_route import (
        ShowRoutingRouteResultWithNulls,
    )


class RoutingRouteEntry(TypedDict):
    """Schema for a single routing table entry."""

    virtual_router: str
    destination: str
    nexthop: NotRequired[str]
    flags: NotRequired[str]
    metric: NotRequired[str]
    age: NotRequired[str]
    interface: NotRequired[str]
    next_as: NotRequired[str]


VirtualRouter = Annotated[str, SchemaDoc("Virtual router name.")]
ShowRoutingRouteResult = dict[VirtualRouter, dict[Prefix, list[RoutingRouteEntry]]]


# Virtual router name line, e.g. "VIRTUAL ROUTER: VR_HANDOFF (id 3)"
_VR_PATTERN = re.compile(r"^VIRTUAL ROUTER:\s+(\S+)")

# "total routes shown:" summary line
_TOTAL_PATTERN = re.compile(r"^total routes shown:", re.IGNORECASE)

# Column names in the header, in order
_HEADER_COLUMNS = (
    "destination",
    "nexthop",
    "metric",
    "flags",
    "age",
    "interface",
    "next-AS",
)


def _find_column_positions(header_line: str) -> list[int]:
    """Extract the start positions of each column from the header line.

    Returns:
        List of column start positions matching _HEADER_COLUMNS order.

    Raises:
        ValueError: If any expected column is not found in the header.
    """
    positions: list[int] = []
    for col_name in _HEADER_COLUMNS:
        idx = header_line.lower().find(col_name.lower())
        if idx < 0:
            msg = f"Column '{col_name}' not found in header"
            raise ValueError(msg)
        positions.append(idx)
    return positions


def _column_boundary(line: str, offset: int) -> int:
    """Keep a wide value such as a seven-digit age in the column where it starts."""
    while (
        0 < offset < len(line)
        and not line[offset - 1].isspace()
        and not line[offset].isspace()
    ):
        offset += 1
    return offset


def _extract_column(line: str, positions: list[int], col_index: int) -> str:
    """Extract a column value from a fixed-width line.

    Args:
        line: The full line of text.
        positions: List of column start positions.
        col_index: Index of the column to extract.

    Returns:
        Stripped column value, or empty string if the line is too short.
    """
    start = _column_boundary(line, positions[col_index])
    if start >= len(line):
        return ""
    # End is the start of the next column, or end of line for the last column
    if col_index + 1 < len(positions):
        end = _column_boundary(line, positions[col_index + 1])
    else:
        end = len(line)
    return line[start:end].strip()


# Column indices (matching _HEADER_COLUMNS order)
_COL_DESTINATION = 0
_COL_NEXTHOP = 1
_COL_METRIC = 2
_COL_FLAGS = 3
_COL_AGE = 4
_COL_INTERFACE = 5
_COL_NEXT_AS = 6


def _parse_route_line(
    line: str,
    positions: list[int],
    virtual_router: str | None,
    result: ShowRoutingRouteResult,
) -> None:
    """Parse a single route entry line and add it to the result dict."""
    destination = _extract_column(line, positions, _COL_DESTINATION)

    # Route lines must start with a destination that contains a /
    if "/" not in destination:
        return

    if virtual_router is None:
        msg = "Route row before virtual router heading"
        raise ValueError(msg)

    nexthop = _extract_column(line, positions, _COL_NEXTHOP)
    metric = _extract_column(line, positions, _COL_METRIC)
    flags = _extract_column(line, positions, _COL_FLAGS)
    age = _extract_column(line, positions, _COL_AGE)
    interface = _extract_column(line, positions, _COL_INTERFACE)
    next_as = _extract_column(line, positions, _COL_NEXT_AS)

    entry: RoutingRouteEntry = {
        "destination": destination,
        "virtual_router": virtual_router,
    }
    if nexthop:
        entry["nexthop"] = nexthop
    if flags:
        entry["flags"] = flags

    if metric:
        entry["metric"] = metric
    if age:
        entry["age"] = age
    if interface:
        entry["interface"] = interface
    if next_as:
        entry["next_as"] = next_as

    routes = result.setdefault(virtual_router, {})
    routes.setdefault(destination, []).append(entry)


def _is_skippable(stripped: str) -> bool:
    """Return True if the line should be skipped (decorative/legend/total)."""
    return (
        stripped.startswith("=")
        or stripped.startswith("flags:")
        or bool(_TOTAL_PATTERN.match(stripped))
    )


def _is_header(stripped: str) -> bool:
    """Return True if the line is the column header row."""
    lower = stripped.lower()
    return lower.startswith("destination") and "nexthop" in lower


@register(OS.PALOALTO_PANOS, "show routing route")
class ShowRoutingRouteParser(
    BaseParser[ShowRoutingRouteResult, "ShowRoutingRouteResultWithNulls"]
):
    """Parser for 'show routing route' command on Palo Alto PAN-OS.

    Groups routes by virtual router and destination prefix in printed order.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRoutingRouteResult:
        """Parse 'show routing route' output on PAN-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Lists of routes keyed by virtual router and destination prefix.

        Raises:
            ValueError: If a route precedes its router heading or no routes are found.
        """
        result: ShowRoutingRouteResult = {}
        current_vr: str | None = None
        positions: list[int] | None = None

        for line in output.splitlines():
            stripped = line.strip()

            if current_vr is not None and stripped.lower() == "total routes shown: 0":
                result.setdefault(current_vr, {})
            if not stripped or _is_skippable(stripped):
                continue

            vr_match = _VR_PATTERN.match(stripped)
            if vr_match:
                current_vr = vr_match.group(1)
                continue

            if _is_header(stripped):
                positions = _find_column_positions(line)
                continue

            if positions is not None:
                _parse_route_line(line, positions, current_vr, result)

        if not any(result.values()):
            msg = "No routing entries found in output"
            raise ValueError(msg)

        return result
