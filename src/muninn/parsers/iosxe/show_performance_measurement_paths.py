"""Parse IOS-XE show performance-measurement paths output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, labeled_field
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_performance_measurement_paths import (
        ShowPerformanceMeasurementPathsResultWithNulls,
    )


PathName = Annotated[str, SchemaDoc("Performance measurement path name.")]


class PathEntry(TypedDict, total=False):
    """Address, forwarding, and usage information for one path."""

    source: str
    endpoint: str
    next_hop: str
    destination: str
    sr_labels: list[int]
    outgoing_interface: str
    backoff: int
    used_count: int
    cleanup_seconds: int | str


class ShowPerformanceMeasurementPathsResult(TypedDict):
    """Paths by name."""

    paths: dict[PathName, PathEntry]


_LABELS = {
    "Source": "source",
    "Endpoint": "endpoint",
    "Next-Hop": "next_hop",
    "Destination": "destination",
    "Outgoing Interface": "outgoing_interface",
    "Backoff": "backoff",
    "Used Cnt": "used_count",
    "Cleanup (seconds)": "cleanup_seconds",
    "SR Labels": "sr_labels",
}


def _path(lines: list[str]) -> PathEntry:
    entry: dict = {}
    for line in lines:
        labeled_field(entry, line, _LABELS, {"backoff", "used_count"})
    if labels := entry.get("sr_labels"):
        if not re.fullmatch(r"\d+(?:,\s*\d+)*", labels):
            raise ValueError(f"Invalid SR Labels: {labels}")
        entry["sr_labels"] = [int(label) for label in labels.split(",")]
    if name := entry.get("outgoing_interface"):
        entry["outgoing_interface"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    if (cleanup := entry.get("cleanup_seconds")) and cleanup.isdecimal():
        entry["cleanup_seconds"] = int(cleanup)
    return cast(PathEntry, entry)


@register(OS.CISCO_IOSXE, "show performance-measurement paths")
class ShowPerformanceMeasurementPathsParser(
    BaseParser[
        ShowPerformanceMeasurementPathsResult,
        "ShowPerformanceMeasurementPathsResultWithNulls",
    ]
):
    """Parse show performance-measurement paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowPerformanceMeasurementPathsResult:
        """Read the reported performance-measurement paths data."""
        paths: dict[str, PathEntry] = {}
        for header, body in blocks(cli_lines(output), r"Path name:\s*(\S+)"):
            add(paths, header[1], _path(body), header[0])
        if not paths:
            raise ValueError("Missing paths")
        return ShowPerformanceMeasurementPathsResult(paths=paths)
