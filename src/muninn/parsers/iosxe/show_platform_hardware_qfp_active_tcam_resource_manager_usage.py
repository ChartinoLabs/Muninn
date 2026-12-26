"""Parse IOS-XE QFP TCAM resource manager usage."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_tcam_resource_manager_usage import (  # noqa: E501
        ShowQfpActiveTcamResourceManagerUsageResultWithNulls,
    )


RegionWidth = Annotated[str, SchemaDoc("TCAM region width in bits.")]
RegionName = Annotated[str, SchemaDoc("TCAM region name.")]


class Region(TypedDict, total=False):
    """Entry and cell usage for one region."""

    cells_per_entry: int
    current_entries_used: int
    current_used_cell_entries: int
    current_free_cell_entries: int


class TotalUsage(TypedDict):
    """Reported cell totals and threshold status."""

    name: str
    total_regions: NotRequired[int]
    used_cell_entries: NotRequired[int]
    free_cell_entries: NotRequired[int]
    threshold_status: NotRequired[str]


class ShowQfpActiveTcamResourceManagerUsageResult(TypedDict):
    """Regions by width and name, with the reported TCAM totals."""

    regions: dict[RegionWidth, dict[RegionName, Region]]
    total_tcam_cell_usage: NotRequired[TotalUsage]


def _region(lines: Lines, width: str) -> Region:
    entry = Region()
    if (value := lines.number(r"Number of cells per entry\s*:\s*(.+)")) is not None:
        entry["cells_per_entry"] = value
    if (
        value := lines.number(rf"Current {width} bits? entries used\s*:\s*(.+)")
    ) is not None:
        entry["current_entries_used"] = value
    if (value := lines.number(r"Current used cell entries\s*:\s*(.+)")) is not None:
        entry["current_used_cell_entries"] = value
    if (value := lines.number(r"Current free cell entries\s*:\s*(.+)")) is not None:
        entry["current_free_cell_entries"] = value
    return entry


def _totals(lines: Lines) -> TotalUsage:
    lines.expect("-+")
    total = TotalUsage(name=lines.expect(r"Name\s*:\s*(.+)")[1])
    if (value := lines.number(r"Total number of regions\s*:\s*(.+)")) is not None:
        total["total_regions"] = value
    if (value := lines.number(r"Total tcam used cell entries\s*:\s*(.+)")) is not None:
        total["used_cell_entries"] = value
    if (value := lines.number(r"Total tcam free cell entries\s*:\s*(.+)")) is not None:
        total["free_cell_entries"] = value
    if status := lines.value(r"Threshold status\s*:\s*(.+)"):
        total["threshold_status"] = status
    return total


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active tcam resource-manager usage"
)
class ShowQfpActiveTcamResourceManagerUsageParser(
    BaseParser[
        ShowQfpActiveTcamResourceManagerUsageResult,
        "ShowQfpActiveTcamResourceManagerUsageResultWithNulls",
    ]
):
    """Parse QFP TCAM resource manager usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowQfpActiveTcamResourceManagerUsageResult:
        """Read QFP TCAM resource manager usage."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("QFP TCAM Usage Information")
        result = ShowQfpActiveTcamResourceManagerUsageResult(regions={})
        while row := lines.take(r"(\d+) Bit Region Information"):
            lines.expect("-+")
            name = lines.expect(r"Name\s*:\s*(.+)")
            regions = result["regions"].setdefault(row[1], {})
            add(regions, name[1], _region(lines, row[1]), name[0])
        if lines.take("Total TCAM Cell Usage Information"):
            result["total_tcam_cell_usage"] = _totals(lines)
        lines.finish()
        if not result["regions"]:
            raise ValueError("Missing QFP TCAM regions")
        return result
