"""Parse IOS-XE QFP external memory statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_infrastructure_exmem_statistics import (  # noqa: E501
        ShowQfpExmemStatisticsResultWithNulls,
    )

QfpId = Annotated[str, SchemaDoc("QFP number.")]
MemoryName = Annotated[str, SchemaDoc("Memory type name.")]


class Memory(TypedDict, total=False):
    """Memory usage and low water mark."""

    total: int
    in_use: int
    free: int
    lowest_free_water_mark: int


class ShowQfpExmemStatisticsResult(TypedDict):
    """Memory totals for each QFP and memory type."""

    qfps: dict[QfpId, dict[MemoryName, Memory]]


MEMORY_TYPE = r"Type:\s*Name:\s*(\S+),\s*QFP:\s*(\d+)"
_LABELS = {
    "Total": "total",
    "InUse": "in_use",
    "Free": "free",
    "Lowest free water mark": "lowest_free_water_mark",
}


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active infrastructure exmem statistics"
)
class ShowQfpExmemStatisticsParser(
    BaseParser[ShowQfpExmemStatisticsResult, "ShowQfpExmemStatisticsResultWithNulls"]
):
    """Parse QFP external memory statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowQfpExmemStatisticsResult:
        """Read QFP external memory statistics."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("QFP exmem statistics")
        result = ShowQfpExmemStatisticsResult(qfps={})
        for header, body in blocks(list(lines.rows), MEMORY_TYPE):
            if not body:
                raise ValueError(f"Missing memory counters: {header[0]}")
            entry = cast(Memory, labeled_fields(body, _LABELS, set(_LABELS.values())))
            add(result["qfps"].setdefault(header[2], {}), header[1], entry, header[0])
        if not result["qfps"]:
            raise ValueError("Missing QFP memory statistics")
        return result
