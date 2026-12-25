"""Parse IOS-XE 'show memory fragment' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._memory_allocations import Allocations, allocations
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_memory_fragment import (
        ShowMemoryFragmentResultWithNulls,
    )


class ShowMemoryFragmentResult(TypedDict):
    """Free blocks and allocator program counters by pool."""

    tracekey: str
    free_memory_size: NotRequired[int]
    free_blocks: NotRequired[int]
    allocator_pc_summary: Allocations


@register(OS.CISCO_IOSXE, "show memory fragment")
class ShowMemoryFragmentParser(
    BaseParser[ShowMemoryFragmentResult, "ShowMemoryFragmentResultWithNulls"]
):
    """Read free memory and allocation summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMemoryFragmentResult:
        """Read free memory and allocation summaries."""
        lines = Lines("\n".join(cli_lines(output)))
        trace = lines.expect(r"Tracekey\s*:\s+(\S+)")
        free = lines.expect(
            rf"Free memory size\s*:\s+{NUMBER} Number of free blocks:\s+{NUMBER}"
        )
        summary = allocations(
            list(lines.rows), "Allocator PC Summary for allocated blocks in pool:"
        )
        result = ShowMemoryFragmentResult(
            tracekey=trace[1], allocator_pc_summary=summary
        )
        if free[1]:
            result["free_memory_size"] = int(free[1])
        if free[2]:
            result["free_blocks"] = int(free[2])
        return result
