"""Parse ISE memory usage from show memory."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_memory import ShowMemoryResultWithNulls


class MemoryRow(TypedDict):
    """The Mem row of the free command, in kB."""

    total_kb: int
    used_kb: int
    free_kb: int
    shared_kb: int
    buff_cache_kb: int
    available_kb: int


class SwapRow(TypedDict):
    """The Swap row of the free command, in kB."""

    total_kb: int
    used_kb: int
    free_kb: int


class ShowMemoryResult(TypedDict):
    """Memory totals in kB and the rows of the free command."""

    total_memory_kb: NotRequired[int]
    free_memory_kb: NotRequired[int]
    cached_kb: NotRequired[int]
    swap_cached_kb: NotRequired[int]
    memory: NotRequired[MemoryRow]
    swap: NotRequired[SwapRow]


# The first line also carries the "memory" heading: "memory total memory:  32639148 kB".
_TOTAL_RE = re.compile(
    r"^\s*(?:memory\s+)?(?P<label>total memory|free memory|cached|swap-cached):"
    r"\s+(?P<kb>\d+)\s+kB\s*$"
)
_MEM_RE = re.compile(
    r"^\s*Mem:\s+(?P<total>\d+)\s+(?P<used>\d+)\s+(?P<free>\d+)\s+(?P<shared>\d+)"
    r"\s+(?P<buff>\d+)\s+(?P<avail>\d+)\s*$"
)
_SWAP_RE = re.compile(r"^\s*Swap:\s+(?P<total>\d+)\s+(?P<used>\d+)\s+(?P<free>\d+)\s*$")


@register(OS.CISCO_ISE, "show memory")
class ShowMemoryParser(BaseParser[ShowMemoryResult, "ShowMemoryResultWithNulls"]):
    """Read total, free, cached and swap-cached memory and the free command rows."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMemoryResult:
        """Collect the labelled totals, then the Mem and Swap rows."""
        result = ShowMemoryResult()
        for line in output.splitlines():
            if match := _TOTAL_RE.match(line):
                kb = int(match["kb"])
                label = match["label"]
                if label == "total memory":
                    result["total_memory_kb"] = kb
                elif label == "free memory":
                    result["free_memory_kb"] = kb
                elif label == "cached":
                    result["cached_kb"] = kb
                else:
                    result["swap_cached_kb"] = kb
            elif match := _MEM_RE.match(line):
                result["memory"] = MemoryRow(
                    total_kb=int(match["total"]),
                    used_kb=int(match["used"]),
                    free_kb=int(match["free"]),
                    shared_kb=int(match["shared"]),
                    buff_cache_kb=int(match["buff"]),
                    available_kb=int(match["avail"]),
                )
            elif match := _SWAP_RE.match(line):
                result["swap"] = SwapRow(
                    total_kb=int(match["total"]),
                    used_kb=int(match["used"]),
                    free_kb=int(match["free"]),
                )
        if not result:
            raise ValueError("No memory figures in the output")
        return result
