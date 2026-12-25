"""Parse IOS-XE 'show memory statistics' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import is_placeholder, sparse_row, system_lines
from .show_memory import PoolName, pool_columns

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_memory_statistics import (
        ShowMemoryStatisticsResultWithNulls,
    )


class PoolStatistics(TypedDict):
    """Pool head address and reported byte counts."""

    head: NotRequired[str]
    total_bytes: NotRequired[int]
    used_bytes: NotRequired[int]
    free_bytes: NotRequired[int]
    lowest_bytes: NotRequired[int]
    largest_bytes: NotRequired[int]


class ShowMemoryStatisticsResult(TypedDict):
    """Trace key and pool statistics by name."""

    tracekey: NotRequired[str]
    pools: dict[PoolName, PoolStatistics]


_HEADER = "Head Total(b) Used(b) Free(b) Lowest(b) Largest(b)".split()
_COUNTS = ("total_bytes", "used_bytes", "free_bytes", "lowest_bytes", "largest_bytes")


def _statistics(line: str, pools: dict[str, PoolStatistics]) -> None:
    parts = pool_columns(
        sparse_row(line, (10, 22, 34, 46, 58, 70)).strip(), statistics=True
    )
    if not parts or parts[0] in pools:
        raise ValueError(f"Invalid or duplicate pool: {line}")
    name, head, *counts = parts
    values: dict = {}
    if not is_placeholder(head):
        values["head"] = head
    for key, value in zip(_COUNTS, counts, strict=True):
        if is_placeholder(value):
            continue
        if not value.isdecimal():
            raise ValueError(f"Invalid pool count: {line}")
        values[key] = int(value)
    pools[name] = cast(PoolStatistics, values)


@register(OS.CISCO_IOSXE, "show memory statistics")
class ShowMemoryStatisticsParser(
    BaseParser[ShowMemoryStatisticsResult, "ShowMemoryStatisticsResultWithNulls"]
):
    """Read the statistics table without the allocator dump of 'show memory'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMemoryStatisticsResult:
        """Keep pool heads even when the optional trace key is missing."""
        result = ShowMemoryStatisticsResult(pools={})
        lines = system_lines(output, cls.command, aligned=True)
        if lines and (trace := re.fullmatch(r"Tracekey\s*:\s*(\S*)", lines[0].strip())):
            lines.pop(0)
            if not is_placeholder(trace[1]):
                result["tracekey"] = trace[1]
        if not lines or lines[0].split() != _HEADER:
            raise ValueError(f"Invalid memory header: {lines[:1]}")
        for line in lines[1:]:
            _statistics(line, result["pools"])
        if not result["pools"]:
            raise ValueError("No memory pool summary")
        return result
