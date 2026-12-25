"""Parse the summary at the top of IOS-XE 'show memory'."""

import re
from io import StringIO
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_memory import ShowMemoryResultWithNulls


PoolName = Annotated[str, SchemaDoc("Memory pool name.")]


class MemoryPool(TypedDict):
    """Pool size and allocator statistics in bytes."""

    total_bytes: int
    used_bytes: int
    free_bytes: int
    lowest_bytes: int
    largest_bytes: int


class ShowMemoryResult(TypedDict):
    """One row per named pool and optional dynamic heap statistics."""

    pools: dict[PoolName, MemoryPool]
    dynamic_heap_limit_mb: NotRequired[int]
    dynamic_heap_used_mb: NotRequired[int]


_HEAD = re.compile(r"(?:0x)?[\da-fA-F]+")


def pool_columns(line: str, *, statistics: bool = False) -> list[str] | None:
    """Read a pool name, optional head address, and five byte counts."""
    # Columns from the right, so a long line never backtracks.
    parts = line.rsplit(None, 6)
    if len(parts) != 7:
        return None
    if statistics:
        if not (_HEAD.fullmatch(parts[1]) or is_placeholder(parts[1])):
            return None
        return parts
    if not _HEAD.fullmatch(parts[1]):
        return None
    if not all(part.isdigit() for part in parts[2:]):
        return None
    return [parts[0], *parts[2:]]


_HEAP = re.compile(r"Dynamic heap limit\(MB\)\s+(\d+)\s+Use\(MB\)\s+(\d+)")


@register(OS.CISCO_IOSXE, "show memory")
class ShowMemoryParser(BaseParser[ShowMemoryResult, "ShowMemoryResultWithNulls"]):
    """Read the pool table without interpreting the following block dump."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMemoryResult:
        """Stop at the end of the summary and discard allocator addresses."""
        result: ShowMemoryResult = {"pools": {}}
        for raw in StringIO(output):
            line = raw.strip()
            if match := pool_columns(line):
                name = match[0]
                if name in result["pools"]:
                    raise ValueError(f"Duplicate pool {name}")
                result["pools"][name] = MemoryPool(
                    total_bytes=int(match[1]),
                    used_bytes=int(match[2]),
                    free_bytes=int(match[3]),
                    lowest_bytes=int(match[4]),
                    largest_bytes=int(match[5]),
                )
            elif heap := _HEAP.fullmatch(line):
                result["dynamic_heap_limit_mb"] = int(heap[1])
                result["dynamic_heap_used_mb"] = int(heap[2])
                break
            elif result["pools"] and line:
                break
        if not result["pools"]:
            raise ValueError("No memory pool summary")
        return result
