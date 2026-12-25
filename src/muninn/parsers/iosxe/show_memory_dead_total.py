"""Parse IOS-XE 'show memory dead total' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, cli_lines, number_fields
from ._memory_allocations import Allocations, allocations
from ._security import NUMBER, Lines
from .show_memory import PoolName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_memory_dead_total import (
        ShowMemoryDeadTotalResultWithNulls,
    )


class Pool(TypedDict):
    """Memory pool with its head address."""

    head: str
    total_bytes: NotRequired[int]
    used_bytes: NotRequired[int]
    free_bytes: NotRequired[int]
    lowest_bytes: NotRequired[int]
    largest_bytes: NotRequired[int]


class ShowMemoryDeadTotalResult(TypedDict):
    """Pool totals and dead process summaries."""

    tracekey: str
    pools: dict[PoolName, Pool]
    dynamic_heap_limit_mb: NotRequired[int]
    dynamic_heap_used_mb: NotRequired[int]
    dead_proc_summary: Allocations


@register(OS.CISCO_IOSXE, "show memory dead total")
class ShowMemoryDeadTotalParser(
    BaseParser[ShowMemoryDeadTotalResult, "ShowMemoryDeadTotalResultWithNulls"]
):
    """Read memory pools and dead process allocations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMemoryDeadTotalResult:
        """Read memory pools and dead process allocations."""
        lines = Lines("\n".join(cli_lines(output)))
        trace = lines.expect(r"Tracekey\s*:\s+(\S+)")
        lines.expect(
            r"Head\s+Total\(b\)\s+Used\(b\)\s+Free\(b\)\s+Lowest\(b\)\s+Largest\(b\)"
        )
        pools: dict[str, Pool] = {}
        while row := lines.take(r"(.+?)\s+([a-fA-F\d]+)" + rf"\s+{NUMBER}" * 5):
            pool = Pool(head=row[2])
            for index, field in enumerate(
                ("total", "used", "free", "lowest", "largest"), 3
            ):
                if row[index]:
                    cast(dict, pool)[field + "_bytes"] = int(row[index])
            add(pools, row[1], pool, row[0])
        if not pools:
            raise ValueError(f"Missing pool: {lines.next_line}")
        heap = lines.take(
            rf"Dynamic heap limit\(MB\)\s+{NUMBER}\s+Use\(MB\)\s+{NUMBER}"
        )
        summary = allocations(list(lines.rows), "Dead Proc Summary for:")
        result = ShowMemoryDeadTotalResult(
            tracekey=trace[1], pools=pools, dead_proc_summary=summary
        )
        if heap:
            cast(dict, result).update(
                number_fields(heap, "dynamic_heap_limit_mb", "dynamic_heap_used_mb")
            )
        return result
