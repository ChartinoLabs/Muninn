"""Parse IOS-XE QFP datapath packet memory usage."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder
from ._qfp_datapath import count_fields, read_counts, read_row
from ._security import NUMBER, PLACEHOLDER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_infrastructure_sw_pktmem import (  # noqa: E501
        ShowQfpDatapathSwPktmemResultWithNulls,
    )


PoolSize = Annotated[str, SchemaDoc("B4Q pool size.")]
PoolName = Annotated[str, SchemaDoc("PMD buffer pool name.")]
BufferType = Annotated[str, SchemaDoc("Egress buffer pool type.")]


class PmdPool(TypedDict, total=False):
    """PMD buffer availability and utilization."""

    buffer_size: int
    free: int
    total: int
    util_percent: int


class B4qPool(TypedDict, total=False):
    """Global and local B4Q buffer counts for a pool size."""

    lock: int
    overrun: int
    global_free: int
    local_free: int
    total: int
    util_percent: int


class ShowQfpDatapathSwPktmemResult(TypedDict, total=False):
    """Free counts, egress pool state, and packet buffer usage."""

    packet_memory_free_count: int
    packet_burst_buffer_free_count: int
    egress_buffer_pool_oor_state: dict[BufferType, str]
    pmd_pool: PmdPool
    b4q_pools: dict[PoolSize, B4qPool]
    b4q_total_packet_memory: int
    b4q_total_buffer_size: int
    pmd_buffers: dict[PoolName, PmdPool]


_UTIL = rf"(?:(\d+)%|{PLACEHOLDER}%?)"


def _states(rows: deque[str]) -> dict[str, str]:
    read_row(rows, r"Egress buffer pool OOR \(out of resources\) state:")
    states: dict[str, str] = {}
    while rows and re.match(r"\S+\s*:", rows[0]):
        state = read_row(rows, r"(\S+)\s*: (.+)")
        add(states, state[1], state[2], state[0])
    return {k: v for k, v in states.items() if not is_placeholder(v)}


def _b4q_pools(rows: deque[str]) -> dict[str, B4qPool]:
    pools: dict[str, B4qPool] = {}
    while rows and rows[0].startswith("B4Q pool"):
        row = read_row(
            rows,
            rf"B4Q pool size (\d+) lock {NUMBER} overrun {NUMBER} glb free {NUMBER} "
            rf"lcl free {NUMBER} tot {NUMBER} util {_UTIL}",
        )
        pool = cast(
            B4qPool,
            count_fields(
                row.groups()[1:],
                "lock",
                "overrun",
                "global_free",
                "local_free",
                "total",
                "util_percent",
            ),
        )
        add(pools, row[1], pool, row[0])
    return pools


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active datapath infrastructure sw-pktmem",
)
class ShowQfpDatapathSwPktmemParser(
    BaseParser[ShowQfpDatapathSwPktmemResult, "ShowQfpDatapathSwPktmemResultWithNulls"]
):
    """Parse QFP datapath packet memory usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathSwPktmemResult:
        """Read datapath packet memory usage from the CLI output."""
        rows = deque(cli_lines(output))
        result = cast(
            ShowQfpDatapathSwPktmemResult,
            read_counts(
                rows,
                (rf"Packet memory free count {NUMBER}", "packet_memory_free_count"),
                (
                    rf"Packet burst buffer free count {NUMBER}",
                    "packet_burst_buffer_free_count",
                ),
            ),
        )
        if rows and rows[0].startswith("Egress"):
            result["egress_buffer_pool_oor_state"] = _states(rows)
        fields = ("buffer_size", "free", "total", "util_percent")
        if rows and rows[0].startswith("PMD pool"):
            pmd = read_row(
                rows,
                rf"PMD pool buffer size {NUMBER}, free {NUMBER} of {NUMBER}, "
                rf"util {_UTIL}",
            )
            result["pmd_pool"] = cast(PmdPool, count_fields(pmd.groups(), *fields))
        if pools := _b4q_pools(rows):
            result["b4q_pools"] = pools
        totals = read_counts(
            rows,
            (rf"B4Q total packet memory {NUMBER}", "b4q_total_packet_memory"),
            (rf"B4Q total buffer size {NUMBER}", "b4q_total_buffer_size"),
        )
        while rows:
            row = read_row(
                rows,
                rf"PMD buffer size {NUMBER} free {NUMBER} tot {NUMBER} util {_UTIL} "
                r"\(pool (\S+)\)",
            )
            values = count_fields(row.groups()[:4], *fields)
            add(
                result.setdefault("pmd_buffers", {}),
                row[5],
                cast(PmdPool, values),
                row[0],
            )
        return {**result, **totals}
