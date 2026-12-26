"""Parse IOS-XE QFP firewall memory usage."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder, number_fields
from ._qfp_datapath import count_fields
from ._security import NUMBER, Lines
from .show_platform_hardware_qfp_active_feature_alg_memory import pool_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_feature_firewall_memory import (
        ShowQfpFirewallMemoryResultWithNulls,
    )

ChunkPool = Annotated[str, SchemaDoc("Firewall chunk pool name.")]
TableName = Annotated[str, SchemaDoc("Firewall table name.")]


class Pool(TypedDict, total=False):
    """Chunk allocation and sizing."""

    allocated: int
    total_free: int
    init_num: int
    low_wat: int
    increment: int
    elem_sz: int


class History(TypedDict, total=False):
    """Chunk usage history."""

    inuse: int
    allocated: int
    freed: int
    alloc_fail: int


class Table(TypedDict):
    """Firewall table address and size."""

    address: str
    size: NotRequired[int]


class Persona(TypedDict, total=False):
    """Firewall persona resources and session counters."""

    timer_tbl_address: str
    entries: int
    num_tbls: int
    stagger: int
    hostdb_mtx_lock_address: str
    uncreated_sessions_due_to_max_session_limit: int
    agg_age_sess_teardown_halfopen: int
    agg_age_sess_teardown_non_halfopen: int
    hostdb_clear_session_stopped: int


class ShowQfpFirewallMemoryResult(TypedDict):
    """Pools, history, tables, and firewall persona counters."""

    chunk_pools: dict[ChunkPool, Pool]
    total_history: dict[ChunkPool, History]
    tables: dict[TableName, Table]
    persona: NotRequired[Persona]
    threads: NotRequired[int]
    cpu_complexes: NotRequired[int]


def _pools(lines: Lines) -> dict[str, Pool]:
    heading = lines.expect(
        r"Chunk-Pool\s+Allocated\s+Total_Free\s+Init-Num\s+Low_Wat\s+Increment\s+Elem_sz"
    )
    lines.expect("-+")
    pools: dict[str, Pool] = {}
    while not lines.take("-+Total History-+"):
        row = pool_row(lines, heading[0])
        pool = cast(
            Pool,
            count_fields(
                row.groups()[1:],
                "allocated",
                "total_free",
                "init_num",
                "low_wat",
                "increment",
                "elem_sz",
            ),
        )
        add(pools, row[1], pool, row[0])
    return pools


def _history(lines: Lines) -> dict[str, History]:
    heading = lines.expect(r"Chunk-Pool\s+Inuse\s+\|Allocated\s+Freed\s+Alloc_Fail\|")
    lines.expect("-+")
    history: dict[str, History] = {}
    while not lines.take(r"Table-Name\s+Address\s+Size"):
        row = pool_row(lines, heading[0])
        entry = cast(
            History,
            count_fields(row.groups()[1:], "inuse", "allocated", "freed", "alloc_fail"),
        )
        add(history, row[1], entry, row[0])
    return history


def _persona(lines: Lines) -> Persona:
    fields: dict[str, object] = {}
    if row := lines.take(
        rf"FW persona timer tbl address (\S+) entries:\s*{NUMBER} "
        rf"num_tbls {NUMBER} stagger {NUMBER},"
    ):
        if not is_placeholder(row[1]):
            fields["timer_tbl_address"] = row[1]
        fields.update(count_fields(row.groups()[1:], "entries", "num_tbls", "stagger"))
    if lock := lines.value(r"FW persona hostdb mtx \(lock address\):\s*(\S+)"):
        fields["hostdb_mtx_lock_address"] = lock
    if row := lines.take(
        rf"FW persona un-created sessions due to max session limit:\s*{NUMBER}"
    ):
        fields.update(number_fields(row, "uncreated_sessions_due_to_max_session_limit"))
    if row := lines.take(
        rf"FW persona agg-age sess teardown halfopen:\s*{NUMBER}, "
        rf"non-halfopen:\s*{NUMBER}"
    ):
        fields.update(
            number_fields(
                row,
                "agg_age_sess_teardown_halfopen",
                "agg_age_sess_teardown_non_halfopen",
            )
        )
    if row := lines.take(
        rf"FW persona number of times hostdb clear session stopped:\s*{NUMBER}"
    ):
        fields.update(number_fields(row, "hostdb_clear_session_stopped"))
    return cast(Persona, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<processor>\S+) feature firewall "
    r"memory",
    doc_template="show platform hardware qfp <processor> feature firewall memory",
)
class ShowQfpFirewallMemoryParser(
    BaseParser[ShowQfpFirewallMemoryResult, "ShowQfpFirewallMemoryResultWithNulls"]
):
    """Parse QFP firewall memory usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpFirewallMemoryResult:
        """Read QFP firewall memory usage."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("==FW memory info==")
        pools = _pools(lines)
        history = _history(lines)
        lines.expect("-+")
        result = ShowQfpFirewallMemoryResult(
            chunk_pools=pools, total_history=history, tables={}
        )
        while row := lines.take(rf"(\S+)\s+(0x[\da-fA-F]+)\s+{NUMBER}"):
            table = Table(address=row[2])
            if row[3]:
                table["size"] = int(row[3])
            add(result["tables"], row[1], table, row[0])
        if lines.next_line.startswith("FW persona "):
            result["persona"] = _persona(lines)
        if row := lines.take(
            rf"FW total number of thread:\s*{NUMBER}, number of cpu complex:\s*{NUMBER}"
        ):
            if row[1]:
                result["threads"] = int(row[1])
            if row[2]:
                result["cpu_complexes"] = int(row[2])
        # The recording includes a clock marker after the closing prompt.
        if lines.take(r"[\w.-]+#"):
            lines.expect(r"--- \d\d:\d\d:\d\d ---")
        lines.finish()
        return result
