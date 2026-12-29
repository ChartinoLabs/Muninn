"""Parse Fortinet FortiOS 'diagnose sys top' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.fortinet_fortios._fortios_fields import (
    COUNTER,
    insert,
    lines,
    match_row,
    read_fields,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.diagnose_sys_top import (
        DiagnoseSysTopResultWithNulls,
    )

Pid = Annotated[str, SchemaDoc("Process ID.")]


class Process(TypedDict, total=False):
    """One process with its state and optional scheduling marker."""

    name: Required[str]
    state: str
    priority: str
    cpu_percent: float
    memory_percent: float


class DiagnoseSysTopResult(TypedDict, total=False):
    """Run time, CPU and memory summary, and process snapshot."""

    run_time: Required[str]
    user: int
    nice: int
    system: int
    idle: int
    io_wait: int
    hardware_interrupt: int
    software_interrupt: int
    steal: int
    total_memory: int
    free_memory: int
    processes: Required[dict[Pid, Process]]


_SUMMARY = (
    r"(\S+)U, (\S+)N, (\S+)S, (\S+)I, (\S+)WA, (\S+)HI, "
    r"(\S+)SI, (\S+)ST; (\S+)T, (\S+)F"
)
_SUMMARY_FIELDS = (
    "user",
    "nice",
    "system",
    "idle",
    "io_wait",
    "hardware_interrupt",
    "software_interrupt",
    "steal",
    "total_memory",
    "free_memory",
)
_PERCENT = rf"(?:{COUNTER}|\d+\.\d+)"
_PROCESS = (
    rf"(\S+)\s+(\d+)\s+(\S+)(?:\s+([^\d\s-]))?\s+({_PERCENT})(?:\s+({_PERCENT}))?"
)


@register(OS.FORTINET_FORTIOS, "diagnose sys top")
class DiagnoseSysTopParser(
    BaseParser[DiagnoseSysTopResult, "DiagnoseSysTopResultWithNulls"]
):
    """Parse 'diagnose sys top'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DiagnoseSysTopResult:
        """Read utilization and processes by PID."""
        rows = lines(output, unwrap=True)
        if len(rows) < 3:
            raise ValueError(f"Incomplete process snapshot: {rows}")
        runtime = match_row(r"Run Time:\s+(.+)", rows[0])[1]
        result = DiagnoseSysTopResult(run_time=runtime, processes={})
        read_fields(
            cast(dict, result),
            DiagnoseSysTopResult,
            _SUMMARY_FIELDS,
            match_row(_SUMMARY, rows[1]).groups(),
            rows[1],
        )
        for row in rows[2:]:
            process = match_row(_PROCESS, row)
            name, pid, state, priority, cpu, memory = process.groups()
            # Utilization columns occupy eight characters each after the state.
            if memory is None and process.start(5) - process.end(3) > 10:
                memory, cpu = cpu, None
            entry = Process(name=name)
            read_fields(
                cast(dict, entry),
                Process,
                ("state", "priority", "cpu_percent", "memory_percent"),
                (state, priority, cpu, memory),
                row,
            )
            insert(result["processes"], pid, entry, row)
        return result
