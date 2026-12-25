"""Parser for 'show processes top once' on Arista EOS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.parsers.linux import top
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_processes_top_once import (
        ShowProcessesTopOnceResultWithNulls,
    )


class LegacyMemorySummary(TypedDict):
    """Memory usage in the indicated unit on older versions of top."""

    total: int
    used: int
    free: int
    buffers: int


class LegacySwapSummary(TypedDict):
    """Swap and cache sizes in the indicated unit."""

    total: int
    used: int
    free: int
    cached: int


class ProcessEntry(TypedDict):
    """Process details with the original scaling suffixes on memory sizes."""

    user: str
    priority: NotRequired[str]
    nice: NotRequired[int]
    virtual_mem: NotRequired[str]
    resident_mem: NotRequired[str]
    shared_mem: NotRequired[str]
    status: str
    cpu_percent: NotRequired[float]
    mem_percent: NotRequired[float]
    time: str
    command: str


class ShowProcessesTopOnceResult(TypedDict):
    """One snapshot of resource usage and processes by PID."""

    current_time: str
    uptime: str
    users: int
    load_avg_1: float
    load_avg_5: float
    load_avg_15: float
    tasks: top.TasksSummary
    cpu: top.CpuSummary
    memory_mib: NotRequired[top.MemorySummary]
    swap_mib: NotRequired[top.SwapSummary]
    memory_kib: NotRequired[LegacyMemorySummary]
    swap_kib: NotRequired[LegacySwapSummary]
    memory_k: NotRequired[LegacyMemorySummary]
    swap_k: NotRequired[LegacySwapSummary]
    processes: dict[top.ProcessId, ProcessEntry]


_MEMORY = re.compile(
    r"Mem:\s+(\d+)(?P<unit>k?) total,\s+(\d+)(?P=unit) used,"
    r"\s+(\d+)(?P=unit) free,\s+(\d+)(?P=unit) buffers"
)
_SWAP = re.compile(
    r"Swap:\s+(\d+)(?P<unit>k?) total,\s+(\d+)(?P=unit) used,"
    r"\s+(\d+)(?P=unit) free,\s+(\d+)(?P=unit) cached"
)
_COLUMNS = "PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND"


def _add_memory(result: ShowProcessesTopOnceResult, mem: str, swap: str) -> None:
    if mem.startswith("MiB"):
        memory_mib = top._parse_memory(mem)
        swap_mib = top._parse_swap(swap)
        if (
            memory_mib is None
            or swap_mib is None
            or not top._MEM_RE.fullmatch(mem)
            or not top._SWAP_RE.fullmatch(swap)
        ):
            raise ValueError(f"Invalid memory summary: {mem}\n{swap}")
        result["memory_mib"] = memory_mib
        result["swap_mib"] = swap_mib
        return
    # KiB precedes the label, while legacy k follows each value.
    kib = mem.startswith("KiB ")
    unit = "" if kib else "k"
    m = _MEMORY.fullmatch(mem.removeprefix("KiB "))
    s = _SWAP.fullmatch(swap.removeprefix("KiB "))
    if not m or not s or kib != swap.startswith("KiB "):
        raise ValueError(f"Invalid memory summary: {mem}\n{swap}")
    if m["unit"] != unit or s["unit"] != unit:
        raise ValueError(f"Inconsistent memory units: {mem}\n{swap}")
    memory = LegacyMemorySummary(
        total=int(m[1]), used=int(m[3]), free=int(m[4]), buffers=int(m[5])
    )
    swap_values = LegacySwapSummary(
        total=int(s[1]), used=int(s[3]), free=int(s[4]), cached=int(s[5])
    )
    if kib:
        result["memory_kib"] = memory
        result["swap_kib"] = swap_values
    else:
        result["memory_k"] = memory
        result["swap_k"] = swap_values


def _process(line: str) -> ProcessEntry:
    _, user, pr, ni, virt, res, shr, status, cpu, mem, time, command = line.split(
        maxsplit=11
    )
    entry = ProcessEntry(user=user, status=status, time=time, command=command)
    if populated(pr):
        entry["priority"] = pr
    if populated(ni):
        entry["nice"] = int(ni)
    if populated(virt):
        entry["virtual_mem"] = virt
    if populated(res):
        entry["resident_mem"] = res
    if populated(shr):
        entry["shared_mem"] = shr
    if populated(cpu):
        entry["cpu_percent"] = float(cpu)
    if populated(mem):
        entry["mem_percent"] = float(mem)
    return entry


def _processes(lines: list[str]) -> dict[str, ProcessEntry]:
    processes: dict[str, ProcessEntry] = {}
    for line in lines:
        try:
            pid = line.split(maxsplit=1)[0]
            if not pid.isdecimal() or pid in processes:
                raise ValueError("Invalid or duplicate PID")
            processes[pid] = _process(line)
        except ValueError as exc:
            raise ValueError(f"Invalid or duplicate process: {line}") from exc
    return processes


@register(OS.ARISTA_EOS, "show processes top once")
class ShowProcessesTopOnceParser(
    BaseParser[ShowProcessesTopOnceResult, "ShowProcessesTopOnceResultWithNulls"]
):
    """Parse the EOS process snapshot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProcessesTopOnceResult:
        """Read the five summary lines and the process table."""
        lines = [line.strip() for line in cli_lines(output, cls.command)]
        if len(lines) < 6:
            raise ValueError(f"Incomplete top output: {output}")
        header = top._parse_header(lines[0])
        tasks = top._parse_tasks(lines[1])
        # Older top prints the percent sign after each number.
        cpu_line = "%" + lines[2].lstrip("%").replace("%", " ")
        cpu = top._parse_cpu(cpu_line)
        if (
            header is None
            or tasks is None
            or cpu is None
            or not top._HEADER_RE.fullmatch(lines[0])
            or not top._TASKS_RE.fullmatch(lines[1])
            or not top._CPU_RE.fullmatch(cpu_line)
        ):
            raise ValueError(f"Invalid top summary: {lines[:3]}")
        if " ".join(lines[5].split()) != _COLUMNS:
            raise ValueError(f"Invalid process header: {lines[5]}")
        result = ShowProcessesTopOnceResult(
            **header, tasks=tasks, cpu=cpu, processes=_processes(lines[6:])
        )
        _add_memory(result, lines[3], lines[4])
        return result
