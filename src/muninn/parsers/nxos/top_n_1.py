"""Parse NX-OS process snapshot."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines
from muninn.parsers.nxos._multicast import COUNT, DECIMAL, present
from muninn.parsers.nxos._routing import MISSING, row_fields
from muninn.parsers.nxos._tables import number_or_word
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.top_n_1 import TopN1ResultWithNulls


ProcessId = Annotated[str, SchemaDoc("Process ID.")]


class Process(TypedDict, total=False):
    """Process sizes retain any printed suffix."""

    user: str
    priority: int | str
    nice: int
    virt: int | str
    res: int | str
    shr: int | str
    state: str
    cpu_percent: float
    memory_percent: float
    time_plus: str
    command: str


class Tasks(TypedDict, total=False):
    """Task counts by state."""

    total: int
    running: int
    sleeping: int
    stopped: int
    zombie: int


class Cpu(TypedDict, total=False):
    """CPU time percentages by category."""

    us: float
    sy: float
    ni: float
    id: float
    wa: float
    hi: float
    si: float
    st: float


class Memory(TypedDict, total=False):
    """Memory or swap usage with units as printed."""

    total_mib: float
    free_mib: float
    used_mib: float
    buff_cache_mib: float
    available_memory_mib: float
    total_k: int
    used_k: int
    free_k: int
    buffers_k: int
    cached_k: int


class TopN1Result(TypedDict):
    """System snapshot and process table."""

    time: str
    uptime: str
    users: int
    load_average: list[float]
    tasks: Tasks
    cpu_percent: Cpu
    memory: Memory
    swap: Memory
    processes: dict[ProcessId, Process]


_STATUS = re.compile(
    r"top - (\S+) up\s+(.+),\s+(\d+) users?,\s+load average: "
    r"(\d+(?:\.\d+)?(?:, \d+(?:\.\d+)?){2})"
)
_TASKS = re.compile(
    rf"Tasks:\s+({COUNT}) total,\s+({COUNT}) running,\s+({COUNT}) sleeping,\s+"
    rf"({COUNT}) stopped,\s+({COUNT}) zombie"
)
_CPU = re.compile(
    r"%?Cpu\(s\):\s+"
    + r",\s+".join(rf"({DECIMAL})[ %]" + field for field in Cpu.__annotations__)
)
_HEADER = "PID USER PR NI VIRT RES SHR S %CPU %MEM TIME+ COMMAND"


_PROCESS = re.compile(
    r"(\d+)\s+(?P<user>\S+)\s+(?P<priority>\S+)\s+(?P<nice>\S+)\s+"
    r"(?P<virt>\S+)\s+(?P<res>\S+)\s+(?P<shr>\S+)\s+(?P<state>\S+)\s+"
    r"(?P<cpu_percent>\S+)\s+(?P<memory_percent>\S+)\s+(?P<time_plus>\S+)"
    r"(?:\s+(?P<command>.+))?"
)


def _memory(row: str, label: str) -> Memory:
    mib = row.startswith("MiB ")
    if mib:
        last = r"buff/cache" if label == "Mem" else "avail Mem"
        pattern = (
            rf"MiB {label}\s*:\s+({DECIMAL}) total,\s+"
            rf"({DECIMAL}) free,\s+({DECIMAL}) used[.,]\s+({DECIMAL}) {last}"
        )
        keys = (
            "total_mib",
            "free_mib",
            "used_mib",
            "buff_cache_mib" if label == "Mem" else "available_memory_mib",
        )
    else:
        last = "buffers" if label == "Mem" else "cached"
        size = rf"(?:(\d+)k|{MISSING}k?)"
        pattern = (
            rf"{label}:\s+{size} total,\s+{size} used,\s+"
            rf"{size} free,\s+{size} {last}"
        )
        keys = ("total_k", "used_k", "free_k", last + "_k")
    if not (m := re.fullmatch(pattern, row)):
        raise ValueError(f"Invalid {label} statistics: {row}")
    return cast(
        Memory,
        {
            key: (float(value) if mib else int(value))
            for key, value in zip(keys, m.groups(), strict=True)
            if present(value)
        },
    )


def _process_row(row: str, ends: tuple[int, ...]) -> str:
    if len(row[: ends[-1]].split()) >= len(ends) or len(row) < ends[-2]:
        return row.strip()
    # Fill gaps only inside the fixed-width columns, leaving COMMAND intact.
    cells = [
        row[start:end].strip() for start, end in zip((0, *ends[:-1]), ends, strict=True)
    ]
    if any(" " in cell for cell in cells):
        return row.strip()
    return " ".join([*(cell or "-" for cell in cells), row[ends[-1] :]]).rstrip()


def _processes(rows: list[str]) -> dict[str, Process]:
    processes: dict[str, Process] = {}
    columns = list(re.finditer(r"\S+", rows[0]))
    ends = (*(m.end() for m in columns[:10]), columns[-1].start())
    for row in rows[1:]:
        if not (match := _PROCESS.fullmatch(_process_row(row, ends))):
            raise ValueError(f"Invalid process: {row}")
        entry = cast(
            Process,
            row_fields(
                match,
                priority=number_or_word,
                nice=int,
                virt=number_or_word,
                res=number_or_word,
                shr=number_or_word,
                cpu_percent=float,
                memory_percent=float,
            ),
        )
        insert(processes, match[1], entry, row)
    if not processes:
        raise ValueError("Missing top processes")
    return processes


@register(OS.CISCO_NXOS, "top -n 1")
class TopN1Parser(BaseParser[TopN1Result, "TopN1ResultWithNulls"]):
    """Parse process snapshot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> TopN1Result:
        """Parse the CLI output."""
        rows = list(lines(output, "top -n 1", keep_indent=True))
        if len(rows) < 6 or " ".join(rows[5].split()) != _HEADER:
            raise ValueError(f"Invalid top headings: {rows[:6]}")
        if not (status := _STATUS.fullmatch(rows[0])):
            raise ValueError(f"Invalid status: {rows[0]}")
        if not (tasks := _TASKS.fullmatch(rows[1])):
            raise ValueError(f"Invalid task counts: {rows[1]}")
        if not (cpu := _CPU.fullmatch(rows[2])):
            raise ValueError(f"Invalid CPU percentages: {rows[2]}")
        return TopN1Result(
            time=status[1],
            uptime=status[2],
            users=int(status[3]),
            load_average=[float(v) for v in status[4].split(",")],
            tasks=cast(
                Tasks,
                counts(tuple(Tasks.__annotations__), list(tasks.groups()), rows[1]),
            ),
            cpu_percent=cast(
                Cpu,
                {
                    k: float(v)
                    for k, v in zip(Cpu.__annotations__, cpu.groups(), strict=True)
                    if present(v)
                },
            ),
            memory=_memory(rows[3], "Mem"),
            swap=_memory(rows[4], "Swap"),
            processes=_processes(rows[5:]),
        )
