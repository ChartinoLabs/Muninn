"""Parse NX-OS process memory with full command lines."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import MISSING, row_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_processes_memory import (
        ShowSystemInternalProcessesMemoryResultWithNulls,
    )


ProcessId = Annotated[str, SchemaDoc("Process ID.")]


class Process(TypedDict, total=False):
    """Memory statistics and command line for one process."""

    tty: str
    stat: str
    time: str
    majflt: int
    trs: int
    rss: int
    vsz: int
    memory_percent: float
    command: str


class ShowSystemInternalProcessesMemoryResult(TypedDict):
    """Process memory by PID."""

    processes: dict[ProcessId, Process]


_ROW = re.compile(
    r"(\d+)\s+(?P<tty>\S+)\s+(?P<stat>\S+)\s+"
    rf"(?P<time>[\d-]+:\d+:\d+|{MISSING})\s+"
    r"(?P<majflt>\S+)\s+(?P<trs>\S+)\s+(?P<rss>\S+)\s+(?P<vsz>\S+)\s+"
    rf"(?P<memory_percent>\d+(?:\.\d+)?|{MISSING})(?:\s+(?P<command>.+))?"
)


def _padded_process(row: str, ends: tuple[int, ...]) -> re.Match[str] | None:
    # ps widens numeric fields to fit large values. Measure from the PID,
    # allowing a few extra characters before the full command line.
    pid = row.split()[0]
    cells = [""] * len(ends)
    for token in re.compile(r"\S+").finditer(row, len(pid)):
        offset = token.end() - len(pid)
        if token.start() - len(pid) > ends[-1]:
            cells.append(row[token.start() :])
            break
        index = min(range(len(ends)), key=lambda i: abs(ends[i] - offset))
        if cells[index] or abs(ends[index] - offset) > 3:
            return None
        cells[index] = token[0]
    if not any(cells[3:8]):
        return None
    return _ROW.fullmatch(" ".join([pid, *(c or "-" for c in cells)]))


@register(OS.CISCO_NXOS, "show system internal processes memory")
class ShowSystemInternalProcessesMemoryParser(
    BaseParser[
        ShowSystemInternalProcessesMemoryResult,
        "ShowSystemInternalProcessesMemoryResultWithNulls",
    ]
):
    """Parse process memory with full command lines."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalProcessesMemoryResult:
        """Parse the CLI output."""
        rows = lines(output, "show system internal processes memory")
        header = next(rows, "")
        if (
            " ".join(header.split())
            != "PID TTY STAT TIME MAJFLT TRS RSS VSZ %MEM COMMAND"
        ):
            raise ValueError(f"Invalid process heading: {header}")
        processes: dict[str, Process] = {}
        columns = list(re.finditer(r"\S+", header))
        ends = tuple(m.end() - columns[0].end() for m in columns[1:-1])
        for row in rows:
            m = _ROW.fullmatch(row) or _padded_process(row, ends)
            if not m:
                raise ValueError(f"Invalid process: {row}")
            process = cast(
                Process,
                row_fields(
                    m, majflt=int, trs=int, rss=int, vsz=int, memory_percent=float
                ),
            )
            if process.get("tty") == "?":
                del process["tty"]
            insert(processes, m[1], process, row)
        if not processes:
            raise ValueError("No process memory rows")
        return {"processes": processes}
