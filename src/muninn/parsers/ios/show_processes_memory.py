"""Parser for 'show processes memory' command on IOS/IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_processes_memory import (
        ShowProcessesMemoryResultWithNulls,
    )


PoolName = Annotated[str, SchemaDoc("Memory pool name as printed before `Pool Total`.")]
ProcessId = Annotated[str, SchemaDoc("Process ID.")]


class PoolSummary(TypedDict):
    """Schema for a memory pool summary."""

    total: int
    used: int
    free: int


class ProcessEntry(TypedDict):
    """Schema for a single process memory entry."""

    tty: int
    allocated: int
    freed: int
    holding: int
    getbufs: int
    retbufs: int
    name: str


class ShowProcessesMemoryResult(TypedDict):
    """Schema for 'show processes memory' parsed output."""

    pools: NotRequired[dict[PoolName, PoolSummary]]
    processes: NotRequired[dict[ProcessId, list[ProcessEntry]]]


# Pool summary line: "Processor Pool Total: X Used: Y Free: Z"
# Also matches indented variants like "      I/O Pool Total: ..."
_POOL_RE = re.compile(
    r"^\s*(.+?)\s+Pool\s+Total:\s*(\d+)\s+Used:\s*(\d+)\s+Free:\s*(\d+)\s*$"
)

# Process table row: PID TTY Allocated Freed Holding Getbufs Retbufs Process
_PROCESS_RE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+?)\s*$"
)

# Header line to skip
_HEADER_RE = re.compile(r"^\s*PID\s+TTY\s+Allocated\s+Freed\s+Holding")


def _parse_pool_lines(lines: list[str]) -> dict[str, PoolSummary]:
    """Parse pool summary lines from the output."""
    pools: dict[str, PoolSummary] = {}
    for line in lines:
        m = _POOL_RE.match(line)
        if m:
            pools[m.group(1)] = {
                "total": int(m.group(2)),
                "used": int(m.group(3)),
                "free": int(m.group(4)),
            }
    return pools


def _parse_process_lines(
    lines: list[str],
) -> dict[str, list[ProcessEntry]]:
    """Parse process table lines from the output."""
    processes: dict[str, list[ProcessEntry]] = {}
    for line in lines:
        m = _PROCESS_RE.match(line)
        if not m:
            continue
        pid = m.group(1)
        entry: ProcessEntry = {
            "tty": int(m.group(2)),
            "allocated": int(m.group(3)),
            "freed": int(m.group(4)),
            "holding": int(m.group(5)),
            "getbufs": int(m.group(6)),
            "retbufs": int(m.group(7)),
            "name": m.group(8),
        }
        if pid not in processes:
            processes[pid] = []
        processes[pid].append(entry)
    return processes


@register(OS.CISCO_IOS, "show processes memory")
@register(OS.CISCO_IOS, "show processes memory sorted")
@register(OS.CISCO_IOSXE, "show processes memory")
@register(OS.CISCO_IOSXE, "show processes memory sorted")
class ShowProcessesMemoryParser(
    BaseParser["ShowProcessesMemoryResult", "ShowProcessesMemoryResultWithNulls"]
):
    """Parser for 'show processes memory' on IOS/IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProcessesMemoryResult:
        """Parse 'show processes memory' output."""
        lines = output.splitlines()

        # Separate pool lines from process lines
        pool_lines: list[str] = []
        process_lines: list[str] = []
        in_table = False

        for line in lines:
            if not line.strip():
                continue
            if _HEADER_RE.match(line):
                in_table = True
                continue
            if not in_table and _POOL_RE.match(line):
                pool_lines.append(line)
            elif in_table:
                process_lines.append(line)

        result: ShowProcessesMemoryResult = {}
        pools = _parse_pool_lines(pool_lines)
        if pools:
            result["pools"] = pools

        processes = _parse_process_lines(process_lines)
        if processes:
            result["processes"] = processes

        return result
