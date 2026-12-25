"""Parse IOS-XE 'show processes <pid>' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_processes_cpu import ProcessId
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, number_fields
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_processes_pid import ShowProcessesPidResultWithNulls


class MemoryUsage(TypedDict, total=False):
    """Memory usage in bytes, including the printed stack pair."""

    holding_bytes: int
    maximum_bytes: int
    allocated_bytes: int
    freed_bytes: int
    getbufs_bytes: int
    retbufs_bytes: int
    stack_bytes: int
    stack_total_bytes: int


class CpuUsage(TypedDict, total=False):
    """CPU usage, scheduling, and lifetime."""

    pc: str
    invoked: int
    giveups: int
    usecs: int
    cpu_five_sec: float
    cpu_one_min: float
    cpu_five_min: float
    average_percent: float
    age_ms: int
    runtime_ms: int
    state: str
    priority: str


class Process(TypedDict):
    """One process and its usage details."""

    process: str
    tty: NotRequired[int]
    memory_usage: NotRequired[MemoryUsage]
    cpu_usage: NotRequired[CpuUsage]


class ShowProcessesPidResult(TypedDict):
    """Processes by PID."""

    processes: dict[ProcessId, Process]


def _memory(lines: Lines) -> MemoryUsage:
    usage = lines.expect(
        rf"Holding: {NUMBER}, Maximum: {NUMBER}, Allocated: {NUMBER}, Freed: {NUMBER}"
    )
    memory = number_fields(
        usage, "holding_bytes", "maximum_bytes", "allocated_bytes", "freed_bytes"
    )
    if stack := lines.take(
        rf"Getbufs: {NUMBER}, Retbufs: {NUMBER}, Stack: {NUMBER}/{NUMBER}"
    ):
        memory.update(
            number_fields(
                stack,
                "getbufs_bytes",
                "retbufs_bytes",
                "stack_bytes",
                "stack_total_bytes",
            )
        )
    return cast(MemoryUsage, memory)


def _cpu(lines: Lines) -> CpuUsage:
    cpu: dict = {}
    if calls := lines.take(
        rf"PC: (\S+), Invoked: {NUMBER}, Giveups: {NUMBER}, uSec: {NUMBER}"
    ):
        if has_value(calls[1]):
            cpu["pc"] = calls[1]
        for i, key in enumerate(("invoked", "giveups", "usecs"), 2):
            if calls[i]:
                cpu[key] = int(calls[i])
    percent = rf"(?:(\d+(?:\.\d+)?)%|{PLACEHOLDER}%?)"
    if load := lines.take(
        rf"5Sec: {percent}, 1Min: {percent}, 5Min: {percent}, Average: {percent}"
    ):
        keys = ("cpu_five_sec", "cpu_one_min", "cpu_five_min", "average_percent")
        for key, value in zip(keys, load.groups(), strict=True):
            if value:
                cpu[key] = float(value)
    if age := lines.take(rf"Age: {NUMBER} msec, Runtime: {NUMBER} msec"):
        cpu.update(number_fields(age, "age_ms", "runtime_ms"))
    status = lines.expect(r"State: (.+), Priority: (.+)")
    cpu.update(state=status[1], priority=status[2])
    return cast(CpuUsage, cpu)


@register(
    OS.CISCO_IOSXE, r"show processes (?P<pid>\d+)", doc_template="show processes <pid>"
)
class ShowProcessesPidParser(
    BaseParser[ShowProcessesPidResult, "ShowProcessesPidResultWithNulls"]
):
    """Read memory and CPU usage by process ID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProcessesPidResult:
        """Read memory and CPU usage by process ID."""
        processes: dict[str, Process] = {}
        for header, body in blocks(
            cli_lines(output), rf"Process ID (\d+) \[(.+)\], TTY {NUMBER}"
        ):
            lines = Lines("\n".join(body))
            entry = Process(process=header[2])
            if header[3]:
                entry["tty"] = int(header[3])
            if lines.take(r"Memory usage \[in bytes\]"):
                entry["memory_usage"] = _memory(lines)
            if lines.take("CPU usage"):
                entry["cpu_usage"] = _cpu(lines)
            lines.finish()
            add(processes, header[1], entry, header[0])
        if not processes:
            raise ValueError("Missing process information")
        return {"processes": processes}
