"""Parse IOS-XE 'show platform software subslot' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, is_placeholder, number_fields, sparse_row
from ._security import NUMBER, PLACEHOLDER, Lines, report_rows
from .show_processes_memory_platform_sorted import ProcessId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_subslot_module_status import (
        ShowPlatformSoftwareSubslotModuleStatusResultWithNulls,
    )


InterruptNumber = Annotated[str, SchemaDoc("Interrupt number.")]
CpuName = Annotated[str, SchemaDoc("CPU column name, such as CPU0.")]
ModuleName = Annotated[str, SchemaDoc("Kernel module name.")]
Statistic = Annotated[str, SchemaDoc("System status row label, such as cpu0 or intr.")]


class Memory(TypedDict, total=False):
    """Memory figures in K as reported by top."""

    used_kb: int
    free_kb: int
    shrd_kb: int
    buff_kb: int
    cached_kb: int


class Cpu(TypedDict, total=False):
    """Breakdown of CPU time."""

    usr_percent: int
    sys_percent: int
    nic_percent: int
    idle_percent: int
    io_percent: int
    irq_percent: int
    sirq_percent: int


class LoadAverage(TypedDict):
    """Load averages, runnable and total tasks, and last PID."""

    averages: list[float]
    running: NotRequired[int]
    total: NotRequired[int]
    last_pid: NotRequired[int]


class Process(TypedDict):
    """The VSZ column can include a scale suffix."""

    ppid: NotRequired[int]
    user: NotRequired[str]
    stat: NotRequired[str]
    vsz: NotRequired[int | str]
    memory_percent: NotRequired[int]
    cpu_percent: NotRequired[int]
    command: NotRequired[str]


class Interrupt(TypedDict):
    """Counts by CPU, interrupt controller, and handler."""

    counts: NotRequired[dict[CpuName, int]]
    controller: str
    handler: str


class Module(TypedDict):
    """KLM module size, references, state, address, and optional flags."""

    size: NotRequired[int]
    reference_count: NotRequired[int]
    dependencies: NotRequired[str]
    state: NotRequired[str]
    address: NotRequired[str]
    flags: NotRequired[str]


class ShowPlatformSoftwareSubslotModuleStatusResult(TypedDict):
    """Process, interrupt, system, and kernel module reports for a subslot."""

    memory: Memory
    cpu: Cpu
    load_average: LoadAverage
    processes: dict[ProcessId, Process]
    interrupts: NotRequired[dict[InterruptNumber, Interrupt]]
    interrupt_errors: NotRequired[int]
    system_status: NotRequired[dict[Statistic, int | list[int]]]
    klm_modules: NotRequired[dict[ModuleName, Module]]
    wddi_memory: NotRequired[int]
    qnode_status: NotRequired[int | str]


def _memory(lines: Lines) -> Memory:
    size = rf"(?:(\d+)K|{PLACEHOLDER}K?)"
    row = lines.expect(
        rf"Mem:\s+{size} used,\s+{size} free,\s+{size} shrd,"
        rf"\s+{size} buff,\s+{size} cached"
    )
    return cast(
        Memory,
        number_fields(row, "used_kb", "free_kb", "shrd_kb", "buff_kb", "cached_kb"),
    )


def _cpu(lines: Lines) -> Cpu:
    percent = rf"(?:(\d+)%|{PLACEHOLDER}%?)"
    row = lines.expect(
        rf"CPU:\s+{percent} usr\s+{percent} sys\s+{percent} nic\s+{percent} idle"
        rf"\s+{percent} io\s+{percent} irq\s+{percent} sirq"
    )
    return cast(
        Cpu,
        number_fields(
            row,
            "usr_percent",
            "sys_percent",
            "nic_percent",
            "idle_percent",
            "io_percent",
            "irq_percent",
            "sirq_percent",
        ),
    )


def _load(lines: Lines) -> LoadAverage:
    row = lines.expect(
        r"Load average:\s+(\d+\.\d+)\s+(\d+\.\d+)\s+(\d+\.\d+)"
        rf"\s+{NUMBER}/{NUMBER}\s+{NUMBER}"
    )
    load = LoadAverage(averages=[float(row[i]) for i in (1, 2, 3)])
    if row[4]:
        load["running"] = int(row[4])
    if row[5]:
        load["total"] = int(row[5])
    if row[6]:
        load["last_pid"] = int(row[6])
    return load


def _processes(lines: Lines) -> dict[str, Process]:
    lines.expect(r"PID\s+PPID\s+USER\s+STAT\s+VSZ\s+%MEM\s+%CPU\s+COMMAND")
    processes: dict[str, Process] = {}
    while re.match(r"\d+\s", lines.next_line):
        row = lines.expect(
            rf"(\d+)\s+{NUMBER}\s+({CELL})\s+({CELL})\s+({CELL})"
            rf"\s+{NUMBER}%?\s+{NUMBER}%?(?:\s+(.+))?"
        )
        entry = Process()
        if row[2]:
            entry["ppid"] = int(row[2])
        if not is_placeholder(row[3]):
            entry["user"] = row[3]
        if not is_placeholder(row[4]):
            entry["stat"] = row[4]
        if not is_placeholder(row[5]):
            entry["vsz"] = int(row[5]) if row[5].isdecimal() else row[5]
        if row[6]:
            entry["memory_percent"] = int(row[6])
        if row[7]:
            entry["cpu_percent"] = int(row[7])
        if row[8] and not is_placeholder(row[8]):
            entry["command"] = row[8]
        add(processes, row[1], entry, row[0])
    if not processes:
        raise ValueError(f"Missing process rows before: {lines.next_line}")
    return processes


def _interrupts(lines: Lines) -> dict[str, Interrupt]:
    lines.expect(SEPARATOR_DASH)
    cpu = lines.expect(r"CPU\d+")[0]
    interrupts: dict[str, Interrupt] = {}
    while row := lines.take(rf"(\d+):\s+{NUMBER}\s+(\S+)\s+(.+)"):
        entry = Interrupt(controller=row[3], handler=row[4])
        if row[2]:
            entry["counts"] = {cpu: int(row[2])}
        add(interrupts, row[1], entry, row[0])
    if not interrupts:
        raise ValueError(f"Missing interrupt rows before: {lines.next_line}")
    return interrupts


def _system_status(lines: Lines) -> dict[str, int | list[int]]:
    lines.expect(SEPARATOR_DASH)
    status: dict[str, int | list[int]] = {}
    # Preserve the positional counters in the unlabeled CPU and interrupt rows.
    while row := lines.take(r"(cpu\d*|intr)\s+(\d+(?:\s+\d+)+)"):
        add(status, row[1], [int(value) for value in row[2].split()], row[0])
    seen: set[str] = set()
    while row := lines.take(
        rf"(ctxt|btime|processes|procs_running|procs_blocked)\s+{NUMBER}"
    ):
        if row[1] in seen:
            raise ValueError(f"Duplicate statistic: {row[0]}")
        seen.add(row[1])
        if row[2]:
            status[row[1]] = int(row[2])
    if not status:
        raise ValueError(f"Missing system status before: {lines.next_line}")
    return status


def _modules(lines: Lines) -> dict[str, Module]:
    lines.expect(SEPARATOR_DASH)
    modules: dict[str, Module] = {}
    while row := lines.take(
        rf"(\S+)\s+{NUMBER}\s+{NUMBER}\s+({CELL})\s+({CELL})\s+({CELL})(?:\s+\(([^)]+)\))?"
    ):
        entry = Module()
        if row[2]:
            entry["size"] = int(row[2])
        if row[3]:
            entry["reference_count"] = int(row[3])
        if not is_placeholder(row[4]):
            entry["dependencies"] = row[4]
        if not is_placeholder(row[5]):
            entry["state"] = row[5]
        if not is_placeholder(row[6]):
            entry["address"] = row[6]
        if row[7]:
            entry["flags"] = row[7]
        add(modules, row[1], entry, row[0])
    if not modules:
        raise ValueError(f"Missing KLM modules before: {lines.next_line}")
    return modules


@register(
    OS.CISCO_IOSXE,
    r"show platform software subslot (?P<subslot>[^\s|]+) module status",
    doc_template="show platform software subslot <subslot> module status",
)
class ShowPlatformSoftwareSubslotModuleStatusParser(
    BaseParser[
        ShowPlatformSoftwareSubslotModuleStatusResult,
        "ShowPlatformSoftwareSubslotModuleStatusResultWithNulls",
    ]
):
    """Parse 'show platform software subslot' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSubslotModuleStatusResult:
        """Read each section in CLI order."""
        rows = report_rows(output, r"show platform software subslot \S+ module status")
        lines = Lines.from_rows(
            [
                sparse_row(row, (5, 11, 20, 25, 31, 36, 41)).strip()
                if re.match(r"\s*\d+\s", row)
                else row.strip()
                for row in rows
            ]
        )
        lines.expect("Process and Memory")
        lines.expect(SEPARATOR_DASH)
        result = ShowPlatformSoftwareSubslotModuleStatusResult(
            memory=_memory(lines),
            cpu=_cpu(lines),
            load_average=_load(lines),
            processes=_processes(lines),
        )
        if lines.take("Interrupts"):
            result["interrupts"] = _interrupts(lines)
            if (errors := lines.number(r"ERR:\s*(.*)")) is not None:
                result["interrupt_errors"] = errors
        if lines.take("System status"):
            result["system_status"] = _system_status(lines)
        if lines.take("KLM Module status"):
            result["klm_modules"] = _modules(lines)
        if (memory := lines.number(r"WDDI Memory:\s*(.+)")) is not None:
            result["wddi_memory"] = memory
        if status := lines.value(r"Qnode Status:\s*(.*)"):
            result["qnode_status"] = int(status) if status.isdecimal() else status
        lines.finish()
        return result
