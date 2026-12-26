"""Parse IOS-XE control processor health and CPU utilization."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_control_processor import (
        ShowPlatformSoftwareControlProcessorResultWithNulls,
    )


Processor = Annotated[str, SchemaDoc("Control processor name, such as RP0.")]
Core = Annotated[str, SchemaDoc("CPU name, such as CPU0.")]
Minutes = Annotated[str, SchemaDoc("Load average interval in minutes.")]


class LoadSample(TypedDict, total=False):
    """Average and threshold for one interval."""

    average: float
    status: str
    under: float


class LoadAverage(TypedDict, total=False):
    """Load health and samples by interval."""

    status: str
    intervals_minutes: dict[Minutes, LoadSample]


class Memory(TypedDict, total=False):
    """Memory in kilobytes and reported percentages."""

    status: str
    total: int
    used: int
    used_percent: int
    used_status: str
    free: int
    free_percent: int
    committed: int
    committed_percent: int
    committed_under_percent: int


class CpuUtilization(TypedDict, total=False):
    """Percentage of CPU time spent in each mode."""

    user_percent: float
    system_percent: float
    nice_percent: float
    idle_percent: float
    irq_percent: float
    sirq_percent: float
    iowait_percent: float


class ProcessorEntry(TypedDict, total=False):
    """Processor state, statistics age, and health sections."""

    state: str
    statistics_updated_seconds_ago: int
    load_average: LoadAverage
    memory_kb: Memory
    cores: dict[Core, CpuUtilization]


class ShowPlatformSoftwareControlProcessorResult(TypedDict):
    """Health statistics by processor."""

    processors: dict[Processor, ProcessorEntry]


_DECIMAL = rf"(?:\d+(?:\.\d+)?|{PLACEHOLDER})"
_LOAD = rf"(\d+)-Min: ({_DECIMAL}), status: ({CELL}), under ({_DECIMAL})"


def _load(status: str, lines: Lines) -> LoadAverage:
    load = LoadAverage()
    if not is_placeholder(status):
        load["status"] = status
    while row := lines.take(_LOAD):
        sample = LoadSample()
        if not is_placeholder(row[2]):
            sample["average"] = float(row[2])
        if not is_placeholder(row[3]):
            sample["status"] = row[3]
        if not is_placeholder(row[4]):
            sample["under"] = float(row[4])
        add(load.setdefault("intervals_minutes", {}), row[1], sample, row[0])
    return load


_MEMORY = (
    (rf"Total: ({NUMBER})", ("total",)),
    (
        rf"Used: ({NUMBER}) \(({NUMBER})%\), status: ({CELL})",
        ("used", "used_percent", "used_status"),
    ),
    (rf"Free: ({NUMBER}) \(({NUMBER})%\)", ("free", "free_percent")),
    (
        rf"Committed: ({NUMBER}) \(({NUMBER})%\), under ({NUMBER})%",
        ("committed", "committed_percent", "committed_under_percent"),
    ),
)


def _memory(status: str, lines: Lines) -> Memory:
    fields: dict[str, int | str] = {}
    if not is_placeholder(status):
        fields["status"] = status
    for pattern, keys in _MEMORY:
        if match := lines.take(pattern):
            for key, value in zip(keys, match.groups(), strict=True):
                if not is_placeholder(value):
                    fields[key] = value if key == "used_status" else int(value)
    return cast(Memory, fields)


def _cores(lines: Lines) -> dict[str, CpuUtilization]:
    cores: dict[str, CpuUtilization] = {}
    while cpu := lines.take(r"(CPU\d+): CPU Utilization \(percentage of time spent\)"):
        fields: dict[str, float] = {}
        for labels in (("User", "System", "Nice", "Idle"), ("IRQ", "SIRQ", "IOwait")):
            pattern = ", ".join(rf"{label}:\s*({_DECIMAL})" for label in labels)
            if row := lines.take(pattern):
                for label, value in zip(labels, row.groups(), strict=True):
                    if not is_placeholder(value):
                        fields[f"{label.lower()}_percent"] = float(value)
        add(cores, cpu[1], cast(CpuUtilization, fields), cpu[0])
    if not cores:
        raise ValueError(f"Missing per-core statistics: {lines.next_line}")
    return cores


def _processor(header: re.Match[str], lines: Lines) -> ProcessorEntry:
    entry = ProcessorEntry()
    if not is_placeholder(header[2]):
        entry["state"] = header[2]
    if header[3] and not is_placeholder(header[3]):
        entry["statistics_updated_seconds_ago"] = int(header[3])
    if load := lines.take(r"Load Average: (.+)"):
        entry["load_average"] = _load(load[1], lines)
    if memory := lines.take(r"Memory \(kb\): (.+)"):
        entry["memory_kb"] = _memory(memory[1], lines)
    if lines.take("Per-core Statistics"):
        entry["cores"] = _cores(lines)
    return entry


@register(OS.CISCO_IOSXE, "show platform software control-processor")
class ShowPlatformSoftwareControlProcessorParser(
    BaseParser[
        ShowPlatformSoftwareControlProcessorResult,
        "ShowPlatformSoftwareControlProcessorResultWithNulls",
    ]
):
    """Read control processor health and CPU utilization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareControlProcessorResult:
        """Parse control processor health and CPU utilization."""
        lines = Lines(output, "show platform software control-processor")
        processors: dict[str, ProcessorEntry] = {}
        while lines.rows:
            header = lines.expect(
                r"(?!CPU\d+:)([\w/-]*\d+): ([^,]+)"
                rf"(?:, statistics updated ({NUMBER}) seconds? ago)?"
            )
            add(processors, header[1], _processor(header, lines), header[0])
        return ShowPlatformSoftwareControlProcessorResult(processors=processors)
