"""Parse IOS-XE control processor status by slot."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT, PLACEHOLDER
from ._fields import CELL, add, cli_lines, sparse_row
from ._security import Lines, counters, has_value
from .show_memory_platform import LoadAverageBlock
from .show_processes_cpu_platform import CoreId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_status_control_processor_brief import (  # noqa: E501
        ShowPlatformSoftwareStatusControlProcessorBriefResultWithNulls,
    )


SlotId = Annotated[str, SchemaDoc("Control processor slot identifier.")]


class LoadAverage(LoadAverageBlock, total=False):
    """Load status and averages over three time intervals."""

    status: str


class Memory(TypedDict, total=False):
    """Memory status, sizes in kB, and percentages."""

    status: str
    total_kb: int
    used_kb: int
    used_percent: int
    free_kb: int
    free_percent: int
    committed_kb: int
    committed_percent: int


class Utilization(TypedDict, total=False):
    """CPU utilization by category."""

    user: float
    system: float
    nice: float
    idle: float
    irq: float
    sirq: float
    iowait: float


class Slot(TypedDict, total=False):
    """Reported control processor statistics for a slot."""

    load_average: LoadAverage
    memory: Memory
    cpu_utilization: dict[CoreId, Utilization]


class ShowPlatformSoftwareStatusControlProcessorBriefResult(TypedDict):
    """Control processor status by slot."""

    slots: dict[SlotId, Slot]


_SLOT = r"([A-Za-z0-9][\w./-]*)"
_DECIMAL = rf"(\d+(?:\.\d+)?|{PLACEHOLDER})"
_LOAD = rf"{_SLOT}\s+({CELL})" + rf"\s+{_DECIMAL}" * 3
_MEMORY = (
    rf"{_SLOT}\s+({CELL})\s+({COUNT})"
    + rf"\s+({COUNT})\s+(?:\(({COUNT})%?\)|{PLACEHOLDER})" * 3
)
_CPU = rf"(?:{_SLOT}\s+)?(\d+)" + rf"\s+{_DECIMAL}" * 7


def _rows(lines: Lines, pattern: str, gaps: tuple[int, ...]) -> Iterator[re.Match[str]]:
    """Use the right-aligned column boundaries only for incomplete rows."""
    while lines.rows:
        line = lines.next_line
        row = re.fullmatch(pattern, line.strip())
        if not row:
            row = re.fullmatch(pattern, sparse_row(line, gaps).strip())
        if not row:
            break
        lines.rows.popleft()
        yield row


def _decimals(keys: tuple[str, ...], values: tuple[str, ...]) -> dict[str, float]:
    return {
        key: float(value)
        for key, value in zip(keys, values, strict=True)
        if has_value(value)
    }


def _load(lines: Lines, slots: dict[str, Slot]) -> None:
    lines.expect(r"\s*Slot\s+Status\s+1-Min\s+5-Min\s+15-Min")
    keys = ("one_min", "five_min", "fifteen_min")
    for row in _rows(lines, _LOAD, (5, 13, 20, 27)):
        load = cast(LoadAverage, _decimals(keys, row.groups()[2:]))
        if has_value(row[2]):
            load["status"] = row[2]
        add(slots, row[1], Slot(load_average=load), row[0])
    if not slots:
        raise ValueError(f"Missing load averages before: {lines.next_line}")


def _memory(lines: Lines, slots: dict[str, Slot]) -> None:
    lines.expect(
        r"\s*Slot\s+Status\s+Total\s+Used \(Pct\)\s+Free \(Pct\)\s+Committed \(Pct\)"
    )
    keys = (
        "total_kb",
        "used_kb",
        "used_percent",
        "free_kb",
        "free_percent",
        "committed_kb",
        "committed_percent",
    )
    for row in _rows(lines, _MEMORY, (5, 13, 22, 31, 37, 46, 52, 62)):
        slot = slots.setdefault(row[1], Slot())
        if "memory" in slot:
            raise ValueError(f"Duplicate memory slot: {row[0]}")
        values = dict(zip(keys, row.groups("-")[2:], strict=True))
        memory = cast(Memory, counters(row[0], **values))
        if has_value(row[2]):
            memory["status"] = row[2]
        slot["memory"] = memory
    if not any("memory" in slot for slot in slots.values()):
        raise ValueError(f"Missing memory values before: {lines.next_line}")


def _cpus(lines: Lines, slots: dict[str, Slot]) -> None:
    lines.expect(r"\s*Slot\s+CPU\s+User\s+System\s+Nice\s+Idle\s+IRQ\s+SIRQ\s+IOwait")
    keys = ("user", "system", "nice", "idle", "irq", "sirq", "iowait")
    slot_id = None
    for row in _rows(lines, _CPU, (10, 17, 24, 31, 38, 45, 52)):
        slot_id = row[1] or slot_id
        if not slot_id:
            raise ValueError(f"CPU without a slot: {row[0]}")
        slot = slots.setdefault(slot_id, Slot())
        values = _decimals(keys, row.groups()[2:])
        add(
            slot.setdefault("cpu_utilization", {}),
            row[2],
            cast(Utilization, values),
            row[0],
        )
    if not slot_id:
        raise ValueError(f"Missing CPU utilization before: {lines.next_line}")


@register(OS.CISCO_IOSXE, "show platform software status control-processor brief")
class ShowPlatformSoftwareStatusControlProcessorBriefParser(
    BaseParser[
        ShowPlatformSoftwareStatusControlProcessorBriefResult,
        "ShowPlatformSoftwareStatusControlProcessorBriefResultWithNulls",
    ]
):
    """Parse control processor status by slot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareStatusControlProcessorBriefResult:
        """Read control processor status by slot."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        slots: dict[str, Slot] = {}
        if lines.take("Load Average"):
            _load(lines, slots)
        if lines.take(r"Memory \(kB\)"):
            _memory(lines, slots)
        if lines.take("CPU Utilization"):
            _cpus(lines, slots)
        lines.finish()
        if not slots:
            raise ValueError("Missing control processor status")
        return ShowPlatformSoftwareStatusControlProcessorBriefResult(slots=slots)
