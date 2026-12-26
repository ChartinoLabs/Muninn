"""Parser for 'show chassis fpc' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._chassis import SlotNumber, check_new, columns_at, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_fpc import (
        ShowChassisFpcResultWithNulls,
    )


class FpcEntry(TypedDict):
    """State and optional utilization measurements for one FPC."""

    state: NotRequired[str]
    temperature_c: NotRequired[int]
    temperature_status: NotRequired[str]
    cpu_total_percent: NotRequired[int]
    cpu_interrupt_percent: NotRequired[int]
    cpu_1min_percent: NotRequired[int]
    cpu_5min_percent: NotRequired[int]
    cpu_15min_percent: NotRequired[int]
    dram_mb: NotRequired[int]
    heap_percent: NotRequired[int]
    buffer_percent: NotRequired[int]


class ShowChassisFpcResult(TypedDict):
    """FPC status by slot."""

    slots: dict[SlotNumber, FpcEntry]


_COUNTERS = (
    "cpu_total_percent",
    "cpu_interrupt_percent",
    "cpu_1min_percent",
    "cpu_5min_percent",
    "cpu_15min_percent",
    "dram_mb",
    "heap_percent",
    "buffer_percent",
)


def _readings(match: re.Match[str]) -> list[str]:
    # On sparse rows, retain the gaps between columns instead of shifting counters.
    values = match[3].split()
    if len(values) == len(_COUNTERS) + 1:
        return values
    starts = (18, 28, 35, 45, 53, 60, 66, 75, 86)
    row = match[0]
    if match.start(3) < starts[0]:
        raise ValueError(f"Invalid FPC readings: {row}")
    return columns_at(row, starts)


def _entry(match: re.Match[str]) -> FpcEntry:
    entry: dict[str, object] = {}
    if present(match[2]):
        entry["state"] = match[2]
    if match[3]:
        temp, *values = _readings(match)
        if present(temp):
            if re.fullmatch(r"-?\d+", temp):
                entry["temperature_c"] = int(temp)
            else:
                entry["temperature_status"] = temp
        for name, value in zip(_COUNTERS, values, strict=True):
            if present(value):
                if not value.isdigit():
                    raise ValueError(f"Invalid FPC counter: {match[0]}")
                entry[name] = int(value)
    return cast(FpcEntry, entry)


@register(OS.JUNIPER_JUNOS, "show chassis fpc")
class ShowChassisFpcParser(
    BaseParser[ShowChassisFpcResult, "ShowChassisFpcResultWithNulls"]
):
    """Parse 'show chassis fpc' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowChassisFpcResult:
        """Parse the CLI output."""
        slots: dict[str, FpcEntry] = {}
        for line in lines(output, cls.command):
            if " ".join(line.split()) in {
                "Temp CPU Utilization (%) CPU Utilization (%) Memory Utilization (%)",
                "Slot State (C) Total Interrupt 1min 5min 15min DRAM (MB) Heap Buffer",
            }:
                continue
            match = re.fullmatch(r"(\d+)\s+(.+?)(?:\s{2,}(.+))?", line.strip())
            if not match:
                raise ValueError(f"Invalid FPC row: {line}")
            check_new(slots, match[1], line)
            slots[match[1]] = _entry(match)
        if not slots:
            raise ValueError("No FPC slots found")
        return {"slots": slots}
