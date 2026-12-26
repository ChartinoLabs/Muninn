"""Parse IOS-XE 'show utd engine standard statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import add, cli_lines, counter_value, is_placeholder, named_blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_utd_engine_standard_statistics import (
        ShowUtdEngineStandardStatisticsResultWithNulls,
    )


EngineNumber = Annotated[str, SchemaDoc("UTD engine number.")]
CounterName = Annotated[str, SchemaDoc("Counter label within the engine section.")]
Protocol = Annotated[str, SchemaDoc("Protocol or packet classification label.")]


class PacketCounter(TypedDict, total=False):
    """Count and percentage as printed by the engine."""

    count: int
    percent: float


class EngineStatistics(TypedDict, total=False):
    """Memory, traffic, protocol, and action counters for an engine."""

    memory_usage_summary: dict[CounterName, int]
    packet_io_totals: dict[CounterName, PacketCounter]
    breakdown_by_protocol: dict[Protocol, PacketCounter]
    action_stats: dict[CounterName, PacketCounter]


class ShowUtdEngineStandardStatisticsResult(TypedDict):
    """Standard statistics by engine number."""

    engines: dict[EngineNumber, EngineStatistics]


_SECTION = re.compile(
    r"(Memory usage summary|Packet I/O Totals|"
    r"Breakdown by protocol \(includes rebuilt packets\)|Action Stats):"
)
_PACKET = re.compile(
    rf"([^:]+):\s*({NUMBER})(?:\s+\(\s*(?:(\d+(?:\.\d+)?)%|{PLACEHOLDER}%?)\))?"
)


def _memory(rows: list[str]) -> dict[str, int]:
    memory: dict[str, int | None] = {}
    for row in rows:
        label, separator, value = row.partition(":")
        if not label or not separator or not value.strip():
            raise ValueError(f"Invalid memory counter: {row}")
        add(memory, label.strip(), counter_value(value.strip(), row), row)
    return {key: value for key, value in memory.items() if value is not None}


def _packets(rows: list[str]) -> dict[str, PacketCounter]:
    counters: dict[str, PacketCounter] = {}
    for row in rows:
        match = _PACKET.fullmatch(row)
        if not match:
            raise ValueError(f"Invalid packet counter: {row}")
        entry = PacketCounter()
        if not is_placeholder(match[2]):
            entry["count"] = int(match[2])
        if match[3]:
            entry["percent"] = float(match[3])
        add(counters, match[1].rstrip(), entry, row)
    return counters


def _statistics(lines: list[str]) -> EngineStatistics:
    sections = named_blocks(lines, _SECTION)
    entry = EngineStatistics()
    for name, rows in sections.items():
        if not rows:
            raise ValueError(f"Missing counters for {name}")
        if name == "Memory usage summary":
            entry["memory_usage_summary"] = _memory(rows)
        elif name == "Packet I/O Totals":
            entry["packet_io_totals"] = _packets(rows)
        elif name == "Action Stats":
            entry["action_stats"] = _packets(rows)
        else:
            entry["breakdown_by_protocol"] = _packets(rows)
    return entry


@register(OS.CISCO_IOSXE, "show utd engine standard statistics")
class ShowUtdEngineStandardStatisticsParser(
    BaseParser[
        ShowUtdEngineStandardStatisticsResult,
        "ShowUtdEngineStandardStatisticsResultWithNulls",
    ]
):
    """Parser for 'show utd engine standard statistics' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowUtdEngineStandardStatisticsResult:
        """Parse each engine separately, keeping percentages when present."""
        rows = (line for line in cli_lines(output) if not re.fullmatch(r"=+", line))
        engines = named_blocks(rows, re.compile(r"\*+Engine #(\d+)\*+"))
        return {"engines": {key: _statistics(lines) for key, lines in engines.items()}}
