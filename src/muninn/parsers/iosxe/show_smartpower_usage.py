"""Parse IOS-XE 'show smartpower usage' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, is_unset, output_lines
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_smartpower_usage import (
        ShowSmartpowerUsageResultWithNulls,
    )


PowerName = Annotated[str, SchemaDoc("SmartPower name.")]


class UsageEntry(TypedDict, total=False):
    """Power reading, power role, and measurement type."""

    usage_watts: float
    role: str
    measurement_type: str


class ShowSmartpowerUsageResult(TypedDict):
    """Power usage by SmartPower name."""

    usage: dict[PowerName, UsageEntry]


# This report has no header. Use its printed spacing only for sparse rows.
_STARTS = [0, 25, 35, 45]
_ROW = re.compile(
    rf"(\S+)\s+(?:(\d+(?:\.\d+)?)\s*\(W\)|{MISSING}(?:\s*\(W\))?)"
    rf"\s+({CELL})\s+({CELL})"
)


def _readings(output: str) -> Iterator[tuple[str, re.Match[str]]]:
    lines = iter(output_lines(output, "smartpower usage"))
    for raw in lines:
        starts = _STARTS
        line = raw.strip()
        if len(line) >= starts[1] and len(line.split()) == 1:
            continuation = next(lines, "")
            if not continuation.startswith(" " * starts[1]):
                raise ValueError(f"Invalid SmartPower usage: {line}")
            extra = len(line) + 1 - starts[1]
            line += " " + continuation[starts[1] :]
            starts = [0, *(pos + extra for pos in starts[1:])]
        match = match_columns(_ROW, line, starts)
        if is_unset(match[1]):
            raise ValueError(f"Missing SmartPower name: {line}")
        yield line, match


@register(OS.CISCO_IOSXE, "show smartpower usage")
class ShowSmartpowerUsageParser(
    BaseParser[ShowSmartpowerUsageResult, "ShowSmartpowerUsageResultWithNulls"]
):
    """Parse SmartPower usage readings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSmartpowerUsageResult:
        """Accept both attached and separated watt units."""
        usage: dict[str, UsageEntry] = {}
        for line, match in _readings(output):
            name, watts, role, measurement = match.groups()
            entry = UsageEntry()
            if watts is not None:
                entry["usage_watts"] = float(watts)
            if not is_unset(role):
                entry["role"] = role
            if not is_unset(measurement):
                entry["measurement_type"] = measurement
            add(usage, name, entry, line)
        if not usage:
            raise ValueError("Missing SmartPower usage")
        return {"usage": usage}
