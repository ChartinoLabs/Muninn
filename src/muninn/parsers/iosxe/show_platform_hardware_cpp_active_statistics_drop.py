"""Parse IOS-XE CPP global drop statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._ospf import join_wrapped, table_values
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_cpp_active_statistics_drop import (
        ShowPlatformHardwareCppActiveStatisticsDropResultWithNulls,
    )

DropReason = Annotated[str, SchemaDoc("Global drop reason.")]


class DropEntry(TypedDict):
    """Packets and octets dropped for a reason."""

    packets: NotRequired[int]
    octets: NotRequired[int]


class ShowPlatformHardwareCppActiveStatisticsDropResult(TypedDict):
    """QFP drop counters since the last clearing."""

    last_clearing: NotRequired[str]
    global_drop_stats: dict[DropReason, DropEntry]


@register(OS.CISCO_IOSXE, "show platform hardware cpp active statistics drop")
class ShowPlatformHardwareCppActiveStatisticsDropParser(
    BaseParser[
        ShowPlatformHardwareCppActiveStatisticsDropResult,
        "ShowPlatformHardwareCppActiveStatisticsDropResultWithNulls",
    ]
):
    """Parse CPP global drop statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareCppActiveStatisticsDropResult:
        """Read CPP global drop statistics."""
        result = ShowPlatformHardwareCppActiveStatisticsDropResult(global_drop_stats={})
        lines = [
            line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        if lines and (
            match := re.fullmatch(
                r"Last clearing of QFP drops statistics\s*:\s*(.+)", lines[0]
            )
        ):
            if not is_placeholder(match[1]):
                result["last_clearing"] = match[1]
            lines.pop(0)
        if not lines or lines[0].split() != "Global Drop Stats Packets Octets".split():
            raise ValueError(f"Expected global drop statistics: {lines[:1]}")
        starts = [lines[0].index(label) for label in ("Packets", "Octets")]
        wrapped = re.compile(rf"\S{{{starts[0]},}}")
        for line in join_wrapped(lines[1:], wrapped, re.compile(r"\S+\s+\S+$")):
            reason, sep, _ = line.partition(" ")
            if not sep:
                raise ValueError(f"Invalid drop statistics: {line}")
            packets, octets = table_values(line, len(reason), starts)
            entry = DropEntry()
            if (count := counter_value(packets, line)) is not None:
                entry["packets"] = count
            if (count := counter_value(octets, line)) is not None:
                entry["octets"] = count
            add(result["global_drop_stats"], reason, entry, line)
        if not result["global_drop_stats"]:
            raise ValueError("Missing drop counters")
        return result
