"""Parse IOS-XR show watchdog memory-state output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, placeholder, without_prompt
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_watchdog_memory_state import (
        ShowWatchdogMemoryStateResultWithNulls,
    )


class ShowWatchdogMemoryStateResult(TypedDict):
    """Watchdog memory readings and optional node heading."""

    node: NotRequired[str]
    physical_memory_mb: NotRequired[float]
    free_memory_mb: NotRequired[float]
    memory_state: NotRequired[str]


@register(
    OS.CISCO_IOSXR,
    r"show watchdog memory-state(?: location (?P<location>[^\s|]+))?",
    doc_template="show watchdog memory-state [location <location>]",
)
class ShowWatchdogMemoryStateParser(
    BaseParser[ShowWatchdogMemoryStateResult, "ShowWatchdogMemoryStateResultWithNulls"]
):
    """Parse show watchdog memory-state on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowWatchdogMemoryStateResult:
        """Return watchdog memory-state data from the CLI output."""
        lines = Lines(without_prompt(output))
        node = lines.take(r"---- (\S+) ----")
        lines.require("Memory information:")
        result = ShowWatchdogMemoryStateResult()
        for label, key in (
            ("Physical", "physical_memory_mb"),
            ("Free", "free_memory_mb"),
        ):
            if row := lines.take(rf"{label} Memory\s*:\s*(.+?)\s+MB"):
                if placeholder(row[1]):
                    continue
                if not re.fullmatch(r"\d+(?:\.\d+)?", row[1]):
                    raise ValueError(row[0])
                result[key] = float(row[1])
        if state := lines.take(r"Memory State\s*:\s*(.+)"):
            if not placeholder(state[1]):
                result["memory_state"] = state[1]
        if lines.line or not result:
            raise ValueError(lines.line or "No memory readings")
        if node:
            result["node"] = node[1]
        return result
