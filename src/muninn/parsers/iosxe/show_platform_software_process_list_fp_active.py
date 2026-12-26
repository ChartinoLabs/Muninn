"""Parse IOS-XE active forwarding processor process lists."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, counter_value, is_placeholder
from ._platform_software_tables import platform_row
from .show_processes_memory_platform_sorted import ProcessId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_process_list_fp_active import (
        ShowPlatformSoftwareProcessListFpActiveResultWithNulls,
    )


class ProcessEntry(TypedDict, total=False):
    """One process in the forwarding processor table."""

    name: str
    ppid: int
    group_id: int
    status: str
    priority: int
    size: int


class ShowPlatformSoftwareProcessListFpActiveResult(TypedDict):
    """Processes indexed by PID, including repeated names."""

    processes: dict[ProcessId, ProcessEntry]


_HEADER = "Name Pid PPid Group Id Status Priority Size"
_ROW = re.compile(
    rf"(\S+(?: \S+)*)\s+(\d+)\s+({CELL})\s+({CELL})\s+({CELL})\s+({CELL})\s+({CELL})"
)


def _process(match: re.Match[str]) -> ProcessEntry:
    entry = ProcessEntry()
    if not is_placeholder(match[1]):
        entry["name"] = match[1]
    if not is_placeholder(match[5]):
        entry["status"] = match[5]
    if (ppid := counter_value(match[3], match[0])) is not None:
        entry["ppid"] = ppid
    if (group := counter_value(match[4], match[0])) is not None:
        entry["group_id"] = group
    if (priority := counter_value(match[6], match[0])) is not None:
        entry["priority"] = priority
    if (size := counter_value(match[7], match[0])) is not None:
        entry["size"] = size
    return entry


@register(OS.CISCO_IOSXE, "show platform software process list fp active")
class ShowPlatformSoftwareProcessListFpActiveParser(
    BaseParser[
        ShowPlatformSoftwareProcessListFpActiveResult,
        "ShowPlatformSoftwareProcessListFpActiveResultWithNulls",
    ]
):
    """Parse active forwarding processor process lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareProcessListFpActiveResult:
        """Read the process table without inferring units for size."""
        lines = cli_lines(output, aligned=True)
        if (
            len(lines) < 3
            or lines[0].split() != _HEADER.split()
            or not SEPARATOR_DASH_RE.fullmatch(lines[1])
        ):
            raise ValueError(
                f"Expected forwarding processor process table: {lines[:2]}"
            )
        processes: dict[str, ProcessEntry] = {}
        rows = iter(lines[2:])
        for line in rows:
            match = platform_row(line, rows, _ROW, (20, 28, 36, 46, 55, 66))
            add(processes, match[2], _process(match), line)
        return {"processes": processes}
