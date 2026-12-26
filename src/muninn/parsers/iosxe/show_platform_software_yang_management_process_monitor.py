"""Parse IOS-XE 'show platform software yang-management process monitor' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import CELL, add, counter_value, is_placeholder, sparse_row
from ._security import PLACEHOLDER, Lines, report_rows
from .show_processes_memory_platform_sorted import ProcessId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_yang_management_process_monitor import (  # noqa: E501
        ShowPlatformSoftwareYangManagementProcessMonitorResultWithNulls,
    )


class ProcessEntry(TypedDict):
    """Command, state, resource usage, and elapsed time for one PID."""

    command: NotRequired[str]
    state: NotRequired[str]
    vsz: NotRequired[int]
    rss: NotRequired[int]
    cpu_percent: NotRequired[float]
    memory_percent: NotRequired[float]
    elapsed: NotRequired[str]


class ShowPlatformSoftwareYangManagementProcessMonitorResult(TypedDict):
    """Monitored YANG processes by PID."""

    processes: dict[ProcessId, ProcessEntry]


_PERCENT = rf"(\d+(?:\.\d+)?|{PLACEHOLDER})"
_ROW = re.compile(
    rf"(\S+)\s+(\d+)\s+({CELL})\s+({CELL})\s+({CELL})"
    rf"\s+{_PERCENT}\s+{_PERCENT}(?:\s+({CELL}))?"
)


def _process(row: re.Match[str]) -> ProcessEntry:
    entry = ProcessEntry()
    if not is_placeholder(row[1]):
        entry["command"] = row[1]
    if not is_placeholder(row[3]):
        entry["state"] = row[3]
    if (vsz := counter_value(row[4], row[0])) is not None:
        entry["vsz"] = vsz
    if (rss := counter_value(row[5], row[0])) is not None:
        entry["rss"] = rss
    if not is_placeholder(row[6]):
        entry["cpu_percent"] = float(row[6])
    if not is_placeholder(row[7]):
        entry["memory_percent"] = float(row[7])
    if row[8] and not is_placeholder(row[8]):
        entry["elapsed"] = row[8]
    return entry


def _aligned(raw: str) -> str:
    if re.match(r"\s{15,}\d+\s", raw):
        raw = "-" + raw[1:]
    # A seven-digit VSZ and six-digit RSS push the percentage columns right.
    gaps = (15, 21, 23, 30, 36, 41, 46)
    if raw[30:31].isdigit() or raw[37:38].isdigit():
        gaps = (15, 21, 23, 31, 38, 42, 47)
    return sparse_row(raw, gaps).strip()


@register(OS.CISCO_IOSXE, "show platform software yang-management process monitor")
class ShowPlatformSoftwareYangManagementProcessMonitorParser(
    BaseParser[
        ShowPlatformSoftwareYangManagementProcessMonitorResult,
        "ShowPlatformSoftwareYangManagementProcessMonitorResultWithNulls",
    ]
):
    """Parse 'show platform software yang-management process monitor' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareYangManagementProcessMonitorResult:
        """Preserve repeated commands with different PIDs."""
        rows = report_rows(
            output, "show platform software yang-management process monitor"
        )
        lines = Lines.from_rows([row.rstrip() for row in rows])
        lines.expect(r"\s*COMMAND\s+PID\s+S\s+VSZ\s+RSS\s+%CPU\s+%MEM\s+ELAPSED")
        processes: dict[str, ProcessEntry] = {}
        while lines.rows:
            raw = lines.rows.popleft()
            if re.fullmatch(r"\S{15,}", raw) and re.match(r"\s*\d+\s", lines.next_line):
                raw += " " + lines.rows.popleft().lstrip()
            line = _aligned(raw)
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid monitor row: {raw}")
            try:
                entry = _process(row)
            except ValueError as exc:
                raise ValueError(f"Invalid monitor row: {raw}") from exc
            add(processes, row[2], entry, raw)
        if not processes:
            raise ValueError("Missing monitored processes")
        return {"processes": processes}
