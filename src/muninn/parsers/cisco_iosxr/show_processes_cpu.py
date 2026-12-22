"""Parser for 'show processes cpu' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_processes_cpu import (
        ShowProcessesCpuResultWithNulls,
    )

Pid = Annotated[str, SchemaDoc("Process ID.")]


class ProcessCpuEntry(TypedDict):
    """Schema for a single process CPU entry."""

    pid: int
    name: str
    one_minute: float
    five_minutes: float
    fifteen_minutes: float


class ShowProcessesCpuResult(TypedDict):
    """Schema for 'show processes cpu' parsed output on IOS-XR.

    The ``processes`` mapping is keyed by PID (as a string) because process
    names are not unique on IOS-XR — multiple instances of helpers such as
    ``pkgfs``, ``bcdls``, ``bcdl_agent``, ``sysmgr``, and ``devb-umass``
    routinely appear under different PIDs in real device output.
    """

    cpu_utilization_one_minute: int
    cpu_utilization_five_minutes: int
    cpu_utilization_fifteen_minutes: int
    processes: NotRequired[dict[Pid, ProcessCpuEntry]]


@register(OS.CISCO_IOSXR, "show processes cpu")
class ShowProcessesCpuParser(
    BaseParser[ShowProcessesCpuResult, "ShowProcessesCpuResultWithNulls"]
):
    """Parser for 'show processes cpu' command on Cisco IOS-XR.

    Parses the CPU utilization summary line and per-process CPU usage table.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _SUMMARY_PATTERN = re.compile(
        r"CPU utilization for one minute:\s*(?P<one>\d+)%;\s*"
        r"five minutes:\s*(?P<five>\d+)%;\s*"
        r"fifteen minutes:\s*(?P<fifteen>\d+)%"
    )

    _PROCESS_PATTERN = re.compile(
        r"^(?P<pid>\d+)\s+"
        r"(?P<one>\d+)%\s+"
        r"(?P<five>\d+)%\s+"
        r"(?P<fifteen>\d+)%\s+"
        r"(?P<name>\S+)$"
    )

    @classmethod
    def parse(cls, output: str) -> ShowProcessesCpuResult:
        """Parse 'show processes cpu' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed CPU utilization summary and per-process details.

        Raises:
            ValueError: If the CPU summary line cannot be found.
        """
        cpu_one = 0
        cpu_five = 0
        cpu_fifteen = 0
        summary_found = False
        table_header = False
        processes: dict[str, ProcessCpuEntry] = {}

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            if not summary_found:
                match = cls._SUMMARY_PATTERN.search(stripped)
                if match:
                    cpu_one = int(match.group("one"))
                    cpu_five = int(match.group("five"))
                    cpu_fifteen = int(match.group("fifteen"))
                    summary_found = True
                    continue

            if stripped.split() == ["PID", "1Min", "5Min", "15Min", "Process"]:
                table_header = True
            match = cls._PROCESS_PATTERN.match(stripped)
            if match:
                pid = match.group("pid")
                processes[pid] = ProcessCpuEntry(
                    pid=int(pid),
                    name=match.group("name"),
                    one_minute=float(match.group("one")),
                    five_minutes=float(match.group("five")),
                    fifteen_minutes=float(match.group("fifteen")),
                )

        if not summary_found:
            msg = "CPU utilization summary line not found in output"
            raise ValueError(msg)

        result = ShowProcessesCpuResult(
            cpu_utilization_one_minute=cpu_one,
            cpu_utilization_five_minutes=cpu_five,
            cpu_utilization_fifteen_minutes=cpu_fifteen,
        )
        if processes or table_header:
            result["processes"] = processes
        return result
