"""Parser for 'show processes cpu sorted' command on IOS/IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, number_fields, sparse_row
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, report_rows
from muninn.parsers.iosxe.show_processes_cpu_platform import (
    _UTIL_KEYS,
    CoreId,
    Utilization,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_processes_cpu_sorted import (
        ShowProcessesCpuSortedResultWithNulls,
    )

# --- Summary line ---
# "CPU utilization for five seconds: 77%/2%; one minute: 44%; five minutes: 39%"
_CPU_UTIL_RE = re.compile(
    r"CPU utilization for five seconds:\s*(\d+)%/(\d+)%;"
    r"\s*one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%"
)

# --- Optional "Load for five secs" line ---
_LOAD_RE = re.compile(
    r"Load for five secs:\s*(\d+)%/(\d+)%;"
    r"\s*one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%"
)

# --- Optional time source line ---
_TIME_SOURCE_RE = re.compile(r"Time source is (\S+),\s*(.+?)\s*$")

# --- Column header line ---
# " PID Runtime(ms)     Invoked      uSecs   5Sec   1Min   5Min TTY Process"
_HEADER_RE = re.compile(r"^\s*PID\s+Runtime")

# --- Process table row ---
# " 193        3594        1241       2896 40.00%  5.08%  1.08%   2 SSH Process"
# The trailing process name may be empty when the entire name wraps to the
# next line; capture greedily and allow empty.
_PROCESS_RE = re.compile(
    r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)"
    r"\s+(\d+\.\d+)%\s+(\d+\.\d+)%\s+(\d+\.\d+)%"
    r"\s+(\d+)\s*(.*)$"
)

_CORE = re.compile(
    rf"Core (\d+): CPU utilization for five seconds:\s*{NUMBER}%?;"
    rf"\s*one minute:\s*{NUMBER}%?;\s*five minutes:\s*{NUMBER}%?"
)
_USAGE = rf"(?:(\d+\.\d+)|{PLACEHOLDER})"
_CORE_PROCESS_RE = re.compile(
    rf"(\d+)\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}"
    rf"\s+{_USAGE}\s+{_USAGE}\s+{_USAGE}\s+{NUMBER}(?:\s+(.+))?"
)

ProcessId = Annotated[str, SchemaDoc("Process ID.")]


class ProcessEntry(TypedDict):
    """Schema for a single process entry."""

    pid: int
    runtime_ms: NotRequired[int]
    invoked: NotRequired[int]
    usecs: NotRequired[
        Annotated[int, SchemaDoc("Average CPU time per invocation in microseconds.")]
    ]
    cpu_five_sec: NotRequired[float]
    cpu_one_min: NotRequired[float]
    cpu_five_min: NotRequired[float]
    tty: NotRequired[int]
    process: NotRequired[str]


class ShowProcessesCpuSortedResult(Utilization):
    """Schema for 'show processes cpu sorted' parsed output."""

    ospf_tasks: NotRequired[list[str]]
    cpu_util_five_sec_interrupt: NotRequired[int]
    cores: NotRequired[dict[CoreId, Utilization]]
    load_five_sec: NotRequired[int]
    load_five_sec_interrupt: NotRequired[int]
    load_one_min: NotRequired[int]
    load_five_min: NotRequired[int]
    time_source: NotRequired[str]
    time: NotRequired[str]
    processes: NotRequired[dict[ProcessId, ProcessEntry]]


def _parse_summary(lines: list[str], result: dict) -> None:
    """Parse the CPU utilization summary and optional load/time headers."""
    for line in lines:
        m = _CPU_UTIL_RE.search(line)
        if m:
            result["cpu_util_five_sec"] = int(m.group(1))
            result["cpu_util_five_sec_interrupt"] = int(m.group(2))
            result["cpu_util_one_min"] = int(m.group(3))
            result["cpu_util_five_min"] = int(m.group(4))
            continue

        m = _LOAD_RE.search(line)
        if m:
            result["load_five_sec"] = int(m.group(1))
            result["load_five_sec_interrupt"] = int(m.group(2))
            result["load_one_min"] = int(m.group(3))
            result["load_five_min"] = int(m.group(4))
            continue

        m = _TIME_SOURCE_RE.search(line)
        if m:
            result["time_source"] = m.group(1)
            result["time"] = m.group(2)


def _is_summary_or_header(line: str) -> bool:
    """Return True if the line is a header/summary, not a process row."""
    if _HEADER_RE.match(line):
        return True
    if _CPU_UTIL_RE.search(line):
        return True
    if _LOAD_RE.search(line):
        return True
    return bool(_TIME_SOURCE_RE.search(line))


def _per_core(output: str) -> ShowProcessesCpuSortedResult:
    """The per-core report has no aggregate or interrupt percentage."""
    rows = report_rows(output, "show processes cpu sorted")
    cores: dict[str, Utilization] = {}
    while rows and (row := _CORE.fullmatch(rows[0].strip())):
        values = number_fields(row, "core", *_UTIL_KEYS)
        del values["core"]
        add(cores, row[1], cast(Utilization, values), rows.popleft())
    header = rows.popleft() if rows else ""
    if not cores or not re.fullmatch(
        r"PID\s+Runtime\(ms\)\s+Invoked\s+uSecs\s+5Sec\s+1Min\s+5Min\s+TTY\s+Process",
        header.strip(),
    ):
        raise ValueError(f"Invalid per-core header: {header}")
    processes: dict[str, ProcessEntry] = {}
    gaps = tuple(word.start() - 1 for word in list(re.finditer(r"\S+", header))[1:])
    column = header.index("Process")
    while rows:
        line = rows.popleft()
        padded = sparse_row(line, gaps)
        if not (row := _CORE_PROCESS_RE.fullmatch(padded.strip())):
            raise ValueError(f"Invalid process: {line}")
        entry = _process(row)
        if entry.get("process") == "-":
            del entry["process"]
        if rows and rows[0].startswith(" " * column):
            name = entry.get("process", "")
            entry["process"] = (name + " " + rows.popleft().strip()).strip()
        add(processes, row[1], entry, line)
    return ShowProcessesCpuSortedResult(cores=cores, processes=processes)


def _process(m: re.Match[str]) -> ProcessEntry:
    entry = ProcessEntry(pid=int(m[1]))
    for i, field in enumerate(
        (
            "runtime_ms",
            "invoked",
            "usecs",
            "cpu_five_sec",
            "cpu_one_min",
            "cpu_five_min",
            "tty",
        ),
        start=2,
    ):
        if m[i] is not None:
            cast(dict, entry)[field] = (
                float(m[i]) if field.startswith("cpu_") else int(m[i])
            )
    if name := (m[9] or "").rstrip():
        entry["process"] = name
    return entry


def _parse_processes(lines: list[str]) -> dict[str, ProcessEntry]:
    """Parse process rows, joining wrapped process-name continuation lines.

    IOS terminal-width wrapping splits long process names across two lines.
    A continuation line is any non-empty line that does not match the
    process-row regex and is not a known header/summary line.
    """
    processes: dict[str, ProcessEntry] = {}
    last_pid: str | None = None

    for line in lines:
        m = _PROCESS_RE.match(line)
        if m:
            pid = int(m.group(1))
            key = str(pid)
            processes[key] = _process(m)
            last_pid = key
            continue

        # Continuation candidate: non-empty, not a header/summary.
        stripped = line.strip()
        if not stripped or last_pid is None:
            continue
        if _is_summary_or_header(line):
            continue

        existing = processes[last_pid].get("process")
        processes[last_pid]["process"] = (
            (existing + " " + stripped).strip() if existing else stripped
        )

    return processes


@register(OS.CISCO_IOS, "show processes cpu sorted")
@register(OS.CISCO_IOSXE, "show processes cpu sorted")
class ShowProcessesCpuSortedParser(
    BaseParser[ShowProcessesCpuSortedResult, "ShowProcessesCpuSortedResultWithNulls"]
):
    """Parser for 'show processes cpu sorted' on IOS/IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProcessesCpuSortedResult:
        """Parse 'show processes cpu sorted' output."""
        lines = output.splitlines()
        result: dict = {}

        _parse_summary(lines, result)
        if "cpu_util_five_sec" not in result and re.search(
            r"(?m)^\s*Core \d+:", output
        ):
            return _per_core(output)
        processes = _parse_processes(lines)
        if processes or any(_HEADER_RE.match(line) for line in lines):
            result["processes"] = processes
        tasks = {
            row["process"]
            for row in processes.values()
            if "process" in row
            and re.fullmatch(r"OSPF-\d+ (?:Router|Hello)", row["process"])
        }
        if tasks:
            result["ospf_tasks"] = sorted(tasks)

        # Validate required summary fields.
        for required in (
            "cpu_util_five_sec",
            "cpu_util_five_sec_interrupt",
            "cpu_util_one_min",
            "cpu_util_five_min",
        ):
            if required not in result:
                msg = f"Missing required field: {required}"
                raise ValueError(msg)

        return cast(ShowProcessesCpuSortedResult, result)
