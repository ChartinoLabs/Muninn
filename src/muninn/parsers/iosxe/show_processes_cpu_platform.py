"""Parse IOS-XE 'show processes cpu platform' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, is_placeholder, sparse_row
from ._security import report_rows
from .show_processes_memory_platform_sorted import ProcessId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_processes_cpu_platform import (
        ShowProcessesCpuPlatformResultWithNulls,
    )


CoreId = Annotated[str, SchemaDoc("CPU core number.")]
PlaneName = Annotated[str, SchemaDoc("Plane name, such as Control or Data.")]


class Utilization(TypedDict):
    """CPU utilization percentages over the three intervals."""

    cpu_util_five_sec: NotRequired[int]
    cpu_util_one_min: NotRequired[int]
    cpu_util_five_min: NotRequired[int]


class ProcessEntry(TypedDict):
    """Parent process, CPU percentages, status, size, and name."""

    ppid: NotRequired[int]
    cpu_five_sec: NotRequired[int]
    cpu_one_min: NotRequired[int]
    cpu_five_min: NotRequired[int]
    status: NotRequired[str]
    size: NotRequired[int]
    name: NotRequired[str]


class ShowProcessesCpuPlatformResult(Utilization):
    """Platform utilization and the process table in CLI order."""

    load_five_sec: NotRequired[int]
    load_five_sec_interrupt: NotRequired[int]
    load_one_min: NotRequired[int]
    load_five_min: NotRequired[int]
    time_source: NotRequired[str]
    time: NotRequired[str]
    cores: NotRequired[dict[CoreId, Utilization]]
    plane_process_utilization: NotRequired[dict[PlaneName, Utilization]]
    processes: NotRequired[dict[ProcessId, ProcessEntry]]


_PERCENT = r"(\d+%|(?i:N/A|none|unknown|not set|--?)%?)"
_INTERVALS = (
    rf"utilization for five seconds:\s*{_PERCENT},"
    rf"\s*one minute:\s*{_PERCENT},\s*five minutes:\s*{_PERCENT}"
)
_UTIL = re.compile(r"(?:Core (\d+):\s*)?CPU " + _INTERVALS)
_PLANE = re.compile(r"(\S+) plane process " + _INTERVALS)
_LOAD = re.compile(
    rf"Load for five secs:\s*{_PERCENT}/{_PERCENT};\s*one minute:\s*{_PERCENT};"
    rf"\s*five minutes:\s*{_PERCENT}"
)
_ROW = re.compile(
    rf"(\d+)\s+(\S+)\s+{_PERCENT}\s+{_PERCENT}\s+{_PERCENT}"
    r"\s+(\S+)\s+(\S+)(?:\s+(.+))?"
)
_UTIL_KEYS = ("cpu_util_five_sec", "cpu_util_one_min", "cpu_util_five_min")
_LOAD_KEYS = (
    "load_five_sec",
    "load_five_sec_interrupt",
    "load_one_min",
    "load_five_min",
)
_PROCESS_KEYS = (
    "ppid",
    "cpu_five_sec",
    "cpu_one_min",
    "cpu_five_min",
    "status",
    "size",
    "name",
)


def _fields(keys: tuple[str, ...], values: tuple, line: str) -> dict:
    entry = {}
    for key, value in zip(keys, values, strict=True):
        if value is None:
            continue
        if key.startswith(("cpu_", "load_")):
            value = value.removesuffix("%")
        if is_placeholder(value):
            continue
        if key in {"status", "name", "time_source", "time"}:
            entry[key] = value
        elif value.isdecimal():
            entry[key] = int(value)
        else:
            raise ValueError(f"Invalid CPU value: {line}")
    return entry


def _summary(line: str, result: dict, seen: set[str]) -> None:
    if match := _UTIL.fullmatch(line):
        key = "utilization"
        values = _fields(_UTIL_KEYS, match.groups()[1:], line)
        if (core := match[1]) is not None:
            add(result.setdefault("cores", {}), core, values, line)
            return
    elif match := _PLANE.fullmatch(line):
        values = _fields(_UTIL_KEYS, match.groups()[1:], line)
        add(result.setdefault("plane_process_utilization", {}), match[1], values, line)
        return
    elif match := re.fullmatch(r"Time source is (\S+),\s*(.+)", line):
        key = "time"
        values = _fields(("time_source", "time"), match.groups(), line)
    elif match := _LOAD.fullmatch(line):
        key = "load"
        values = _fields(_LOAD_KEYS, match.groups(), line)
    else:
        raise ValueError(f"Invalid CPU summary: {line}")
    if key in seen:
        raise ValueError(f"Repeated {key}: {line}")
    seen.add(key)
    result.update(values)


def _process(line: str, processes: dict[str, ProcessEntry]) -> None:
    match = _ROW.fullmatch(sparse_row(line, (7, 15, 23, 31, 39, 47, 59)).strip())
    if not match or match[1] in processes:
        raise ValueError(f"Invalid or duplicate process: {line}")
    processes[match[1]] = cast(
        ProcessEntry, _fields(_PROCESS_KEYS, match.groups()[1:], line)
    )


@register(
    OS.CISCO_IOSXE,
    r"show processes cpu platform sorted (?P<interval>[^\s|]+) "
    r"profile (?P<profile>[^\s|]+)",
    doc_template="show processes cpu platform sorted <interval> profile <profile>",
)
@register(
    OS.CISCO_IOSXE,
    r"show processes cpu platform sorted profile (?P<profile>[^\s|]+)",
    doc_template="show processes cpu platform sorted profile <profile>",
)
@register(
    OS.CISCO_IOSXE,
    r"show processes cpu platform profile (?P<profile>[^\s|]+)",
    doc_template="show processes cpu platform profile <profile>",
)
@register(OS.CISCO_IOSXE, "show processes cpu platform sorted")
@register(OS.CISCO_IOSXE, "show processes cpu platform")
class ShowProcessesCpuPlatformParser(
    BaseParser[
        ShowProcessesCpuPlatformResult, "ShowProcessesCpuPlatformResultWithNulls"
    ]
):
    """Parse 'show processes cpu platform' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowProcessesCpuPlatformResult:
        """Read aggregate, per-core, and plane utilization followed by processes."""
        result: dict = {}
        seen: set[str] = set()
        command = (
            r"show processes cpu platform"
            r"(?: sorted|(?: sorted(?: \S+)?)? profile \S+)?"
        )
        for raw in report_rows(output, command):
            line = raw.strip()
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if "processes" in result:
                _process(raw, result["processes"])
            elif line.split() == "Pid PPid 5Sec 1Min 5Min Status Size Name".split():
                result["processes"] = {}
            else:
                _summary(line, result, seen)
        if "cores" not in result and "utilization" not in seen:
            raise ValueError("Missing platform CPU summary")
        return cast(ShowProcessesCpuPlatformResult, result)
