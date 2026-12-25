"""Parse NX-OS 'show system resources' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines, placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_resources import (
        ShowSystemResourcesResultWithNulls,
    )

CpuId = Annotated[str, SchemaDoc("CPU label, such as CPU0.")]


class CpuStates(TypedDict, total=False):
    """CPU time distribution."""

    user_percent: float
    kernel_percent: float
    idle_percent: float


class LoadAverage(TypedDict, total=False):
    """Load averages over the three sampling periods."""

    one_minute: float
    five_minutes: float
    fifteen_minutes: float


class Processes(TypedDict, total=False):
    """Process counts."""

    total: int
    running: int


class Memory(TypedDict, total=False):
    """Memory sizes printed in K."""

    total_kb: int
    free_kb: int
    used_kb: int


class ShowSystemResourcesResult(TypedDict):
    """Load, processes, CPU states, and memory usage."""

    load_average: LoadAverage
    processes: Processes
    cpu_states: CpuStates
    cpus: NotRequired[dict[CpuId, CpuStates]]
    memory_usage: Memory
    kernel_vmalloc: NotRequired[Memory]
    kernel_buffers_used_kb: NotRequired[int]
    kernel_cached_used_kb: NotRequired[int]
    current_memory_status: NotRequired[str]


_CPU = re.compile(r"(CPU\d*) states\s*:\s*(\S+) user,\s*(\S+) kernel,\s*(\S+) idle")
_LOAD = re.compile(
    r"Load average:\s*1 minute: (\S+)\s+5 minutes: (\S+)"
    r"\s+15 minutes: (\S+)"
)


def _decimals(
    fields: tuple[str, ...], values: tuple[str, ...], line: str
) -> dict[str, float]:
    result: dict[str, float] = {}
    for field, token in zip(fields, values, strict=True):
        suffix = "%" if field.endswith("_percent") else ""
        value = token.removesuffix(suffix)
        if placeholder(value):
            continue
        if not token.endswith(suffix) or not re.fullmatch(r"\d+(?:\.\d+)?", value):
            raise ValueError(f"Invalid resource value: {line}")
        result[field] = float(value)
    return result


def _sizes(
    fields: tuple[str, ...], values: tuple[str, ...], line: str
) -> dict[str, int]:
    if any(not v.endswith("K") and not placeholder(v) for v in values):
        raise ValueError(f"Invalid memory size: {line}")
    return counts(fields, [v.removesuffix("K") for v in values], line)


def _memory(data: dict[str, object], line: str) -> None:
    usage = re.fullmatch(
        r"Memory usage:\s*(\S+) total,\s*(\S+) used,\s*(\S+) free", line
    )
    if usage:
        memory = _sizes(("total_kb", "used_kb", "free_kb"), usage.groups(), line)
        insert(data, "memory_usage", memory, line)
    elif vm := re.fullmatch(r"Kernel vmalloc:\s*(\S+) total,\s*(\S+) free", line):
        insert(
            data,
            "kernel_vmalloc",
            _sizes(("total_kb", "free_kb"), vm.groups(), line),
            line,
        )
    elif used := re.fullmatch(r"Kernel (buffers|cached)\s*:\s*(\S+) Used", line):
        field = f"kernel_{used[1]}_used_kb"
        if size := _sizes((field,), (used[2],), line):
            insert(data, field, size[field], line)
    elif status := re.fullmatch(r"Current memory status:\s*(.+)", line):
        if not placeholder(status[1]):
            insert(data, "current_memory_status", status[1], line)
    else:
        raise ValueError(f"Unexpected system resource row: {line}")


@register(OS.CISCO_NXOS, "show system resources")
class ShowSystemResourcesParser(
    BaseParser[ShowSystemResourcesResult, "ShowSystemResourcesResultWithNulls"]
):
    """Parse 'show system resources'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemResourcesResult:
        """Read the CLI output."""
        data: dict[str, object] = {}
        cpus: dict[str, CpuStates] = {}
        for line in lines(output, "show system resources"):
            if cpu := _CPU.fullmatch(line):
                states = cast(
                    CpuStates,
                    _decimals(
                        ("user_percent", "kernel_percent", "idle_percent"),
                        cpu.groups()[1:],
                        line,
                    ),
                )
                if cpu[1] == "CPU":
                    insert(data, "cpu_states", states, line)
                else:
                    insert(cpus, cpu[1], states, line)
            elif load := _LOAD.fullmatch(line):
                insert(
                    data,
                    "load_average",
                    _decimals(
                        ("one_minute", "five_minutes", "fifteen_minutes"),
                        load.groups(),
                        line,
                    ),
                    line,
                )
            elif processes := re.fullmatch(
                r"Processes\s*:\s*(\S+) total,\s*(\S+) running", line
            ):
                insert(
                    data,
                    "processes",
                    counts(("total", "running"), list(processes.groups()), line),
                    line,
                )
            else:
                _memory(data, line)
        if cpus:
            data["cpus"] = cpus
        if missing := ShowSystemResourcesResult.__required_keys__ - data.keys():
            raise ValueError(f"Missing resource sections: {sorted(missing)}")
        return cast(ShowSystemResourcesResult, data)
