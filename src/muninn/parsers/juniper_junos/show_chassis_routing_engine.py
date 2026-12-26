"""Parser for 'show chassis routing-engine' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._chassis import (
    PLACEHOLDER,
    TEMPERATURE,
    SlotNumber,
    blocks,
    check_new,
    columns_at,
    lines,
    present,
)

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_routing_engine import (
        ShowChassisRoutingEngineResultWithNulls,
    )


Interval = Annotated[str, SchemaDoc("CPU sampling interval as printed.")]


class CpuUsage(TypedDict):
    """CPU utilization percentages for one sample."""

    user_percent: NotRequired[int]
    background_percent: NotRequired[int]
    kernel_percent: NotRequired[int]
    interrupt_percent: NotRequired[int]
    idle_percent: NotRequired[int]


class RoutingEngine(TypedDict):
    """Routing engine status, resources, and reboot history."""

    current_state: NotRequired[str]
    election_priority: NotRequired[str]
    temperature_c: NotRequired[int]
    temperature_f: NotRequired[int]
    cpu_temperature_c: NotRequired[int]
    cpu_temperature_f: NotRequired[int]
    dram_mb: NotRequired[int]
    installed_dram_mb: NotRequired[int]
    memory_utilization_percent: NotRequired[int]
    cpu: NotRequired[CpuUsage]
    cpu_by_interval: NotRequired[dict[Interval, CpuUsage]]
    model: NotRequired[str]
    serial_id: NotRequired[str]
    start_time: NotRequired[str]
    uptime: NotRequired[str]
    last_reboot_reason: NotRequired[str]
    load_average_1min: NotRequired[float]
    load_average_5min: NotRequired[float]
    load_average_15min: NotRequired[float]


class ShowChassisRoutingEngineResult(TypedDict):
    """Routing engines by slot number."""

    slots: dict[SlotNumber, RoutingEngine]


_TEXT = {
    "Current state": "current_state",
    "Election priority": "election_priority",
    "Model": "model",
    "Serial ID": "serial_id",
    "Start time": "start_time",
    "Uptime": "uptime",
    "Last reboot reason": "last_reboot_reason",
}
_NUMBERS = (
    (re.compile(rf"Temperature\s+{TEMPERATURE}"), ("temperature_c", "temperature_f")),
    (
        re.compile(rf"CPU temperature\s+{TEMPERATURE}"),
        ("cpu_temperature_c", "cpu_temperature_f"),
    ),
    (
        re.compile(r"DRAM\s+(\S+) MB \((\S+) MB installed\)"),
        ("dram_mb", "installed_dram_mb"),
    ),
    (
        re.compile(r"Memory utilization\s+(\S+) percent"),
        ("memory_utilization_percent",),
    ),
)
_CPU = re.compile(
    rf"(User|Background|Kernel|Interrupt|Idle)\s+(?:(\S+) percent|{PLACEHOLDER})"
)


def _field(data: dict[str, object], row: str) -> None:
    for pattern, keys in _NUMBERS:
        if match := pattern.fullmatch(row):
            for key, value in zip(keys, match.groups(), strict=True):
                check_new(data, key, row)
                if present(value):
                    try:
                        data[key] = int(value)
                    except ValueError as exc:
                        raise ValueError(f"Invalid engine reading: {row}") from exc
            return
    if re.fullmatch(
        rf"(?:Temperature|CPU temperature|DRAM|Memory utilization)\s+{PLACEHOLDER}", row
    ):
        return
    parts = re.split(r"\s{2,}", row, maxsplit=1)
    if len(parts) != 2 or parts[0] not in _TEXT:
        raise ValueError(f"Invalid routing engine field: {row}")
    key = _TEXT[parts[0]]
    check_new(data, key, row)
    if present(parts[1]):
        data[key] = parts[1]


def _loads(data: dict[str, object], header: str, row: str) -> None:
    values = row.split()
    if len(values) < 3:
        starts = [m.start() for m in re.finditer(r"\d+\s+minute", header)]
        if not values or row[: starts[0]].strip():
            raise ValueError(f"Invalid load averages: {row}")
        values = columns_at(row, starts)
    keys = ("load_average_1min", "load_average_5min", "load_average_15min")
    try:
        for key, value in zip(keys, values, strict=True):
            check_new(data, key, row)
            if present(value):
                data[key] = float(value)
    except ValueError as exc:
        raise ValueError(f"Invalid load averages: {row}") from exc


def _cpu(data: dict[str, object], match: re.Match[str]) -> dict[str, int]:
    cpu: dict[str, int] = {}
    if interval := match[1]:
        samples = cast(
            dict[str, dict[str, int]], data.setdefault("cpu_by_interval", {})
        )
        check_new(samples, interval, match[0])
        samples[interval] = cpu
    else:
        check_new(data, "cpu", match[0])
        data["cpu"] = cpu
    return cpu


def _engine(slot: str, body: list[str]) -> RoutingEngine:
    data: dict[str, object] = {}
    cpu = None
    rows = iter(body)
    for raw in rows:
        row = raw.strip()
        if match := re.fullmatch(r"(?:(\d+ (?:sec|min)) )?CPU utilization:", row):
            cpu = _cpu(data, match)
        elif cpu is not None and (match := _CPU.fullmatch(row)):
            key = match[1].lower() + "_percent"
            check_new(cpu, key, row)
            if match[2] and present(match[2]):
                if not match[2].isdigit():
                    raise ValueError(f"Invalid CPU reading: {row}")
                cpu[key] = int(match[2])
        elif " ".join(row.split()) == "Load averages: 1 minute 5 minute 15 minute":
            _loads(data, raw, next(rows, ""))
        else:
            cpu = None
            _field(data, row)
    if not body:
        raise ValueError(f"Missing details for slot {slot}")
    return cast(RoutingEngine, data)


@register(OS.JUNIPER_JUNOS, "show chassis routing-engine no-forwarding")
@register(OS.JUNIPER_JUNOS, "show chassis routing-engine")
class ShowChassisRoutingEngineParser(
    BaseParser[
        ShowChassisRoutingEngineResult, "ShowChassisRoutingEngineResultWithNulls"
    ]
):
    """Parse 'show chassis routing-engine' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowChassisRoutingEngineResult:
        """Parse the CLI output."""
        rows = lines(output, r"show chassis routing-engine(?: no-forwarding)?")
        groups = blocks(
            [row for row in rows if row.strip() != "Routing Engine status:"],
            r"Slot (\d+):",
            keep_indent=True,
        )
        return {"slots": {slot: _engine(slot, body) for slot, body in groups.items()}}
