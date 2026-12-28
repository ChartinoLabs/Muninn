"""Parse FastPath thread statistics on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, cli_lines, counter_value, is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_stats import ShowSystemStatsResultWithNulls


DescriptorName = Annotated[str, SchemaDoc("FastPath file descriptor name.")]
Interval = Annotated[str, SchemaDoc("Clock and CPU sampling interval with units.")]


class FastPathCounters(TypedDict, total=False):
    """FastPath thread activity and runtime measurements."""

    minimum_packet_received: int
    maximum_packet_received: int
    minimum_message_sent: int
    maximum_message_sent: int
    total_message_received: int
    total_message_sent: int
    minimum_clock_runtime_ms: int
    maximum_clock_runtime_ms: int
    minimum_cpu_runtime_ms: int
    maximum_cpu_runtime_ms: int
    fastpath_invocation: int
    epoll_timeout: int
    epoll_intr: int
    fastpath_triggered_by_ios_thread: int
    wakeup: int
    fastpath_top_epoll_error: int
    second_level_epoll_error: int
    special_ipc_request: int
    wakeup_efd_ready: int
    rd_efd_ready: int
    rd_efd_processed: int
    rd_hdlr_efd_ready: int
    rd_hdlr_efd_processed: int
    wr_efd_ready: int
    wr_efd_processed: int
    ios_triggered_by_fastpath_thread: int
    ios_triggered_by_packet_thread: int
    ios_scheduler_thread_wakeup: int
    console_data_path_invocation: int
    stdout_data_path_invocation: int
    chasfs_process_thread_event_invocation: int
    tipc_process_thread_event_invocation: int
    memory_allocation_failures: int
    read_paused: int
    read_pause_cleared: int
    read_disabled: int
    read_disable_cleared: int


class FileDescriptor(TypedDict):
    """Descriptor number and any reported epoll errors."""

    fd: NotRequired[int]
    epoll_add_failed: NotRequired[int]
    epoll_del_failed: NotRequired[int]


class ReadState(TypedDict, total=False):
    """Current read state, separate from cumulative activity counts."""

    read_paused: str
    read_disabled: str


class Utilization(TypedDict, total=False):
    """Clock and CPU utilization over one sampling interval."""

    clock_percent: int
    cpu_percent: int


class ShowSystemStatsResult(TypedDict):
    """FastPath thread statistics, state, and timing."""

    syspage_index: NotRequired[int]
    counters: FastPathCounters
    file_descriptors: NotRequired[dict[DescriptorName, FileDescriptor]]
    current_state: NotRequired[ReadState]
    clock_cpu_utilization: NotRequired[dict[Interval, Utilization]]
    maximum_mutex_acquire_time_ms: NotRequired[int]
    maximum_mutex_acquire_time_at: NotRequired[str]


_DESCRIPTOR = re.compile(
    rf"(rd_efd|rd_hdlr_efd|wr_efd) ({NUMBER}) "
    rf"\(epoll add failed ({NUMBER}), epoll del failed ({NUMBER})\)"
)
_STATE = re.compile(r"Current state: read paused: ([^,]+), read disabled: ([^,]+)")
_MUTEX = re.compile(rf"Maximum mutex acquire time: ({NUMBER}) msec at (.+)")
_UTILIZATION = "Clock/CPU utilization with "
_STATUS_LABELS = ("Current state:", _UTILIZATION, "Maximum mutex acquire time:")


def _counters(line: str, values: dict[str, int | None]) -> None:
    for item in line.split(","):
        match = re.fullmatch(rf"({NUMBER}) (msec )?(.+)", item.strip())
        if not match:
            raise ValueError(f"Invalid FastPath counter: {line}")
        key = match[3].lower().replace(" ", "_")
        if match[2]:
            key += "_ms"
        if key not in FastPathCounters.__annotations__:
            raise ValueError(f"Unknown FastPath counter: {line}")
        add(values, key, counter_value(match[1], line), line)


def _descriptor(value: str, line: str) -> FileDescriptor:
    fd = counter_value(value, line)
    return {} if fd is None else FileDescriptor(fd=fd)


def _activity(lines: list[str], result: ShowSystemStatsResult) -> None:
    values: dict[str, int | None] = {}
    descriptors: dict[str, FileDescriptor] = {}
    for line in lines:
        if match := re.fullmatch(
            rf"mstr_efd ({NUMBER}), fastpath_wakeup_fd ({NUMBER})", line
        ):
            add(descriptors, "mstr_efd", _descriptor(match[1], line), line)
            add(
                descriptors,
                "fastpath_wakeup_fd",
                _descriptor(match[2], line),
                line,
            )
        elif match := _DESCRIPTOR.fullmatch(line):
            entry = _descriptor(match[2], line)
            if (count := counter_value(match[3], line)) is not None:
                entry["epoll_add_failed"] = count
            if (count := counter_value(match[4], line)) is not None:
                entry["epoll_del_failed"] = count
            add(descriptors, match[1], entry, line)
        else:
            _counters(line, values)
    if not values:
        raise ValueError("Missing FastPath counters")
    result["counters"] = cast(
        FastPathCounters, {k: v for k, v in values.items() if v is not None}
    )
    if descriptors:
        result["file_descriptors"] = descriptors


def _utilization(line: str) -> dict[str, Utilization]:
    intervals: dict[str, Utilization] = {}
    for pair in line.removeprefix(_UTILIZATION).split(","):
        match = re.fullmatch(
            rf"(\d+ (?:seconds|min)) ({NUMBER})%/({NUMBER})%", pair.strip()
        )
        if not match:
            raise ValueError(f"Invalid clock/CPU utilization: {line}")
        entry: Utilization = {}
        if (clock := counter_value(match[2], line)) is not None:
            entry["clock_percent"] = clock
        if (cpu := counter_value(match[3], line)) is not None:
            entry["cpu_percent"] = cpu
        add(intervals, match[1], entry, line)
    return intervals


def _status(lines: list[str], result: ShowSystemStatsResult) -> None:
    seen_mutex = False
    for line in lines:
        if (match := _STATE.fullmatch(line)) and "current_state" not in result:
            state: ReadState = {}
            if not is_placeholder(match[1]):
                state["read_paused"] = match[1]
            if not is_placeholder(match[2]):
                state["read_disabled"] = match[2]
            result["current_state"] = state
        elif line.startswith(_UTILIZATION) and "clock_cpu_utilization" not in result:
            result["clock_cpu_utilization"] = _utilization(line)
        elif (match := _MUTEX.fullmatch(line)) and not seen_mutex:
            seen_mutex = True
            if (time := counter_value(match[1], line)) is not None:
                result["maximum_mutex_acquire_time_ms"] = time
            if not is_placeholder(match[2]):
                result["maximum_mutex_acquire_time_at"] = match[2]
        else:
            raise ValueError(f"Unexpected FastPath status: {line}")


@register(OS.CISCO_IOSXE, "show platform software infrastructure thread fastpath")
@register(OS.CISCO_IOSXE, "show platform software infrastructure thread fastpath.")
@register(OS.CISCO_IOSXE, "show system stats")
class ShowSystemStatsParser(
    BaseParser[ShowSystemStatsResult, "ShowSystemStatsResultWithNulls"]
):
    """Parse 'show system stats'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemStatsResult:
        """Separate FastPath counters from similarly named current state fields."""
        lines = cli_lines(output)
        if not lines or not (
            match := re.fullmatch(
                rf"Syspage index for the Fastpath thread: ({NUMBER})", lines[0]
            )
        ):
            raise ValueError(f"Expected FastPath syspage index: {lines[:1]}")
        if len(lines) < 2 or lines[1] != "Statistics for FastPath thread activities:":
            raise ValueError(f"Expected FastPath statistics heading: {lines[1:2]}")
        result = ShowSystemStatsResult(counters={})
        if (index := counter_value(match[1], lines[0])) is not None:
            result["syspage_index"] = index
        end = next(
            (i for i, line in enumerate(lines) if line.startswith(_STATUS_LABELS)),
            len(lines),
        )
        _activity(lines[2:end], result)
        _status(lines[end:], result)
        return result
