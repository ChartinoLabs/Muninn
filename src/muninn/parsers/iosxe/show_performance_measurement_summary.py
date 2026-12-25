"""Parse IOS-XE show performance-measurement summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._mpls import NUMBER, MplsLines, has_value
from ._performance_measurement import LastError, last_error, pm_lines, read_fields
from ._segment_routing import check_key, columns

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_performance_measurement_summary import (
        ShowPerformanceMeasurementSummaryResultWithNulls,
    )

MeasurementName = Annotated[
    str, SchemaDoc("Measurement heading, such as Interface Delay-Measurement.")
]
Feature = Annotated[
    str, SchemaDoc("Hardware capability including any printed RFC reference.")
]
QueueName = Annotated[str, SchemaDoc("Performance measurement queue name.")]
PortUse = Annotated[str, SchemaDoc("UDP port use, such as TWAMP QUERY.")]
Component = Annotated[str, SchemaDoc("Component reporting the last error.")]
TaskName = Annotated[str, SchemaDoc("Runtime task name.")]


class Packets(TypedDict, total=False):
    """Packet counters."""

    total_sent: int
    total_received: int


class TxErrors(TypedDict, total=False):
    """Detailed transmit errors."""

    total_interface_down: int
    total_no_mpls_caps: int
    total_no_ip_address: int
    total_other: int


class RxErrors(TypedDict, total=False):
    """Detailed receive errors."""

    total_negative_delay: int
    total_delay_threshold_exceeded: int
    total_missing_tx_timestamp: int
    total_missing_rx_timestamp: int
    total_probe_full: int
    total_probe_not_started: int
    total_control_code_error: int
    total_control_code_notif: int


class Errors(TypedDict, total=False):
    """Summary totals or detailed error counters by direction."""

    total_sent_errors: int
    total_received_errors: int
    tx: TxErrors
    rx: RxErrors


class Probes(TypedDict, total=False):
    """Probe counts."""

    total_started: int
    total_completed: int
    total_incomplete: int
    total_advertisements: int


class Counters(TypedDict, total=False):
    """Counters for a measurement type."""

    packets: Packets
    errors: Errors
    probes: Probes


class Measurement(TypedDict, total=False):
    """Session count and measurements for one heading."""

    total_sessions: int
    counters: Counters


class GlobalCounters(TypedDict, total=False):
    """Global packet and session counts."""

    total_packets_sent: int
    total_query_packets_received: int
    total_invalid_session_id: int
    total_no_session: int


class Queue(TypedDict, total=False):
    """Queue depth and high water mark."""

    size: int
    enqueues: int
    high_water_mark: int
    high_water_mark_time: str


class Runtime(TypedDict, total=False):
    """PM runtime statistics for a task."""

    last: int
    avg: int
    total: int
    count: int
    wrapped: int


class ShowPerformanceMeasurementSummaryResult(TypedDict, total=False):
    """Performance measurement totals, capabilities, and private statistics."""

    total_interfaces: int
    total_sr_policies: int
    total_endpoints: int
    maximum_pps: int
    dual_color_gre_bit_position: int
    dual_color_gre_status: str
    dual_color_gre_last_success: int
    measurements: dict[MeasurementName, Measurement]
    global_counters: GlobalCounters
    hardware_support: dict[Feature, str]
    max_packets_per_burst: int
    queues: dict[QueueName, Queue]
    udp_ports: dict[AddressFamily, dict[PortUse, int]]
    last_errors: dict[Component, LastError]
    pm_runtime: dict[TaskName, Runtime]


def _errors(lines: MplsLines) -> Errors:
    entry = Errors()
    read_fields(
        lines,
        entry,
        counters={
            "Total sent errors": "total_sent_errors",
            "Total received errors": "total_received_errors",
        },
    )
    if lines.accept("TX:"):
        tx = TxErrors()
        read_fields(
            lines,
            tx,
            counters={
                "Total interface down": "total_interface_down",
                "Total no MPLS caps": "total_no_mpls_caps",
                "Total no IP address": "total_no_ip_address",
                "Total other": "total_other",
            },
        )
        entry["tx"] = tx
    if lines.accept("RX:"):
        rx = RxErrors()
        read_fields(
            lines,
            rx,
            counters={
                "Total negative delay": "total_negative_delay",
                "Total delay threshold exceeded": "total_delay_threshold_exceeded",
                "Total missing TX timestamp": "total_missing_tx_timestamp",
                "Total missing RX timestamp": "total_missing_rx_timestamp",
                "Total probe full": "total_probe_full",
                "Total probe not started": "total_probe_not_started",
                "Total control code error": "total_control_code_error",
                "Total control code notif": "total_control_code_notif",
            },
        )
        entry["rx"] = rx
    return entry


def _measurement(lines: MplsLines) -> Measurement:
    entry = Measurement()
    read_fields(lines, entry, counters={"Total sessions": "total_sessions"})
    if not lines.accept("Counters:"):
        return entry
    counters = Counters()
    if lines.accept("Packets:"):
        packets = Packets()
        read_fields(
            lines,
            packets,
            counters={"Total sent": "total_sent", "Total received": "total_received"},
        )
        counters["packets"] = packets
    if lines.accept("Errors:"):
        counters["errors"] = _errors(lines)
    if lines.accept("Probes:"):
        probes = Probes()
        read_fields(
            lines,
            probes,
            counters={
                "Total started": "total_started",
                "Total completed": "total_completed",
                "Total incomplete": "total_incomplete",
                "Total advertisements": "total_advertisements",
            },
        )
        counters["probes"] = probes
    entry["counters"] = counters
    return entry


def _totals(lines: MplsLines, result: ShowPerformanceMeasurementSummaryResult) -> None:
    read_fields(
        lines,
        result,
        counters={
            "Total interfaces": "total_interfaces",
            "Total SR Policies": "total_sr_policies",
            "Total endpoints": "total_endpoints",
        },
    )
    if (row := lines.accept(rf"Maximum PPS\s*:\s*{NUMBER} pkts/sec")) and row[1]:
        result["maximum_pps"] = int(row[1])
    if row := lines.accept(
        rf"Dual-color gre bit-position\s*:\s*{NUMBER}"
        rf"(?: - (.+), last success {NUMBER})?"
    ):
        if row[1]:
            result["dual_color_gre_bit_position"] = int(row[1])
        if has_value(row[2]):
            result["dual_color_gre_status"] = row[2]
        if row[3]:
            result["dual_color_gre_last_success"] = int(row[3])


def _global(lines: MplsLines, result: ShowPerformanceMeasurementSummaryResult) -> None:
    if lines.accept("Global Counters:"):
        counters = GlobalCounters()
        read_fields(
            lines,
            counters,
            counters={
                "Total packets sent": "total_packets_sent",
                "Total query packets received": "total_query_packets_received",
                "Total invalid session id": "total_invalid_session_id",
                "Total no session": "total_no_session",
            },
        )
        result["global_counters"] = counters
    seen: set[str] = set()
    while row := lines.accept(r"HW Support for (.+?)\s*:\s*(.+)"):
        if row[1] in seen:
            raise ValueError(f"Duplicate hardware capability: {row[0]}")
        seen.add(row[1])
        if has_value(row[2]):
            result.setdefault("hardware_support", {})[row[1]] = row[2]


def _private(lines: MplsLines, result: ShowPerformanceMeasurementSummaryResult) -> None:
    read_fields(
        lines, result, counters={"Max packets per burst": "max_packets_per_burst"}
    )
    while row := lines.accept(r"(.+) queue:"):
        queues = result.setdefault("queues", {})
        check_key(queues, row[1], row[0])
        queue = Queue()
        read_fields(
            lines,
            queue,
            counters={
                "Size": "size",
                "Enqueues": "enqueues",
                "High water mark": "high_water_mark",
            },
            text={"High water mark time": "high_water_mark_time"},
        )
        queues[row[1]] = queue
    _ports(lines, result)
    while row := lines.accept(r"Last Error \[(.+)\]:"):
        errors = result.setdefault("last_errors", {})
        check_key(errors, row[1], row[0])
        errors[row[1]] = last_error(lines)


def _ports(lines: MplsLines, result: ShowPerformanceMeasurementSummaryResult) -> None:
    seen: set[tuple[str, str]] = set()
    while row := lines.accept(rf"UDP Port (.+) (\S+)\s*:\s*{NUMBER}"):
        use, family, port = row.groups()
        if (family, use) in seen:
            raise ValueError(f"Duplicate UDP port: {row[0]}")
        seen.add((family, use))
        if port:
            result.setdefault("udp_ports", {}).setdefault(family, {})[use] = int(port)


def _runtime_row(lines: MplsLines, header: str) -> tuple[str, list[str]]:
    if row := lines.accept(r"(.+?)" + rf"\s+{NUMBER}" * 5):
        return row[1], list(row.groups()[1:])
    width = header.index("LAST")
    raw = lines.take(r".+")[0]
    name = raw[:width].strip()
    cells = raw[width:]
    if tail := lines.accept(NUMBER + rf"(?:\s+{NUMBER})" * 4):
        return raw, list(tail.groups())
    if not cells or not re.fullmatch(rf"\s*{NUMBER}(?:\s+{NUMBER})*", cells):
        raise ValueError(f"Invalid runtime row: {raw}")
    return name, columns(header[width:], cells)


def _runtime(lines: MplsLines) -> dict[str, Runtime]:
    header = lines.take(r"NAME\s+LAST\s+AVG\s+TOTAL\s+CNT\s+WRAPPED")
    tasks: dict[str, Runtime] = {}
    while lines.line:
        raw = lines.line
        name, values = _runtime_row(lines, header[0])
        check_key(tasks, name, raw)
        last, avg, total, count, wrapped = values
        task = Runtime()
        if has_value(last):
            task["last"] = int(last)
        if has_value(avg):
            task["avg"] = int(avg)
        if has_value(total):
            task["total"] = int(total)
        if has_value(count):
            task["count"] = int(count)
        if has_value(wrapped):
            task["wrapped"] = int(wrapped)
        tasks[name] = task
    return tasks


@register(OS.CISCO_IOSXE, "show performance-measurement summary detail private")
@register(OS.CISCO_IOSXE, "show performance-measurement summary private")
@register(OS.CISCO_IOSXE, "show performance-measurement summary detail")
@register(OS.CISCO_IOSXE, "show performance-measurement summary")
class ShowPerformanceMeasurementSummaryParser(
    BaseParser[
        ShowPerformanceMeasurementSummaryResult,
        "ShowPerformanceMeasurementSummaryResultWithNulls",
    ]
):
    """Parse show performance-measurement summary on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.TRACKING, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPerformanceMeasurementSummaryResult:
        """Read summary counters and any private diagnostic sections."""
        lines = pm_lines(output)
        result = ShowPerformanceMeasurementSummaryResult()
        _totals(lines, result)
        while row := lines.accept(r"(.+ \S+-Measurement):"):
            entries = result.setdefault("measurements", {})
            check_key(entries, row[1], row[0])
            entries[row[1]] = _measurement(lines)
        _global(lines, result)
        _private(lines, result)
        if lines.accept("PM RUNTIME"):
            result["pm_runtime"] = _runtime(lines)
        lines.finish()
        if not result:
            raise ValueError("Missing performance measurement summary")
        return result
