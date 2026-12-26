"""Parse show wireless stats client detail on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import fields
from muninn.parsers.iosxe._wireless_stats import (
    DeleteReasons,
    counters,
    delete_reasons,
    section,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_stats_client_detail import (
        ShowWirelessStatsClientDetailResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Wireless protocol and band as printed.")]
ClientState = Annotated[str, SchemaDoc("Client state name.")]
Counter = Annotated[str, SchemaDoc("Counter label within the statistics section.")]
Bucket = Annotated[str, SchemaDoc("Latency range as printed, in milliseconds.")]
HttpState = Annotated[str, SchemaDoc("HTTP daemon state or method.")]
HttpStatus = Annotated[str, SchemaDoc("HTTP status code and reason phrase.")]


class HttpTime(TypedDict, total=False):
    """HTTP daemon state timing and sample size."""

    total_ms: int
    max_ms: int
    min_ms: int
    samples: int


class StateStatistics(TypedDict, total=False):
    """Average time by state and distribution of run latency."""

    average_time_in_each_state_ms: dict[ClientState, int]
    average_run_state_latency_ms: int
    average_run_state_latency_without_user_delay_ms: int
    latency_distribution_ms: dict[Bucket, int]


class ShowWirelessStatsClientDetailResult(TypedDict, total=False):
    """Wireless client statistics grouped by the printed headings."""

    total_number_of_clients: int
    protocol_statistics: dict[Protocol, int]
    current_client_state_statistics: dict[ClientState, int]
    client_summary: dict[Counter, int]
    client_global_statistics: dict[Counter, int | list[int]]
    total_clients_recovered_from_idle_state: dict[Counter, int]
    client_state_statistics: StateStatistics
    webauth_http_statistics: dict[Counter, int]
    httpd_states: dict[HttpState, HttpTime]
    webauth_http_status_counts: dict[HttpStatus, int]
    webauth_backpressure_queue_counters: dict[Counter, int]
    dot1x_global_statistics: dict[Counter, int]
    total_client_delete_reasons: DeleteReasons


def _read_client_counts(
    lines: Lines, result: ShowWirelessStatsClientDetailResult
) -> None:
    if lines.take("Current client state statistics:"):
        lines.expect("-{3,}")
        result["current_client_state_statistics"] = counters(lines)
    if lines.take("Client Summary"):
        lines.expect("-{3,}")
        result["client_summary"] = counters(lines)
    if lines.take("client global statistics:"):
        lines.expect("-{3,}")
        result["client_global_statistics"] = _global_counts(lines)
    if lines.take("Total clients recovered from idle state:"):
        lines.expect("-{3,}")
        result["total_clients_recovered_from_idle_state"] = counters(
            lines, r"Total clients [^:]+?"
        )
        # The global mobile, key exchange, and data path counters resume
        # after the idle recovery block.
        if lines.next_line.startswith("Total "):
            counts = result.setdefault("client_global_statistics", {})
            for label, value in _global_counts(lines).items():
                add(counts, label, value, f"{label}: {value}")


def _global_counts(lines: Lines) -> dict[str, int | list[int]]:
    # The CLI prints the response errors counter twice, once among the
    # association totals and once after the WiFi Direct counts.
    result: dict[str, int | list[int]] = {}
    seen: dict[str, int] = {}
    repeated = "Total association response errors"
    errors: list[int] = []
    while row := lines.take(r"([^:]+?)\s*:\s*(.+)"):
        label = row[1]
        seen[label] = seen.get(label, 0) + 1
        if seen[label] > (2 if label == repeated else 1):
            raise ValueError(f"Duplicate global counter: {row[0]}")
        value = counter_value(row[2], row[0])
        if value is None:
            continue
        if label == repeated:
            errors.append(value)
            result[label] = errors
        else:
            result[label] = value
    if not seen:
        raise ValueError(f"Missing global counters before: {lines.next_line}")
    return result


def _state_statistics(lines: Lines) -> StateStatistics:
    lines.expect("-{3,}")
    result = StateStatistics()
    if lines.take(r"Average Time in Each State \(ms\)"):
        result["average_time_in_each_state_ms"] = counters(
            lines, r"(?!Average Run State Latency )[^:]+?"
        )
    latency = lines.number(r"Average Run State Latency \(ms\)\s*:\s*(.+)")
    if latency is not None:
        result["average_run_state_latency_ms"] = latency
    latency = lines.number(
        r"Average Run State Latency without user delay \(ms\)\s*:\s*(.+)"
    )
    if latency is not None:
        result["average_run_state_latency_without_user_delay_ms"] = latency
    if lines.take(r"Latency Distribution \(ms\)"):
        result["latency_distribution_ms"] = counters(lines)
    return result


def _read_webauth(lines: Lines, result: ShowWirelessStatsClientDetailResult) -> None:
    if lines.take("Webauth HTTP Statistics"):
        lines.expect("-{3,}")
        result["webauth_http_statistics"] = counters(lines)
    if lines.take(r"Time spent in each httpd states \(in msecs\)"):
        result["httpd_states"] = _timings(lines)
    if lines.take("Webauth HTTP status counts"):
        lines.expect("-{3,}")
        result["webauth_http_status_counts"] = counters(lines)
    if lines.take("Webauth backpressure queue counters"):
        lines.expect("-{3,}")
        result["webauth_backpressure_queue_counters"] = counters(lines)


def _timings(lines: Lines) -> dict[str, HttpTime]:
    section(lines, r"Total\s+Max\s+Min\s+Samples")
    pattern = (
        rf"(.+?)\s+(?P<total_ms>{NUMBER})\s+(?P<max_ms>{NUMBER})\s+"
        rf"(?P<min_ms>{NUMBER})\s+(?P<samples>{NUMBER})"
    )
    result: dict[str, HttpTime] = {}
    while row := lines.take(pattern):
        add(result, row[1], cast(HttpTime, fields(row, *row.groupdict())), row[0])
    if not result:
        raise ValueError(f"Expected HTTP timing row: {lines.next_line}")
    return result


def _dot1x(lines: Lines) -> dict[str, int]:
    result: dict[str, int] = {}
    seen: set[str] = set()
    while lines.next_line and lines.next_line != "Total client delete reasons":
        line = lines.rows.popleft()
        tail = line
        while tail:
            match = re.match(rf"(\S+)\s*=\s*({NUMBER})(?:\s+|$)", tail)
            if not match or match[1] in seen:
                raise ValueError(f"Invalid or repeated Dot1x counter: {line}")
            seen.add(match[1])
            if match[2].isdecimal():
                result[match[1]] = int(match[2])
            tail = tail[match.end() :]
    if not seen:
        raise ValueError("Missing Dot1x counters")
    return result


@register(OS.CISCO_IOSXE, "show wireless stats client detail")
class ShowWirelessStatsClientDetailParser(
    BaseParser[
        ShowWirelessStatsClientDetailResult,
        "ShowWirelessStatsClientDetailResultWithNulls",
    ]
):
    """Parse show wireless stats client detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessStatsClientDetailResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        total = lines.expect(r"Total Number of Clients\s*:\s*(.+)")
        result = ShowWirelessStatsClientDetailResult()
        if (count := counter_value(total[1], total[0])) is not None:
            result["total_number_of_clients"] = count
        if lines.take("Protocol Statistics"):
            lines.expect("-{3,}")
            lines.expect(r"Protcol\s+Client Count")
            result["protocol_statistics"] = counters(lines)
        _read_client_counts(lines, result)
        if lines.take("client state statistics:"):
            result["client_state_statistics"] = _state_statistics(lines)
        _read_webauth(lines, result)
        if lines.take("Dot1x Global Statistics"):
            lines.expect("-{3,}")
            result["dot1x_global_statistics"] = _dot1x(lines)
        if lines.next_line == "Total client delete reasons":
            result["total_client_delete_reasons"] = delete_reasons(lines)
        lines.finish()
        return result
