"""Parse IOS-XE `show crypto ikev2 performance` output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import counters, statistic_lines, statistic_row
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_performance import (
        ShowCryptoIkev2PerformanceResultWithNulls,
    )


Operation = Annotated[str, SchemaDoc("Printed operation or packet category.")]
QueueIndex = Annotated[str, SchemaDoc("Packet queue index.")]


class Throughput(TypedDict):
    """Throughput and CPU readings for one operation."""

    sample_size: NotRequired[int]
    avg_tps: NotRequired[int]
    min_tps: NotRequired[int]
    max_tps: NotRequired[int]
    cpu_avg: NotRequired[int]
    cpu_min: NotRequired[int]
    cpu_max: NotRequired[int]


class Sample(TypedDict):
    """Measurements in the units of the enclosing table."""

    sample_size: NotRequired[int]
    avg: NotRequired[int]
    min: NotRequired[int]
    max: NotRequired[int]


class Samples(TypedDict):
    """Measurements by unique operation name."""

    operations: dict[Operation, Sample]


class LabeledSamples(TypedDict):
    """Operation labels can repeat when the CLI prints NO NAME."""

    operations: dict[Operation, list[Sample]]


class Duration(TypedDict):
    """Time and share of the exchange."""

    time_microseconds: NotRequired[int]
    percent: NotRequired[int]


class Exchange(TypedDict):
    """Setup time and timing breakdown for a main or child exchange."""

    setup_microseconds: NotRequired[int]
    processing: NotRequired[Duration]
    on_ipc_queue: NotRequired[Duration]
    transmission: NotRequired[Duration]


class Summary(TypedDict):
    """Exchange setup timings."""

    main: NotRequired[Exchange]
    child: NotRequired[Exchange]


class ShowCryptoIkev2PerformanceResult(TypedDict):
    """Performance and latency tables common to IKEv2 and ISAKMP."""

    ingress: NotRequired[dict[Operation, Throughput]]
    egress: NotRequired[dict[Operation, Throughput]]
    packet_stats_pps: NotRequired[LabeledSamples]
    packet_queue_stats_ms: NotRequired[dict[QueueIndex, Sample]]
    protocol_stats_microseconds: NotRequired[Samples]
    crypto_engine_stats_microseconds: NotRequired[Samples]
    external_service_stats_microseconds: NotRequired[LabeledSamples]
    summary: NotRequired[Summary]


_HEADINGS = {
    "Crypto ISAKMP Packet Stats (pps):": "packet_stats_pps",
    "Crypto IKEv2 Packet Queue Stats (milliseconds):": "packet_queue_stats_ms",
    "Crypto ISAKMP Protocol Stats (microseconds):": "protocol_stats_microseconds",
    "Crypto Engine Stats (microseconds):": "crypto_engine_stats_microseconds",
    "External Service Stats (microseconds):": "external_service_stats_microseconds",
    "Summary (microsecs):": "summary",
}
_SECTION = (
    r"(?:Ingress|Egress):\s+SampleSize\s+tps/avg min max cpu/avg min max|"
    + "|".join(map(re.escape, _HEADINGS))
)
_SAMPLE = ("sample_size", "avg", "min", "max")
_THROUGHPUT = (
    "sample_size",
    "avg_tps",
    "min_tps",
    "max_tps",
    "cpu_avg",
    "cpu_min",
    "cpu_max",
)


def _throughput(header: str, rows: list[str]) -> dict[str, Throughput]:
    operations: dict[str, Throughput] = {}
    for line in rows:
        name, entry = statistic_row(line, header, _THROUGHPUT)
        add(operations, name, cast(Throughput, entry), line)
    return operations


def _samples(rows: list[str], key: str) -> Samples | LabeledSamples | dict[str, Sample]:
    if not rows or not re.fullmatch(r"\s*SampleSize\s+avg\s+min\s+max", rows[0]):
        raise ValueError(f"Missing sample headings: {rows[:1]}")
    entries: dict[str, Sample] = {}
    grouped: dict[str, list[Sample]] = {}
    repeated = key in {"packet_stats_pps", "external_service_stats_microseconds"}
    for line in rows[1:]:
        name, values = statistic_row(line, rows[0], _SAMPLE)
        sample = cast(Sample, values)
        if key == "packet_queue_stats_ms":
            match = re.fullmatch(r"Packet Queue\[(\d+)\]", name)
            if not match:
                raise ValueError(f"Invalid packet queue: {line}")
            add(entries, match[1], sample, line)
        elif repeated:
            if name in grouped and name != "NO NAME":
                raise ValueError(f"Duplicate operation: {line}")
            grouped.setdefault(name, []).append(sample)
        else:
            add(entries, name, sample, line)
    if repeated:
        return LabeledSamples(operations=grouped)
    if key == "packet_queue_stats_ms":
        return entries
    return Samples(operations=entries)


def _duration(lines: Lines, label: str) -> Duration | None:
    row = lines.take(rf"{label}:\s+{NUMBER}\s+->\s+{NUMBER}%?")
    if row is None:
        return None
    return cast(Duration, counters(("time_microseconds", "percent"), row.groups()))


def _exchange(lines: Lines, name: str) -> Exchange:
    result = Exchange()
    if (setup := lines.number(rf"{name} Exchange Setup:\s+(.+)")) is not None:
        result["setup_microseconds"] = setup
    if (processing := _duration(lines, name + " Processing")) is not None:
        result["processing"] = processing
    if name == "Main" and (queue := _duration(lines, "On IPC Queue")) is not None:
        result["on_ipc_queue"] = queue
    if (transmission := _duration(lines, "Transmission")) is not None:
        result["transmission"] = transmission
    return result


def _summary(rows: list[str]) -> Summary:
    lines = Lines("\n".join(rows))
    summary = Summary()
    if lines.next_line.startswith("Main "):
        summary["main"] = _exchange(lines, "Main")
    if lines.next_line.startswith("Child "):
        summary["child"] = _exchange(lines, "Child")
    lines.finish()
    return summary


@register(OS.CISCO_IOSXE, "show crypto isakmp performance")
@register(OS.CISCO_IOSXE, "show crypto ikev2 performance")
class ShowCryptoIkev2PerformanceParser(
    BaseParser[
        ShowCryptoIkev2PerformanceResult, "ShowCryptoIkev2PerformanceResultWithNulls"
    ]
):
    """Read IKEv2 and ISAKMP performance reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2PerformanceResult:
        """Parse the CLI output."""
        rows = statistic_lines(output)
        if not rows or rows[0] != "Crypto ISAKMP Performance Stats (tps):":
            raise ValueError(f"Missing performance heading: {rows[:1]}")
        result: dict[str, object] = {}
        for match, body in blocks(rows[1:], _SECTION):
            heading = match[0]
            key = _HEADINGS.get(heading)
            if key is None:
                add(
                    result,
                    heading.split(":")[0].lower(),
                    _throughput(heading, body),
                    heading,
                )
            elif key == "summary":
                add(result, key, _summary(body), heading)
            else:
                add(
                    result,
                    key,
                    _samples(body, key),
                    heading,
                )
        if not result:
            raise ValueError("Missing performance statistics")
        return cast(ShowCryptoIkev2PerformanceResult, result)
