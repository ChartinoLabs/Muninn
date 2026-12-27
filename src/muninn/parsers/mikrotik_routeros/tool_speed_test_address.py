"""Parse 'tool speed-test address' on MikroTik RouterOS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import add, entry, labeled_fields, lines

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.tool_speed_test_address import (
        ToolSpeedTestAddressResultWithNulls,
    )


class Latency(TypedDict):
    """Minimum, average, and maximum with the original units."""

    min: NotRequired[str]
    avg: NotRequired[str]
    max: NotRequired[str]


class Transfer(TypedDict):
    """One direction of the speed test and its reported CPU load."""

    rate: NotRequired[str]
    local_cpu_load: NotRequired[str]
    remote_cpu_load: NotRequired[str]


class Loss(TypedDict):
    """Printed loss percentage and packet counts."""

    percent: NotRequired[str]
    lost: NotRequired[int]
    sent: NotRequired[int]


class ToolSpeedTestAddressResult(TypedDict):
    """Speed test progress and measurements by protocol and direction."""

    address: str
    status: str
    time_remaining: NotRequired[str]
    ping: NotRequired[Latency]
    jitter: NotRequired[Latency]
    loss: NotRequired[Loss]
    tcp_download: NotRequired[Transfer]
    tcp_upload: NotRequired[Transfer]
    udp_download: NotRequired[Transfer]
    udp_upload: NotRequired[Transfer]


_LABELS = {
    "address",
    "status",
    "time-remaining",
    "ping-min-avg-max",
    "jitter-min-avg-max",
    "loss",
    "tcp-download",
    "tcp-upload",
    "udp-download",
    "udp-upload",
}


def _latency(value: str) -> Latency:
    match = re.fullmatch(r"(\S+)\s+/\s+(\S+)\s+/\s+(\S+)", value)
    if not match:
        raise ValueError(f"Invalid min/avg/max: {value}")
    return entry(Latency, {"min": match[1], "avg": match[2], "max": match[3]}, value)


def _loss(value: str) -> Loss:
    match = re.fullmatch(r"(\S+)\s+\((N/A|[^/\s]+)/(N/A|[^/\s]+)\)", value, re.I)
    if not match or (populated(match[1]) and not match[1].endswith("%")):
        raise ValueError(f"Invalid loss: {value}")
    return entry(Loss, {"percent": match[1], "lost": match[2], "sent": match[3]}, value)


def _transfer(value: str) -> Transfer:
    rate, *loads = value.split()
    if ":" in rate:
        raise ValueError(f"Invalid transfer rate: {value}")
    fields = {"rate": rate}
    for load in loads:
        label, separator, usage = load.partition(":")
        if not separator or not usage:
            raise ValueError(f"Invalid CPU load: {value}")
        add(fields, label, usage, value)
    return entry(Transfer, fields, value)


@register(
    OS.MIKROTIK_ROUTEROS,
    r"tool speed-test (?P<address>[^\s|]+)(?: without-paging)?",
    doc_template="tool speed-test <address> [without-paging]",
)
class ToolSpeedTestAddressParser(
    BaseParser[ToolSpeedTestAddressResult, "ToolSpeedTestAddressResultWithNulls"]
):
    """Read latency, loss, throughput, and CPU load from a speed test."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ToolSpeedTestAddressResult:
        """Parse 'tool speed-test address' output."""
        fields = labeled_fields((line.strip() for line in lines(output)), _LABELS)
        if "address" not in fields or "status" not in fields:
            raise ValueError(f"Incomplete speed test: {output}")
        result = ToolSpeedTestAddressResult(
            address=fields["address"], status=fields["status"]
        )
        if "time-remaining" in fields:
            result["time_remaining"] = fields["time-remaining"]
        if "ping-min-avg-max" in fields and (
            ping := _latency(fields["ping-min-avg-max"])
        ):
            result["ping"] = ping
        if "jitter-min-avg-max" in fields and (
            jitter := _latency(fields["jitter-min-avg-max"])
        ):
            result["jitter"] = jitter
        if "loss" in fields and (loss := _loss(fields["loss"])):
            result["loss"] = loss
        if "tcp-download" in fields and (
            tcp_download := _transfer(fields["tcp-download"])
        ):
            result["tcp_download"] = tcp_download
        if "tcp-upload" in fields and (tcp_upload := _transfer(fields["tcp-upload"])):
            result["tcp_upload"] = tcp_upload
        if "udp-download" in fields and (
            udp_download := _transfer(fields["udp-download"])
        ):
            result["udp_download"] = udp_download
        if "udp-upload" in fields and (udp_upload := _transfer(fields["udp-upload"])):
            result["udp_upload"] = udp_upload
        return result
