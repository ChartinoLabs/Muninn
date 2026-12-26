"""Parse IOS-XE IOMD ingress queue counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
    counter_value,
    sparse_row,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_iomd_qos_port_ingress_queue_stats import (  # noqa: E501
        ShowPlatformHardwareIomdQosPortIngressQueueStatsResultWithNulls,
    )

DataPort = Annotated[str, SchemaDoc("DATA port number in the counter heading.")]
QueueNumber = Annotated[str, SchemaDoc("Ingress queue number.")]


class EnqueueEntry(TypedDict):
    """Enqueue counters by threshold."""

    buffers: NotRequired[int]
    enqueue_th0_bytes: NotRequired[int]
    enqueue_th1_bytes: NotRequired[int]
    enqueue_th2_bytes: NotRequired[int]


class DropEntry(TypedDict):
    """Threshold and buffer drops."""

    drop_th0_bytes: NotRequired[int]
    drop_th1_bytes: NotRequired[int]
    drop_th2_bytes: NotRequired[int]
    sbuf_drop_bytes: NotRequired[int]
    qeb_drop_bytes: NotRequired[int]


class PortEntry(TypedDict):
    """Enqueue and drop tables can refer to different ports."""

    starting_queue: NotRequired[int]
    enqueue_counters: NotRequired[dict[QueueNumber, EnqueueEntry]]
    drop_counters: NotRequired[dict[QueueNumber, DropEntry]]


class ShowPlatformHardwareIomdQosPortIngressQueueStatsResult(TypedDict):
    """Ingress queue statistics grouped by DATA port."""

    ports: dict[DataPort, PortEntry]


_ENQUEUE = "Queue Buffers Enqueue-TH0 Enqueue-TH1 Enqueue-TH2"
_DROP = "Queue Drop-TH0 Drop-TH1 Drop-TH2 SBufDrop QebDrop"


def _queues(
    lines: list[str], columns: str, keys: tuple[str, ...]
) -> dict[str, dict[str, int]]:
    if not lines or lines[0].split() != columns.split():
        raise ValueError(f"Expected {columns}, got {lines[:1]}")
    queues: dict[str, dict[str, int]] = {}
    gaps = tuple(m.start() - 1 for m in re.finditer(r"\S+", lines[0]))[1:]
    for line in lines[1:]:
        cells = re.findall(CELL, sparse_row(line, gaps))
        if len(cells) != len(keys) + 1 or not cells[0].isdecimal():
            raise ValueError(f"Invalid queue counters: {line}")
        entry = {
            key: count
            for key, raw in zip(keys, cells[1:], strict=True)
            if (count := counter_value(raw, line)) is not None
        }
        add(queues, cells[0], entry, line)
    if not queues:
        raise ValueError(f"Missing rows for {columns}")
    return queues


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware iomd"
    r" (?P<slot>\d+(?:/\d+)?) qos port (?P<port>\d+) ingress queue stats",
    doc_template=(
        "show platform hardware iomd <slot> qos port <port> ingress queue stats"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware iomd switch (?P<switch>\d+)"
    r" (?P<slot>\d+(?:/\d+)?) qos port (?P<port>\d+) ingress queue stats",
    doc_template=(
        "show platform hardware iomd switch <switch> <slot>"
        " qos port <port> ingress queue stats"
    ),
)
class ShowPlatformHardwareIomdQosPortIngressQueueStatsParser(
    BaseParser[
        ShowPlatformHardwareIomdQosPortIngressQueueStatsResult,
        "ShowPlatformHardwareIomdQosPortIngressQueueStatsResultWithNulls",
    ]
):
    """Parse IOMD ingress queue counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareIomdQosPortIngressQueueStatsResult:
        """Read IOMD ingress queue counters."""
        lines = [
            line
            for line in cli_lines(output, aligned=True)
            if "---" not in line or not SEPARATOR_DASH_SPACE_RE.fullmatch(line)
        ]
        note = "Note: Queuing stats are in bytes"
        if note in lines:
            if lines[-1] != note:
                extra = lines[lines.index(note) + 1]
                raise ValueError(f"Unexpected row after queue statistics: {extra}")
            lines.pop()
        ports: dict[str, PortEntry] = {}
        heading = (
            rf"DATA Port:(\d+)\s+(?:StartingQueue:({CELL})\s+Enqueue|Drop) Counters"
        )
        for match, rows in blocks(lines, heading):
            port = ports.setdefault(match[1], PortEntry())
            if match[2] is not None:
                if "enqueue_counters" in port:
                    raise ValueError(f"Duplicate table: {match[0]}")
                if (start := counter_value(match[2], match[0])) is not None:
                    port["starting_queue"] = start
                queues = _queues(
                    rows,
                    _ENQUEUE,
                    (
                        "buffers",
                        "enqueue_th0_bytes",
                        "enqueue_th1_bytes",
                        "enqueue_th2_bytes",
                    ),
                )
                port["enqueue_counters"] = cast(dict[str, EnqueueEntry], queues)
            else:
                if "drop_counters" in port:
                    raise ValueError(f"Duplicate table: {match[0]}")
                queues = _queues(
                    rows,
                    _DROP,
                    (
                        "drop_th0_bytes",
                        "drop_th1_bytes",
                        "drop_th2_bytes",
                        "sbuf_drop_bytes",
                        "qeb_drop_bytes",
                    ),
                )
                port["drop_counters"] = cast(dict[str, DropEntry], queues)
        if not ports:
            raise ValueError("Missing DATA ports")
        return {"ports": ports}
