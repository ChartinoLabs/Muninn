"""Parse IOS-XE FED QoS queue stats output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_qos import (
    HEX,
    AsicId,
    QueueId,
    Traffic,
    interface,
    numbers,
    report,
    traffic,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_queue_stats import (
        ShowPlatformHardwareFedQosQueueStatsResultWithNulls,
    )


SliceId = Annotated[str, SchemaDoc("Slice number.")]


class SliceSize(TypedDict, total=False):
    """VOQ size in one slice."""

    sms_bytes: int
    hbm_blocks: int
    hbm_bytes: int


class Voq(TypedDict):
    """Traffic and buffer usage by slice."""

    enqueued: Traffic
    dropped: Traffic
    total: Traffic
    slices: dict[SliceId, SliceSize]


class VoqStats(TypedDict):
    """VOQ counters, grouped by ASIC when reported."""

    interface: str
    interface_id: str
    stats_polling: NotRequired[str]
    warning: NotRequired[str]
    asics: NotRequired[dict[AsicId, dict[QueueId, Voq]]]
    voqs: NotRequired[dict[QueueId, Voq]]


class Enqueue(TypedDict, total=False):
    """Buffer count and enqueue counters."""

    buffers: int
    enqueue_th0_bytes: int
    enqueue_th1_bytes: int
    enqueue_th2_bytes: int
    qpolicer_bytes: int


class Drop(TypedDict, total=False):
    """Hardware drops by cause."""

    drop_th0_bytes: int
    drop_th1_bytes: int
    drop_th2_bytes: int
    sbuf_drop_bytes: int
    qeb_drop_bytes: int
    qpolicer_drop_bytes: int


class Port(TypedDict):
    """Hardware counter location."""

    asic: str
    core: str
    data_port: str


class EnqueueTable(Port):
    """Enqueue counters by queue."""

    queues: dict[QueueId, Enqueue]


class DropTable(Port):
    """Drop counters by queue."""

    queues: dict[QueueId, Drop]


class AqmStats(TypedDict):
    """AQM limits and hardware counter tables."""

    global_hard_limit: NotRequired[int]
    global_hard_buf_count: NotRequired[int]
    global_soft_limit: NotRequired[int]
    global_soft_buf_count: NotRequired[int]
    high_watermark_soft_buffers: NotRequired[str]
    enqueue_counters: EnqueueTable
    drop_counters: DropTable


ShowPlatformHardwareFedQosQueueStatsResult = VoqStats | AqmStats


def _slices(lines: Lines) -> dict[str, SliceSize]:
    h = lines.expect(r"\| Slice \| ((?:\d+ \| ?)+)")
    ids = h[1].rstrip(" |").split(" | ")
    if len(ids) != len(set(ids)):
        raise ValueError(f"Repeated slice: {h[0]}")
    slices: dict[str, dict[str, int]] = {key: {} for key in ids}
    seen = False
    for label in ("SMS Bytes", "HBM Blocks", "HBM Bytes"):
        if not (row := lines.take(rf"\| ?{label} ?\| (.+) \|")):
            continue
        seen = True
        counts = numbers(row[0], " ".join(ids), [v.strip() for v in row[1].split("|")])
        for key, value in counts.items():
            slices[key][label.lower().replace(" ", "_")] = value
    if not seen:
        raise ValueError(f"Missing slice counters: {lines.next_line}")
    return cast(dict[str, SliceSize], slices)


def _voq_stats(lines: Lines) -> VoqStats:
    h = lines.expect(rf"VOQ Stats For : (\S+) \[ ({HEX}) \]")
    result = VoqStats(interface=interface(h[1]), interface_id=h[2])
    if state := lines.value("Stats Polling : (.+)"):
        result["stats_polling"] = state
    if warning := lines.take(r"Counters shown below are not accurate\. .+"):
        result["warning"] = warning[0]
    lines.expect(r"VOQ ID \| \| Packets \| Bytes \|")
    lines.expect(r"\| \| VOQ Size In Each Slice \|")
    if not lines.rows:
        raise ValueError("Missing VOQ statistics")
    while lines.rows:
        if asic := lines.take(r"\| Asic \| (\d+)"):
            queues = result.setdefault("asics", {}).setdefault(asic[1], {})
        else:
            queues = result.setdefault("voqs", {})
        row = lines.expect(r"(\d+) \| Enqueued \|([^|]*)\|([^|]*)\|")
        entry = Voq(
            enqueued=cast(
                Traffic,
                numbers(row[0], "packets bytes", [row[2].strip(), row[3].strip()]),
            ),
            dropped=traffic(lines, "Dropped"),
            total=traffic(lines, "Total"),
            slices=_slices(lines),
        )
        add(queues, row[1], entry, row[0])
    return result


def _table(
    lines: Lines, kind: str, heading: str, fields: str, extra: str
) -> dict[str, object]:
    h = lines.expect(
        r"Asic:(\d+) Core:(\d+) DATA Port:(\d+) Hardware " + kind + " Counters"
    )
    column = "Qpolicer" if kind == "Enqueue" else "QpolicerDrop"
    if lines.expect(heading + f"( {column})?")[1]:
        fields += " " + extra
    units = ["(Bytes)"] * len(fields.split())
    if kind == "Enqueue":
        units[0] = "(Count)"
    lines.expect(re.escape(" ".join(units)))
    queues: dict[str, dict[str, int]] = {}
    while row := lines.take(r"(\d+) (.+)"):
        add(queues, row[1], numbers(row[0], fields, re.findall(CELL, row[2])), row[0])
    if not queues:
        raise ValueError(f"Missing {kind} rows: {lines.next_line}")
    return {"asic": h[1], "core": h[2], "data_port": h[3], "queues": queues}


def _aqm(lines: Lines) -> AqmStats:
    lines.expect("AQM Global counters")
    data: dict[str, object] = {}
    for kind in ("Hard", "Soft"):
        row = lines.expect(
            rf"Global{kind}Limit: ({CELL}) \| Global{kind}BufCount: ({CELL})"
        )
        prefix = "global_" + kind.lower()
        data.update(
            numbers(row[0], f"{prefix}_limit {prefix}_buf_count", [row[1], row[2]])
        )
    if state := lines.value("High Watermark Soft Buffers: (.+)"):
        data["high_watermark_soft_buffers"] = state
    data["enqueue_counters"] = _table(
        lines,
        "Enqueue",
        "Q Buffers Enqueue-TH0 Enqueue-TH1 Enqueue-TH2",
        "buffers enqueue_th0_bytes enqueue_th1_bytes enqueue_th2_bytes",
        "qpolicer_bytes",
    )
    data["drop_counters"] = _table(
        lines,
        "Drop",
        "Q Drop-TH0 Drop-TH1 Drop-TH2 SBufDrop QebDrop",
        "drop_th0_bytes drop_th1_bytes drop_th2_bytes sbuf_drop_bytes qeb_drop_bytes",
        "qpolicer_drop_bytes",
    )
    lines.finish()
    return cast(AqmStats, data)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats interface"
        " <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) clear",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats interface <interface> clear"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) clear",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats interface"
        " <interface> clear"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" internal port_type punt queue (?P<voq_id>[^\s|]+)",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats internal port_type"
        " punt queue <voq-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats internal port_type punt queue (?P<voq_id>[^\s|]+)",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats internal"
        " port_type punt queue <voq-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" internal port_type recycle-port port_num (?P<port_num>[^\s|]+) asic"
    r" (?P<asic>[^\s|]+)",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats internal port_type"
        " recycle-port port_num <port-num> asic <asic>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats internal port_type recycle-port port_num (?P<port_num>[^\s|]+)"
    r" asic (?P<asic>[^\s|]+)",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats internal"
        " port_type recycle-port port_num <port-num> asic <asic>"
    ),
)
class ShowPlatformHardwareFedQosQueueStatsParser(
    BaseParser[
        ShowPlatformHardwareFedQosQueueStatsResult,
        "ShowPlatformHardwareFedQosQueueStatsResultWithNulls",
    ]
):
    """Parse FED QoS queue stats output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedQosQueueStatsResult:
        """Read the reported QoS queue stats data."""
        lines = report(output)
        if lines.next_line == "AQM Global counters":
            return _aqm(lines)
        return _voq_stats(lines)
