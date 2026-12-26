"""Parse IOS-XE QFP default BQS output queues."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    ReportHeader,
    add,
    cli_lines,
    number_fields,
    report_header,
)
from muninn.parsers.iosxe._qfp_bqs import (
    BqsInterface,
    Index,
    SoftwareControl,
    interfaces,
    specifics,
)
from muninn.parsers.iosxe._qfp_fields import fields
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_infrastructure_bqs_queue_output_default import (  # noqa: E501
        ShowQfpBqsQueueOutputDefaultResultWithNulls,
    )


class QueueControl(SoftwareControl, total=False):
    """Queue cache, limit, and software control values."""

    cache_queue_id: str
    wred: str
    qlimit_bytes: int
    qlimit_pkts: int
    cp_ppe_addr: str


class Traffic(TypedDict, total=False):
    """Bytes and packets for one queue counter."""

    bytes: int
    packets: int


class Statistics(TypedDict, total=False):
    """Enqueue, depth, and drop statistics."""

    tail_drops: Traffic
    total_enqs: Traffic
    queue_depth_bytes: int
    queue_depth_pkts: int
    licensed_throughput_oversubscription_drops: Traffic


class Queue(TypedDict):
    """One output queue."""

    queue_id: NotRequired[str]
    name: NotRequired[str]
    software_control_type: NotRequired[str]
    software_control_info: NotRequired[QueueControl]
    statistics: NotRequired[Statistics]


class QueueInterface(BqsInterface):
    """BQS interface and output queues."""

    queues: dict[Index, Queue]


class ShowQfpBqsQueueOutputDefaultResult(ReportHeader):
    """Queue details and optional load and time header."""

    interfaces: dict[InterfaceName, QueueInterface]


def _traffic(lines: Lines, label: str) -> Traffic:
    row = lines.expect(
        rf"{label}\s*\(bytes\):\s*{NUMBER}?\s*,\s*\(packets\):\s*{NUMBER}?"
    )
    return cast(Traffic, number_fields(row, "bytes", "packets"))


def _statistics(rows: list[str]) -> Statistics:
    lines = Lines.from_rows(rows)
    stats = Statistics()
    if lines.next_line.startswith("tail drops"):
        stats["tail_drops"] = _traffic(lines, "tail drops")
    if lines.next_line.startswith("total enqs"):
        stats["total_enqs"] = _traffic(lines, "total enqs")
    if depth := lines.take(rf"queue_depth\s+\((bytes|pkts)\s*\):\s*{NUMBER}?"):
        if depth[2] and depth[1] == "bytes":
            stats["queue_depth_bytes"] = int(depth[2])
        elif depth[2]:
            stats["queue_depth_pkts"] = int(depth[2])
    if lines.take("licensed throughput oversubscription drops:"):
        stats["licensed_throughput_oversubscription_drops"] = _traffic(lines, "")
    lines.finish()
    return stats


def _queues(rows: list[str]) -> dict[str, Queue]:
    queues: dict[str, Queue] = {}
    if rows and rows[0] == "No Queue/Schedule Info":
        if len(rows) > 1:
            raise ValueError(f"Unexpected row: {rows[1]}")
        return queues
    for index, kind, control, stats in specifics(
        rows, "Queue", "Queue ID", "Statistics:"
    ):
        queue = Queue()
        if control is not None:
            queue["software_control_info"] = fields(control, QueueControl)
        if has_value(index[2]):
            queue["queue_id"] = index[2]
        if has_value(index[3]):
            queue["name"] = index[3]
        if kind:
            queue["software_control_type"] = kind
        if stats is not None:
            queue["statistics"] = _statistics(stats)
        add(queues, index[1], queue, index[0])
    if not queues:
        raise ValueError("Missing BQS queue details")
    return queues


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active infrastructure bqs queue output default all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active "
    "infrastructure bqs queue output default interface "
    rf"(?P<interface>{PORT_ARGUMENT})",
    doc_template="show platform hardware qfp active "
    "infrastructure bqs queue output default interface <interface>",
)
class ShowQfpBqsQueueOutputDefaultParser(
    BaseParser[
        ShowQfpBqsQueueOutputDefaultResult,
        "ShowQfpBqsQueueOutputDefaultResultWithNulls",
    ]
):
    """Parse QFP default BQS output queues."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpBqsQueueOutputDefaultResult:
        """Read both individual interface and all-interface queue reports."""
        rows = cli_lines(output)
        result = ShowQfpBqsQueueOutputDefaultResult(
            **report_header(rows), interfaces={}
        )
        for name, header, body in interfaces(rows):
            entry = QueueInterface(**header, queues=_queues(body))
            add(result["interfaces"], name, entry, name)
        if not result["interfaces"]:
            raise ValueError("Missing BQS interfaces")
        return result
