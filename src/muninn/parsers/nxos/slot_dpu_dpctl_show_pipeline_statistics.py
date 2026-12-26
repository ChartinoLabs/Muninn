"""Parse NX-OS datapath counters and sessions by worker."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._fields import add_field, field_value
from muninn.parsers.nxos._routing import present
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.slot_dpu_dpctl_show_pipeline_statistics import (
        SlotDpuDpctlShowPipelineStatisticsResultWithNulls,
    )


Worker = Annotated[str, SchemaDoc("Datapath worker number.")]


class SlotDpuDpctlShowPipelineStatisticsResult(TypedDict, total=False):
    """Packet totals, per-worker sessions, and exception counts."""

    total_packets_received: int
    total_packets_sent: int
    total_packets_dropped: int
    total_packets_dropped_by_policy: int
    current_sessions: dict[Worker, int]
    unsupported_icmp_code: int
    iflow_exist: int
    session_idle_aged: int
    session_deleted: int
    arm_header_missing: int


@register(
    OS.CISCO_NXOS,
    (
        r'slot (?P<slot>\d+) dpu (?P<dpu>\d+) quoted "'
        r'dpctl show pipeline statistics datapath-assist"'
    ),
    doc_template=(
        'slot <slot> dpu <dpu> quoted "dpctl show pipeline statistics datapath-assist"'
    ),
)
class SlotDpuDpctlShowPipelineStatisticsParser(
    BaseParser[
        SlotDpuDpctlShowPipelineStatisticsResult,
        "SlotDpuDpctlShowPipelineStatisticsResultWithNulls",
    ]
):
    """Parse datapath counters and sessions by worker."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> SlotDpuDpctlShowPipelineStatisticsResult:
        """Parse the CLI output."""
        rows = lines(
            output,
            r'slot \d+ dpu \d+ quoted "dpctl show pipeline statistics datapath-assist"',
        )
        data: dict[str, object] = {}
        workers: dict[str, int] = {}
        for row in rows:
            label, value = field_value(row)
            if worker := re.fullmatch(r"Current Sessions on worker\s+(\d+)", label):
                if present(value):
                    if not value.isdecimal():
                        raise ValueError(f"Invalid worker count: {row}")
                    insert(workers, worker[1], int(value), row)
            else:
                add_field(
                    data,
                    SlotDpuDpctlShowPipelineStatisticsResult,
                    label.lower().replace(" ", "_"),
                    value,
                    row,
                )
        if workers:
            data["current_sessions"] = workers
        if not data:
            raise ValueError("No pipeline statistics")
        return cast(SlotDpuDpctlShowPipelineStatisticsResult, data)
