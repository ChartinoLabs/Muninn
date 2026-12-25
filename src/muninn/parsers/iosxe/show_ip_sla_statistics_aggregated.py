"""Parse IOS-XE show ip sla statistics aggregated output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import named_blocks, read_fields
from ._ip_sla_statistics import OperationId, Statistics, operations, statistics

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_sla_statistics_aggregated import (
        ShowIpSlaStatisticsAggregatedResultWithNulls,
    )

StartTimeIndex = Annotated[
    str, SchemaDoc("Start time index of the statistics interval.")
]


class Interval(Statistics):
    """Measurements for one start time index."""

    dns_rtt: NotRequired[int]
    tcp_connection_rtt: NotRequired[int]
    http_transaction_rtt: NotRequired[int]


class Operation(TypedDict):
    """Operation settings and its reported statistics intervals."""

    operation_id: int
    type_of_operation: NotRequired[str]
    intervals: NotRequired[dict[StartTimeIndex, Interval]]


class ShowIpSlaStatisticsAggregatedResult(TypedDict):
    """Aggregated IP SLA statistics by operation ID."""

    operations: dict[OperationId, Operation]


_RTT = {
    "DNS RTT": "dns_rtt",
    "TCP Connection RTT": "tcp_connection_rtt",
    "HTTP Transaction RTT": "http_transaction_rtt",
}


def _operation(key: str, rows: list[str]) -> Operation:
    start = next(
        (i for i, line in enumerate(rows) if line.startswith("Start Time Index:")),
        len(rows),
    )
    fields = read_fields(
        rows[:start], {"Type of operation": "type_of_operation"}, set(), strict=True
    )
    entry = Operation(operation_id=int(key))
    if "type_of_operation" in fields:
        entry["type_of_operation"] = str(fields["type_of_operation"])
    if start < len(rows):
        intervals = named_blocks(rows[start:], re.compile(r"Start Time Index:\s+(.+)"))
        entry["intervals"] = {
            time: cast(Interval, statistics(lines, _RTT, set(_RTT.values())))
            for time, lines in intervals.items()
        }
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show ip sla statistics aggregated (?P<probe_id>\d+)",
    doc_template="show ip sla statistics aggregated <probe-id>",
)
@register(OS.CISCO_IOSXE, "show ip sla statistics aggregated")
class ShowIpSlaStatisticsAggregatedParser(
    BaseParser[
        ShowIpSlaStatisticsAggregatedResult,
        "ShowIpSlaStatisticsAggregatedResultWithNulls",
    ]
):
    """Parse show ip sla statistics aggregated."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.TRACKING, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpSlaStatisticsAggregatedResult:
        """Extract the reported values."""
        output = command_body(output, r"show ip sla statistics aggregated(?: \d+)?")
        lines = output.strip().splitlines()
        if lines and lines[0] == "IPSLAs aggregated statistics":
            lines.pop(0)
        blocks = operations(lines)
        return {
            "operations": {key: _operation(key, rows) for key, rows in blocks.items()}
        }
