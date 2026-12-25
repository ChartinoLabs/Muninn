"""Parse IOS-XE show ip sla statistics details output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import is_placeholder
from ._ip_sla_statistics import OperationId, Statistics, operations, statistics

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_sla_statistics_details import (
        ShowIpSlaStatisticsDetailsResultWithNulls,
    )


class Operation(Statistics):
    """Latest operation measurements and state."""

    operation_id: int
    latest_rtt_ms: NotRequired[int]
    latest_rtt: NotRequired[str]
    latest_operation_start_time: NotRequired[str]
    latest_operation_return_code: NotRequired[str]
    over_thresholds_occurred: NotRequired[str]
    operation_time_to_live: NotRequired[str]
    operational_state_of_entry: NotRequired[str]
    last_time_this_entry_was_reset: NotRequired[str]


class ShowIpSlaStatisticsDetailsResult(TypedDict):
    """Detailed IP SLA statistics by operation ID."""

    operations: dict[OperationId, Operation]


_LABELS = {
    "Latest RTT": "latest_rtt",
    "Latest operation start time": "latest_operation_start_time",
    "Latest operation return code": "latest_operation_return_code",
    "Over thresholds occurred": "over_thresholds_occurred",
    "Operation time to live": "operation_time_to_live",
    "Operational state of entry": "operational_state_of_entry",
    "Last time this entry was reset": "last_time_this_entry_was_reset",
}


def _operation(key: str, rows: list[str]) -> Operation:
    fields = statistics(rows, _LABELS, set())
    fields["operation_id"] = int(key)
    if match := re.fullmatch(r"(.+) milliseconds", str(fields.get("latest_rtt"))):
        if is_placeholder(match[1]):
            fields.pop("latest_rtt")
        elif match[1].isdecimal():
            fields.pop("latest_rtt")
            fields["latest_rtt_ms"] = int(match[1])
    return cast(Operation, fields)


@register(
    OS.CISCO_IOSXE,
    r"show ip sla statistics (?P<probe_id>\d+) details",
    doc_template="show ip sla statistics <probe-id> details",
)
@register(OS.CISCO_IOSXE, "show ip sla statistics details")
class ShowIpSlaStatisticsDetailsParser(
    BaseParser[
        ShowIpSlaStatisticsDetailsResult, "ShowIpSlaStatisticsDetailsResultWithNulls"
    ]
):
    """Parse show ip sla statistics details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.TRACKING, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpSlaStatisticsDetailsResult:
        """Extract the reported values."""
        output = command_body(output, r"show ip sla statistics(?: \d+)? details")
        blocks = operations(output.splitlines())
        return {
            "operations": {key: _operation(key, rows) for key, rows in blocks.items()}
        }
