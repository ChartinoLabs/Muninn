"""Parse IOS-XE show ip sla configuration output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_sla_configuration import (
        ShowIpSlaConfigurationResultWithNulls,
    )

EntryNumber = Annotated[str, SchemaDoc("IP SLA configuration entry number.")]


class DistributionStatistics(TypedDict):
    """Retention and distribution settings."""

    statistics_hours_kept: NotRequired[int]
    distribution_buckets_kept: NotRequired[int]
    distribution_interval_ms: NotRequired[int]


class EnhancedHistory(TypedDict):
    """History retention and filter settings."""

    history_lives_kept: NotRequired[int]
    history_buckets_kept: NotRequired[int]
    history_filter_type: NotRequired[str]


class Entry(TypedDict):
    """Configured IP SLA operation and its statistics settings."""

    owner: NotRequired[str]
    tag: NotRequired[str]
    type_of_operation: NotRequired[str]
    target_address: NotRequired[str]
    source_address: NotRequired[str]
    request_size_arr_data_bytes: NotRequired[int]
    timeout_ms: NotRequired[int]
    frequency_seconds: NotRequired[int]
    verify_data: NotRequired[str]
    status_of_entry: NotRequired[str]
    threshold_ms: NotRequired[int]
    distribution_statistics: NotRequired[DistributionStatistics]
    enhanced_history: NotRequired[EnhancedHistory]


class ShowIpSlaConfigurationResult(TypedDict):
    """IP SLA configurations by entry number."""

    entries: dict[EntryNumber, Entry]


_LABELS = {
    "Owner": "owner",
    "Tag": "tag",
    "Type of operation to perform": "type_of_operation",
    "Target address": "target_address",
    "Source address": "source_address",
    "Request size (ARR data bytes)": "request_size_arr_data_bytes",
    "Timeout (milliseconds)": "timeout_ms",
    "Frequency (seconds)": "frequency_seconds",
    "Verify data": "verify_data",
    "Status of entry (SNMP RowStatus)": "status_of_entry",
    "Threshold (milliseconds)": "threshold_ms",
}
_DISTRIBUTION = {
    "Number of statistics hours kept": "statistics_hours_kept",
    "Number of statistics distributions buckets kept": "distribution_buckets_kept",
    "Statistic distribution interval (milliseconds)": "distribution_interval_ms",
}
_HISTORY = {
    "Number of history Lives kept": "history_lives_kept",
    "Number of history Buckets kept": "history_buckets_kept",
    "History Filter Type": "history_filter_type",
}


def _entry(lines: list[str]) -> Entry:
    sections: dict[str, list[str]] = {}
    top: list[str] = []
    current = top
    for line in lines:
        if line in {"Distribution Statistics:", "Enhanced History:"}:
            if line in sections:
                raise ValueError(f"Duplicate configuration section: {line}")
            current = sections[line] = []
        else:
            current.append(line)
    numeric = {
        "request_size_arr_data_bytes",
        "timeout_ms",
        "frequency_seconds",
        "threshold_ms",
    }
    entry = cast(Entry, read_fields(top, _LABELS, numeric, strict=True))
    if rows := sections.get("Distribution Statistics:"):
        values = read_fields(
            rows, _DISTRIBUTION, set(_DISTRIBUTION.values()), strict=True
        )
        if values:
            entry["distribution_statistics"] = cast(DistributionStatistics, values)
    if rows := sections.get("Enhanced History:"):
        values = read_fields(
            rows, _HISTORY, {"history_lives_kept", "history_buckets_kept"}, strict=True
        )
        if values:
            entry["enhanced_history"] = cast(EnhancedHistory, values)
    if not entry:
        raise ValueError(f"Empty IP SLA configuration: {lines}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show ip sla configuration (?P<entry_number>\d+)",
    doc_template="show ip sla configuration <entry-number>",
)
@register(OS.CISCO_IOSXE, "show ip sla configuration")
class ShowIpSlaConfigurationParser(
    BaseParser[ShowIpSlaConfigurationResult, "ShowIpSlaConfigurationResultWithNulls"]
):
    """Parse show ip sla configuration."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.TRACKING, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpSlaConfigurationResult:
        """Extract the reported values."""
        output = command_body(output, r"show ip sla configuration(?: \d+)?")
        lines = output.strip().splitlines()
        if lines and lines[0] == "IP SLAs Configuration:":
            lines.pop(0)
        blocks = named_blocks(lines, re.compile(r"Entry Number:\s+(\d+)"))
        return {"entries": {key: _entry(rows) for key, rows in blocks.items()}}
