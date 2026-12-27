"""Parse IOS-XE FNF record counts for one ASIC."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_punt import report
from ._fields import add, counter_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_record_count_asic import (
        ShowPlatformSoftwareFedFnfRecordCountAsicResultWithNulls,
    )


class ShowPlatformSoftwareFedFnfRecordCountAsicResult(TypedDict, total=False):
    """FNF record counts for one ASIC."""

    current_flow_count: int
    total_flows_learned: int
    hash_searched_flow_count: int
    overflow_searched_flow_count: int
    hash_unsearched_flow_count: int
    overflow_unsearched_flow_count: int
    total_flow_searched: int
    total_search_failures: int
    total_avc_cpu_copy_disable: int
    total_eta_cpu_copy_disable: int
    total_cpu_copy_disable: int
    total_avc_feature_flows: int
    total_eta_feature_flows: int
    total_eta_and_avc_feature_flows: int
    total_num_eta_flows_agedout: int
    reflexive_claimed_flow: int
    reflexive_flow_deleted: int
    reflexive_stale_flow_aged_out: int
    total_flows_deleted: int
    total_delete_failures: int
    total_flow_aged_out: int
    total_stale_flow_deleted: int
    total_stale_flow_del_aborted: int
    total_packets_aged_out: int
    total_bytes_aged_out: int


_COUNTERS = {
    "Current flow count": "current_flow_count",
    "Total flows learned": "total_flows_learned",
    "Hash searched flow count": "hash_searched_flow_count",
    "Overflow searched flow count": "overflow_searched_flow_count",
    "Hash unsearched flow count": "hash_unsearched_flow_count",
    "Overflow unsearched flow count": "overflow_unsearched_flow_count",
    "Total flow Searched": "total_flow_searched",
    "Total search failures": "total_search_failures",
    "Total AVC cpu copy disable": "total_avc_cpu_copy_disable",
    "Total ETA cpu copy disable": "total_eta_cpu_copy_disable",
    "Total cpu copy disable": "total_cpu_copy_disable",
    "Total AVC feature flows": "total_avc_feature_flows",
    "Total ETA feature flows": "total_eta_feature_flows",
    "Total ETA and AVC feature flows": "total_eta_and_avc_feature_flows",
    "Total num_eta_flows_agedout": "total_num_eta_flows_agedout",
    "Reflexive claimed flow": "reflexive_claimed_flow",
    "Reflexive flow deleted": "reflexive_flow_deleted",
    "Reflexive stale flow aged out": "reflexive_stale_flow_aged_out",
    "Total flows deleted": "total_flows_deleted",
    "Total delete failures": "total_delete_failures",
    "Total flow aged out": "total_flow_aged_out",
    "Total stale flow deleted": "total_stale_flow_deleted",
    "Total stale flow del aborted": "total_stale_flow_del_aborted",
    "Total packets aged out": "total_packets_aged_out",
    "Total bytes aged out": "total_bytes_aged_out",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) fnf "
    r"record-count asic (?P<asic_num>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fnf record-count asic <asic-num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) fnf "
    r"record-count asic (?P<asic_num>\d+)",
    doc_template="show platform hardware fed <mode> fnf record-count asic <asic-num>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf "
    r"record-count asic (?P<asic_num>\d+)",
    doc_template=(
        "show platform software fed switch <switch> fnf record-count asic <asic-num>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) fnf "
    r"record-count asic (?P<asic_num>\d+)",
    doc_template="show platform software fed <mode> fnf record-count asic <asic-num>",
)
class ShowPlatformSoftwareFedFnfRecordCountAsicParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfRecordCountAsicResult,
        "ShowPlatformSoftwareFedFnfRecordCountAsicResultWithNulls",
    ]
):
    """Parse FNF record counts for one ASIC."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfRecordCountAsicResult:
        """Read FNF record counts for one ASIC."""
        counts: dict[str, int] = {}
        for line in report(output).rows:
            label, sep, value = line.partition("=")
            name = _COUNTERS.get(label.strip())
            if not name or not sep:
                raise ValueError(f"Invalid FNF record statistic: {line}")
            if (count := counter_value(value.strip(), line)) is not None:
                add(counts, name, count, line)
        if not counts:
            raise ValueError("Missing FNF record counts for one ASIC")
        return cast(ShowPlatformSoftwareFedFnfRecordCountAsicResult, counts)
