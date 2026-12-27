"""Parse IOS-XE ET analytics flow counters."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_punt import report
from ._fields import labeled_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_et_analytics_flows import (
        ShowPlatformSoftwareFedFnfEtAnalyticsFlowsResultWithNulls,
    )


class ShowPlatformSoftwareFedFnfEtAnalyticsFlowsResult(TypedDict, total=False):
    """ET analytics flow counters."""

    total_packets_received: int
    excess_packets_received: int
    excess_syn_received: int
    total_eta_records_added: int
    current_eta_records: int
    total_eta_splt_exported: int
    total_eta_idp_exported: int
    total_eta_fnf_records: int
    total_retransmitted_pkts: int
    total_out_of_order_pkts: int


_COUNTERS = {
    "Total packets received": "total_packets_received",
    "Excess packets received": "excess_packets_received",
    "Excess syn received": "excess_syn_received",
    "Total eta records added": "total_eta_records_added",
    "Current eta records": "current_eta_records",
    "Total eta splt exported": "total_eta_splt_exported",
    "Total eta IDP exported": "total_eta_idp_exported",
    "Total eta-fnf records": "total_eta_fnf_records",
    "Total retransmitted pkts": "total_retransmitted_pkts",
    "Total out of order pkts": "total_out_of_order_pkts",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) fnf et-analytics-flows",
    doc_template="show platform software fed <mode> fnf et-analytics-flows",
)
class ShowPlatformSoftwareFedFnfEtAnalyticsFlowsParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfEtAnalyticsFlowsResult,
        "ShowPlatformSoftwareFedFnfEtAnalyticsFlowsResultWithNulls",
    ]
):
    """Parse ET analytics flow counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfEtAnalyticsFlowsResult:
        """Read ET analytics flow counters."""
        lines = report(output)
        lines.expect("ET Analytics Flow dump")
        rows = list(lines.rows)
        counts = labeled_fields(rows, _COUNTERS, set(_COUNTERS.values()))
        if not counts:
            raise ValueError("Missing ET analytics flow counters")
        return cast(ShowPlatformSoftwareFedFnfEtAnalyticsFlowsResult, counts)
