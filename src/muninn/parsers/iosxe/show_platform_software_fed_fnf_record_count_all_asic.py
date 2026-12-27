"""Parse IOS-XE FNF record counts across ASICs."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_punt import Asic, report
from ._fields import labeled_fields, named_blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_record_count_all_asic import (  # noqa: E501
        ShowPlatformSoftwareFedFnfRecordCountAllAsicResultWithNulls,
    )


class FlowCounts(TypedDict, total=False):
    """FNF record counters."""

    total_current_flows: int
    total_flows_added: int
    total_flows_removed: int


class ShowPlatformSoftwareFedFnfRecordCountAllAsicResult(TypedDict):
    """Record counts by ASIC."""

    asics: dict[Asic, FlowCounts]


_COUNTERS = {
    "Total_current flows": "total_current_flows",
    "Total_flows_added": "total_flows_added",
    "Total_flows_removed": "total_flows_removed",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf record-count all-asic",
    doc_template=(
        "show platform software fed switch <switch> fnf record-count all-asic"
    ),
)
class ShowPlatformSoftwareFedFnfRecordCountAllAsicParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfRecordCountAllAsicResult,
        "ShowPlatformSoftwareFedFnfRecordCountAllAsicResultWithNulls",
    ]
):
    """Parse FNF record counts across ASICs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfRecordCountAllAsicResult:
        """Read FNF record counts across ASICs."""
        lines = report(output)
        lines.expect(r"FNF\s+record count statistics")
        result = ShowPlatformSoftwareFedFnfRecordCountAllAsicResult(asics={})
        for asic, body in named_blocks(
            lines.rows, re.compile(r"Asic:\s+(\d+)")
        ).items():
            counters = labeled_fields(body, _COUNTERS, set(_COUNTERS.values()))
            if not counters:
                raise ValueError(f"Missing counters for ASIC {asic}")
            result["asics"][asic] = cast(FlowCounts, counters)
        return result
