"""Parse IOS-XE show sdwan appqoe dreopt statistics output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import properties
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_dreopt_statistics import (
        ShowSdwanAppqoeDreoptStatisticsResultWithNulls,
    )


class CacheDetails(TypedDict):
    """Cache capacity, use, and replacement."""

    cache_status: NotRequired[str]
    cache_size_mb: NotRequired[int]
    cache_used_percent: NotRequired[int]
    oldest_data_in_cache: NotRequired[str]
    replaced_last_hour_size_mb: NotRequired[int]


class ShowSdwanAppqoeDreoptStatisticsResult(TypedDict):
    """Connection counts, data reduction, and disk usage."""

    total_connections: NotRequired[int]
    max_concurrent_connections: NotRequired[int]
    current_active_connections: NotRequired[int]
    total_connection_resets: NotRequired[int]
    total_original_bytes_gb: NotRequired[int]
    total_optimized_bytes_gb: NotRequired[int]
    overall_reduction_ratio_percent: NotRequired[int]
    disk_size_used_percent: NotRequired[int]
    cache_details: NotRequired[CacheDetails]


_UNITS = {
    "total_original_bytes": "GB",
    "total_optimized_bytes": "GB",
    "overall_reduction_ratio": "%",
    "disk_size_used": "%",
}


@register(OS.CISCO_IOSXE, "show sdwan appqoe dreopt statistics")
class ShowSdwanAppqoeDreoptStatisticsParser(
    BaseParser[
        ShowSdwanAppqoeDreoptStatisticsResult,
        "ShowSdwanAppqoeDreoptStatisticsResultWithNulls",
    ]
):
    """Parse show sdwan appqoe dreopt statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeDreoptStatisticsResult:
        """Read show sdwan appqoe dreopt statistics output."""
        lines = Lines(output, cls.command)
        result = cast(
            ShowSdwanAppqoeDreoptStatisticsResult,
            properties(lines, ShowSdwanAppqoeDreoptStatisticsResult, _UNITS),
        )
        if lines.take("Cache details:"):
            units = {"cache_size": "MB", "cache_used": "%"}
            cache = cast(CacheDetails, properties(lines, CacheDetails, units))
            if row := lines.take(
                rf"Replaced\(last hour\): size\s*:\s*(?:(\d+) MB|{PLACEHOLDER}(?: MB)?)"
            ):
                if row[1]:
                    cache["replaced_last_hour_size_mb"] = int(row[1])
            result["cache_details"] = cache
        lines.finish()
        return result
