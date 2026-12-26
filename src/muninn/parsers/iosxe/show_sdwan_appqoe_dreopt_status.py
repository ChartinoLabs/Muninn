"""Parse IOS-XE show sdwan appqoe dreopt status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import properties
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_appqoe_dreopt_status import (
        ShowSdwanAppqoeDreoptStatusResultWithNulls,
    )


class Configuration(TypedDict):
    """DRE profile, limits, and hardware resources."""

    profile_type: NotRequired[str]
    maximum_connections: NotRequired[int]
    maximum_fanout: NotRequired[int]
    disk_size_gb: NotRequired[int]
    memory_size_mb: NotRequired[int]
    cpu_cores: NotRequired[int]
    disk_encryption: NotRequired[str]


class ShowSdwanAppqoeDreoptStatusResult(TypedDict):
    """DRE identity, health, cache, alarms, and configuration."""

    dre_id: NotRequired[str]
    dre_uptime: NotRequired[str]
    health_status: NotRequired[str]
    health_status_change_reason: NotRequired[str]
    last_health_status_change_time: NotRequired[str]
    last_health_status_notification_sent_time_seconds: NotRequired[int | str]
    dre_cache_status: NotRequired[str]
    disk_cache_usage_percent: NotRequired[int]
    disk_latency_ms: NotRequired[int]
    active_alarms: NotRequired[list[str]]
    configuration: NotRequired[Configuration]


_UNITS = {
    "last_health_status_notification_sent_time": "seconds?",
    "disk_cache_usage": "%",
    "disk_latency": "ms",
}


@register(OS.CISCO_IOSXE, "show sdwan appqoe dreopt status")
class ShowSdwanAppqoeDreoptStatusParser(
    BaseParser[
        ShowSdwanAppqoeDreoptStatusResult, "ShowSdwanAppqoeDreoptStatusResultWithNulls"
    ]
):
    """Parse show sdwan appqoe dreopt status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppqoeDreoptStatusResult:
        """Read show sdwan appqoe dreopt status output."""
        lines = Lines(output, cls.command)
        result = cast(
            ShowSdwanAppqoeDreoptStatusResult,
            properties(lines, ShowSdwanAppqoeDreoptStatusResult, _UNITS),
        )
        if lines.take("Active alarms:"):
            if lines.take("(?i)None"):
                result["active_alarms"] = []
            else:
                lines.expect(PLACEHOLDER)
        if lines.take("Configuration:"):
            units = {"disk_size": "GB", "memory_size": "MB"}
            result["configuration"] = cast(
                Configuration, properties(lines, Configuration, units)
            )
        lines.finish()
        return result
