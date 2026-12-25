"""Parse IOS-XE show ip dhcp snooping database detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import check_new, cli_lines, count, missing, seconds
from muninn.parsers.iosxe.show_ip_dhcp_snooping_database import (
    _PAIRS,
    ShowIpDhcpSnoopingDatabaseResult,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_snooping_database_detail import (
        ShowIpDhcpSnoopingDatabaseDetailResultWithNulls,
    )


class IgnoredBindings(TypedDict, total=False):
    """Ignored bindings by cause for one reporting interval."""

    binding_collisions: int
    expired_leases: int
    invalid_interfaces: int
    unsupported_vlans: int
    parse_failures: int


class ShowIpDhcpSnoopingDatabaseDetailResult(
    ShowIpDhcpSnoopingDatabaseResult, total=False
):
    """Database agent state and operation counts."""

    agent_url: str
    last_succeeded_time: str
    last_failed_time: str
    first_successful_access: str
    last_ignored_bindings: IgnoredBindings
    last_ignored_time: str
    total_ignored_bindings: IgnoredBindings


_IGNORED_PAIRS = {
    "Binding Collisions": "Expired leases",
    "Invalid interfaces": "Unsupported vlans",
}
_SECTIONS = {
    "Last ignored bindings counters": "last_ignored_bindings",
    "Total ignored bindings counters": "total_ignored_bindings",
}
_FIELDS = {
    "Agent URL": "agent_url",
    "Agent Running": "agent_running",
    "Delay Timer Expiry": "delay_timer_expiry",
    "Abort Timer Expiry": "abort_timer_expiry",
    "Last Succeded Time": "last_succeeded_time",
    "Last Failed Time": "last_failed_time",
    "Last Failed Reason": "last_failed_reason",
    "First successful access": "first_successful_access",
    "Last Ignored Time": "last_ignored_time",
    "Write delay Timer": "write_delay_timer_seconds",
    "Abort Timer": "abort_timer_seconds",
}


def _count(target: dict[str, object], label: str, value: str, line: str) -> None:
    key = label.lower().replace(" ", "_")
    check_new(target, key, line)
    if (number := count(value, line)) is not None:
        target[key] = number


def _counters(
    target: dict[str, object], label: str, value: str, line: str, *, ignored: bool
) -> None:
    pairs = _IGNORED_PAIRS if ignored else _PAIRS
    if label == ("Parse failures" if ignored else "Media Failures"):
        _count(target, label, value, line)
        return
    second = pairs.get(label)
    if second is None or not (
        pair := re.fullmatch(rf"(.*?)\s*{second}\s*:\s*(.*)", value)
    ):
        raise ValueError(f"Invalid snooping database row: {line}")
    _count(target, label, pair[1], line)
    _count(target, second, pair[2], line)


@register(OS.CISCO_IOSXE, "show ip dhcp snooping database detail")
class ShowIpDhcpSnoopingDatabaseDetailParser(
    BaseParser[
        ShowIpDhcpSnoopingDatabaseDetailResult,
        "ShowIpDhcpSnoopingDatabaseDetailResultWithNulls",
    ]
):
    """Parse show ip dhcp snooping database with optional detail counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingDatabaseDetailResult:
        """Separate the last and cumulative ignored binding counts."""
        result: dict[str, object] = {}
        target = result
        for raw in cli_lines(output, cls.command):
            if not raw.strip():
                continue
            label, sep, value = raw.partition(":")
            label = label.strip()
            value = value.strip()
            if not sep:
                raise ValueError(f"Invalid snooping database row: {raw}")
            if label in _SECTIONS and not value:
                key = _SECTIONS[label]
                check_new(result, key, raw)
                target = {}
                result[key] = target
            elif label in _FIELDS:
                key = _FIELDS[label]
                check_new(result, key, raw)
                if missing(value):
                    continue
                field = seconds(value, raw) if key.endswith("_seconds") else value
                if field is not None:
                    result[key] = field
            else:
                _counters(target, label, value, raw, ignored=target is not result)
        if not result:
            raise ValueError("Missing snooping database statistics")
        return cast(ShowIpDhcpSnoopingDatabaseDetailResult, result)
