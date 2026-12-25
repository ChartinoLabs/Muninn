"""Settings shared by IOS-XE inspection parameter maps."""

import re
from typing import Any, NotRequired, TypedDict, get_type_hints

from muninn.parsers.iosxe._inspect import Protocol, is_missing
from muninn.parsers.iosxe._security import Lines


class InspectionSettings(TypedDict):
    """Settings common to named and global maps."""

    log_dropped_packet: NotRequired[str]
    alert: NotRequired[str]
    icmp_unreachable: NotRequired[str]
    lisp_inner_packet_inspection: NotRequired[str]
    multi_tenancy: NotRequired[str]
    tcp_window_scaling_enforcement_loose: NotRequired[str]
    zone_mismatch_drop: NotRequired[str]
    application_inspect: NotRequired[str]


class SessionLimits(TypedDict):
    """Aggressive aging settings and session limits."""

    aggressive_aging: NotRequired[str]
    syn_flood_limit: NotRequired[int | str]
    max_incomplete: NotRequired[int | str]
    max_incomplete_aggressive_aging: NotRequired[str]
    max_incomplete_by_protocol: NotRequired[dict[Protocol, int | str]]


VALUE = r"(?i:not set|\S+)"
COMMON = (
    rf"log dropped-packet (?P<log_dropped_packet>{VALUE})",
    rf"alert (?P<alert>{VALUE})",
    rf"icmp unreachable (?P<icmp_unreachable>{VALUE})",
    rf"lisp inner packet inspection (?P<lisp_inner_packet_inspection>{VALUE})",
    rf"multi-tenancy (?P<multi_tenancy>{VALUE})",
    r"tcp window scaling enforcement loose "
    rf"(?P<tcp_window_scaling_enforcement_loose>{VALUE})",
    rf"zone-mismatch drop (?P<zone_mismatch_drop>{VALUE})",
    rf"application-inspect (?P<application_inspect>{VALUE})",
)
LIMITS = (
    rf"aggressive aging (?P<aggressive_aging>{VALUE})",
    rf"syn_flood_limit (?P<syn_flood_limit>{VALUE})",
    rf"max[ _]incomplete (?P<max_incomplete>{VALUE}) "
    rf"aggressive aging (?P<max_incomplete_aggressive_aging>{VALUE})",
    rf"max_incomplete (?P<protocol>\S+) (?P<limit>{VALUE})",
)


def _add_fields(
    settings: dict[str, Any],
    row: re.Match[str],
    types: dict[str, Any],
    seen: set[tuple[str, str]],
) -> None:
    """Keep numeric state words as text and convert numeric limits to integers."""
    fields = row.groupdict()
    protocol = fields.pop("protocol", "")
    for name, value in fields.items():
        if (name, protocol) in seen:
            raise ValueError(f"Duplicate setting: {row[0]}")
        seen.add((name, protocol))
        if is_missing(value):
            continue
        if types.get(name) is not str and value.isdecimal():
            value = int(value)
        if protocol:
            settings.setdefault("max_incomplete_by_protocol", {})[protocol] = value
        else:
            settings[name] = value


def settings_block(
    lines: Lines, patterns: tuple[str, ...], schema: type
) -> dict[str, Any]:
    """Consume recognized rows up to the next section or unexpected line."""
    settings: dict[str, Any] = {}
    types = get_type_hints(schema)
    seen: set[tuple[str, str]] = set()
    while lines.rows:
        line = " ".join(lines.next_line.split())
        for pattern in patterns:
            if match := re.fullmatch(pattern, line):
                _add_fields(settings, match, types, seen)
                lines.rows.popleft()
                break
        else:
            break
    return settings
