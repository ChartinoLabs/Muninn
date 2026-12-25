"""Parse IOS-XE show policy-firewall stats zone output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._policy_firewall_stats import table_counts
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_firewall_stats_zone import (
        ShowPolicyFirewallStatsZoneResultWithNulls,
    )


ZoneName = Annotated[str, SchemaDoc("Security zone name.")]
Interval = Annotated[str, SchemaDoc("Threat detection interval, such as 10-min.")]
ThreatName = Annotated[
    str, SchemaDoc("Threat detection statistic, such as SYN attack.")
]


class ThreatStats(TypedDict):
    """Event rates and counts over the printed interval."""

    average_eps: NotRequired[int]
    current_eps: NotRequired[int]
    threats: NotRequired[int]
    total_events: NotRequired[int]


class ZoneStats(TypedDict):
    """Zone limits and threat detection statistics."""

    parameter_map: NotRequired[str]
    tcp_syn_packet_conform_limit: NotRequired[int]
    tcp_syn_packet_exceed_limit: NotRequired[int]
    threat_detection: NotRequired[dict[Interval, dict[ThreatName, ThreatStats]]]


class ShowPolicyFirewallStatsZoneResult(TypedDict):
    """Policy firewall statistics by zone."""

    zones: dict[ZoneName, ZoneStats]


def _threats(lines: Lines) -> dict[str, dict[str, ThreatStats]]:
    lines.expect(r"Average\(eps\)\s+Current\(eps\)\s+Threats\s+Total Events")
    threats: dict[str, dict[str, ThreatStats]] = {}
    # CLI counters start at column 25, with 16 characters per value.
    while row := lines.take(rf"((\d+-min) (.+):)(?:\s+{NUMBER}){{0,4}}"):
        interval = threats.setdefault(row[2], {})
        if row[3] in interval:
            raise ValueError(f"Duplicate threat: {row[0]}")
        average, current, threats_count, total = table_counts(
            lines, row, (24, 40, 56, 72)
        )
        interval[row[3]] = ThreatStats(
            **counters(
                average_eps=average,
                current_eps=current,
                threats=threats_count,
                total_events=total,
            )
        )
    if not threats:
        raise ValueError(f"Expected threat statistics: {lines.next_line}")
    return threats


def _zone(lines: Lines) -> ZoneStats:
    entry: ZoneStats = {}
    if name := lines.value(r"Parameter-map:\s*(.+)"):
        entry["parameter_map"] = name
    if (count := lines.number(r"TCP SYN packet conform limit:\s*(.+)")) is not None:
        entry["tcp_syn_packet_conform_limit"] = count
    if (count := lines.number(r"TCP SYN packet exceed limit:\s*(.+)")) is not None:
        entry["tcp_syn_packet_exceed_limit"] = count
    if lines.take("Threat Detection Statistics:"):
        entry["threat_detection"] = _threats(lines)
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show policy-firewall stats zone (?P<zone>[^\s|]+)",
    doc_template="show policy-firewall stats zone <zone>",
)
class ShowPolicyFirewallStatsZoneParser(
    BaseParser[
        ShowPolicyFirewallStatsZoneResult, "ShowPolicyFirewallStatsZoneResultWithNulls"
    ]
):
    """Parse show policy-firewall stats zone."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyFirewallStatsZoneResult:
        """Read the CLI output."""
        lines = Lines(
            command_body(output.expandtabs(), r"show policy-firewall stats zone \S+")
        )
        zones: dict[str, ZoneStats] = {}
        while lines.rows:
            row = lines.expect(r"Zone:\s*(\S+)")
            if row[1] in zones:
                raise ValueError(f"Duplicate zone: {row[0]}")
            zones[row[1]] = _zone(lines)
        if not zones:
            raise ValueError("Missing zone statistics")
        return {"zones": zones}
