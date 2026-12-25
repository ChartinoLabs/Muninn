"""Parse IOS-XE show policy-firewall stats vrf output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import NUMBER, counters, is_missing
from muninn.parsers.iosxe._policy_firewall_stats import (
    FirewallStats,
    SessionCounts,
    session_stats,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_firewall_stats_vrf import (
        ShowPolicyFirewallStatsVrfResultWithNulls,
    )


class VrfStats(FirewallStats):
    """VRF policy, interface references, and session statistics."""

    parameter_map: NotRequired[str]
    interface_reference_count: NotRequired[int]
    total_sessions: NotRequired[SessionCounts]


class ShowPolicyFirewallStatsVrfResult(TypedDict):
    """Policy firewall statistics by VRF."""

    vrfs: dict[VrfName, VrfStats]


@register(
    OS.CISCO_IOSXE,
    r"show policy-firewall stats vrf (?P<vrf>[^\s|]+)",
    doc_template="show policy-firewall stats vrf <vrf>",
)
class ShowPolicyFirewallStatsVrfParser(
    BaseParser[
        ShowPolicyFirewallStatsVrfResult, "ShowPolicyFirewallStatsVrfResultWithNulls"
    ]
):
    """Parse show policy-firewall stats vrf."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyFirewallStatsVrfResult:
        """Read the CLI output."""
        body = command_body(output.expandtabs(), r"show policy-firewall stats vrf \S+")
        lines = Lines(re.sub(r",[ \t]*\n[ \t]*(?=Parameter-Map:)", ", ", body))
        vrfs: dict[str, VrfStats] = {}
        while lines.rows:
            row = lines.take(r"(Global) table statistics") or lines.expect(
                r"VRF:\s*([^,]+),\s+Parameter-Map:\s*(not set|\S+)"
            )
            if row[1] in vrfs:
                raise ValueError(f"Duplicate VRF: {row[0]}")
            entry: VrfStats = {}
            if row.lastindex == 2 and not is_missing(row[2]):
                entry["parameter_map"] = row[2]
            if (
                count := lines.number(r"Interface reference count:\s*(.+)")
            ) is not None:
                entry["interface_reference_count"] = count
            if totals := lines.take(
                r"Total Session Count\(estab \+ half-open\):"
                rf"\s*({NUMBER}), Exceed:\s*({NUMBER})"
            ):
                entry["total_sessions"] = SessionCounts(
                    **counters(count=totals[1], exceed=totals[2])
                )
            session_stats(lines, entry)
            vrfs[row[1]] = entry
        if not vrfs:
            raise ValueError("Missing VRF statistics")
        return {"vrfs": vrfs}
