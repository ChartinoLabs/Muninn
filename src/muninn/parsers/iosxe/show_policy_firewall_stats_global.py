"""Parse IOS-XE show policy-firewall stats global output."""

from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._policy_firewall_stats import FirewallStats, session_stats
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_firewall_stats_global import (
        ShowPolicyFirewallStatsGlobalResultWithNulls,
    )


class ShowPolicyFirewallStatsGlobalResult(FirewallStats):
    """Global per-box statistics."""


@register(OS.CISCO_IOSXE, "show policy-firewall stats global")
class ShowPolicyFirewallStatsGlobalParser(
    BaseParser[
        ShowPolicyFirewallStatsGlobalResult,
        "ShowPolicyFirewallStatsGlobalResultWithNulls",
    ]
):
    """Parse show policy-firewall stats global."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyFirewallStatsGlobalResult:
        """Read the CLI output."""
        lines = Lines(
            command_body(output.expandtabs(), "show policy-firewall stats global")
        )
        lines.expect(r"Global \(Per-Box\) statistics")
        stats: ShowPolicyFirewallStatsGlobalResult = {}
        session_stats(lines, stats)
        lines.finish()
        if not stats:
            raise ValueError("Missing global statistics")
        return stats
