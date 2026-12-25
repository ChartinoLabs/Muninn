"""Parse IOS-XE `show tunnel protection statistics` output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_tunnel_protection_statistics import (
        ShowTunnelProtectionStatisticsResultWithNulls,
    )


CounterName = Annotated[str, SchemaDoc("Message, error, or packet drop counter label.")]


class DirectionCounts(TypedDict):
    """Counters grouped by direction."""

    sent: NotRequired[dict[CounterName, int]]
    rcvd: NotRequired[dict[CounterName, int]]


class ShowTunnelProtectionStatisticsResult(TypedDict):
    """Tunnel protection messages, errors, and other data traffic."""

    message_statistics: NotRequired[DirectionCounts]
    error_statistics: NotRequired[DirectionCounts]
    data_statistics_other_than_ipsec_protection: NotRequired[DirectionCounts]


_COUNTER = re.compile(rf"([^:]+?)\s*:\s*{NUMBER}(?:\s+|$)")


def _counts(lines: Lines) -> dict[str, int]:
    counters: dict[str, int] = {}
    while lines.rows and not lines.next_line.startswith(("Rcvd:", "---")):
        row = lines.rows.popleft()
        position = 0
        while position < len(row):
            match = _COUNTER.match(row, position)
            if not match:
                raise ValueError(f"Invalid tunnel protection counters: {row}")
            if match[2]:
                add(counters, match[1], int(match[2]), row)
            position = match.end()
    return counters


def _section(lines: Lines) -> DirectionCounts:
    result = DirectionCounts()
    if lines.take("Sent:"):
        result["sent"] = _counts(lines)
    if lines.take("Rcvd:"):
        result["rcvd"] = _counts(lines)
    return result


@register(OS.CISCO_IOSXE, "show tunnel protection statistics")
class ShowTunnelProtectionStatisticsParser(
    BaseParser[
        ShowTunnelProtectionStatisticsResult,
        "ShowTunnelProtectionStatisticsResultWithNulls",
    ]
):
    """Read show tunnel protection statistics output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTunnelProtectionStatisticsResult:
        """Parse the CLI output."""
        lines = report_lines(output, cls.command)
        result = ShowTunnelProtectionStatisticsResult()
        if lines.take(r"-+\s+Message Statistics\s+-+"):
            result["message_statistics"] = _section(lines)
        if lines.take(r"-+\s+Error Statistics\s+-+"):
            result["error_statistics"] = _section(lines)
        if lines.take(r"-+\s+Data Statistics\(Other than IPSec protection\)\s+-+"):
            result["data_statistics_other_than_ipsec_protection"] = _section(lines)
        lines.finish()
        if not any(
            counts
            for section in (
                result.get("message_statistics", {}),
                result.get("error_statistics", {}),
                result.get("data_statistics_other_than_ipsec_protection", {}),
            )
            for counts in section.values()
        ):
            raise ValueError("Missing tunnel protection counters")
        return result
