"""Parse IOS-XE show call-home statistics output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, sparse_row, system_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_statistics import (
        ShowCallHomeStatisticsResultWithNulls,
    )


Outcome = Annotated[str, SchemaDoc("Message outcome from a Total row.")]
MessageType = Annotated[str, SchemaDoc("Call Home message type.")]


class Counts(TypedDict, total=False):
    """Message counts for all transports, email, and HTTP."""

    total: int
    email: int
    http: int


class Statistics(TypedDict):
    """Reported totals and their breakdown by message type."""

    totals: Counts
    message_types: dict[MessageType, Counts]


class ShowCallHomeStatisticsResult(TypedDict):
    """Message statistics grouped by outcome."""

    statistics: dict[Outcome, Statistics]
    last_message_sent_time: NotRequired[str]


def _counts(row: re.Match[str]) -> Counts:
    counts = Counts()
    if row[2]:
        counts["total"] = int(row[2])
    if row[3]:
        counts["email"] = int(row[3])
    if row[4]:
        counts["http"] = int(row[4])
    return counts


_COUNTERS = rf"(\S+)\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}"


@register(OS.CISCO_IOSXE, "show call-home statistics")
class ShowCallHomeStatisticsParser(
    BaseParser[ShowCallHomeStatisticsResult, "ShowCallHomeStatisticsResultWithNulls"]
):
    """Parse show call-home statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeStatisticsResult:
        """Read show call-home statistics output."""
        rows = system_lines(output, "show call-home statistics", aligned=True)
        lines = Lines("\n".join(rows[:2]))
        lines.expect(r"Message Types\s+Total\s+Email\s+HTTP")
        divider = lines.expect(r"-+(?:\s+-+){3}")[0]
        gaps = tuple(m.start() - 1 for m in re.finditer("-+", divider) if m.start())
        lines = Lines("\n".join(sparse_row(row, gaps) for row in rows[2:]))
        result = ShowCallHomeStatisticsResult(statistics={})
        while lines.next_line.startswith("Total "):
            if lines.take("Total Ratelimit"):
                continuation = lines.expect(r"-dropped\s+.+")
                lines.rows.appendleft("Total Ratelimit" + continuation[0])
            total = lines.expect(r"Total\s+" + _COUNTERS)
            section = Statistics(totals=_counts(total), message_types={})
            add(result["statistics"], total[1], section, total[0])
            while row := lines.take(_COUNTERS):
                add(section["message_types"], row[1], _counts(row), row[0])
        if last := lines.value(r"Last call-home message sent time:\s*(.+)"):
            result["last_message_sent_time"] = last
        lines.finish()
        if not result["statistics"]:
            raise ValueError("Missing message statistics")
        return result
