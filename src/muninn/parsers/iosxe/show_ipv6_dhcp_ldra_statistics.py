"""Parse IOS-XE show ipv6 dhcp-ldra statistics output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, counts, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_ipv6_dhcp_statistics import (
    Counter,
    Direction,
    MessageType,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_dhcp_ldra_statistics import (
        ShowIpv6DhcpLdraStatisticsResultWithNulls,
    )

Facing = Annotated[str, SchemaDoc("Facing role, such as client or server.")]


class Statistics(TypedDict):
    """Message totals and optional breakdowns by direction."""

    counters: dict[Counter, int]
    messages: NotRequired[dict[Direction, dict[MessageType, int]]]


class ShowIpv6DhcpLdraStatisticsResult(TypedDict):
    """LDRA message statistics by facing role."""

    statistics: dict[Facing, Statistics]


def _statistics(lines: Lines) -> Statistics:
    totals: dict[str, str] = {}
    while row := lines.take(rf"Messages (\w+)\s+({NUMBER})"):
        add(totals, "messages_" + row[1].lower(), row[2], row[0])
    if not totals:
        raise ValueError(f"Expected message totals: {lines.next_line}")
    stats = Statistics(counters=counts(totals))
    while header := lines.take(r"Messages\s+(\S+)"):
        values: dict[str, str] = {}
        while row := lines.take(rf"(\S+)\s+({NUMBER})"):
            add(values, row[1], row[2], row[0])
        add(
            stats.setdefault("messages", {}),
            header[1].lower(),
            counts(values),
            header[0],
        )
    return stats


@register(OS.CISCO_IOSXE, "show ipv6 dhcp-ldra statistics")
class ShowIpv6DhcpLdraStatisticsParser(
    BaseParser[
        ShowIpv6DhcpLdraStatisticsResult, "ShowIpv6DhcpLdraStatisticsResultWithNulls"
    ]
):
    """Parse show ipv6 dhcp-ldra statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpLdraStatisticsResult:
        """Read the CLI output."""
        result = ShowIpv6DhcpLdraStatisticsResult(statistics={})
        lines = report_lines(output, cls.command)
        while lines.next_line:
            header = lines.expect(r"DHCPv6 LDRA (\S+) facing statistics\.")
            add(result["statistics"], header[1], _statistics(lines), header[0])
        return result
