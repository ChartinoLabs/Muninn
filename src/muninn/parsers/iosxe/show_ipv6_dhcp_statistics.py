"""Parse IOS-XE show ipv6 dhcp statistics output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import check_new, cli_lines, count
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_dhcp_statistics import (
        ShowIpv6DhcpStatisticsResultWithNulls,
    )

Counter = Annotated[
    str, SchemaDoc("DHCPv6 summary counter in lowercase with underscores.")
]
Direction = Annotated[str, SchemaDoc("Message direction in lowercase.")]
MessageType = Annotated[str, SchemaDoc("DHCPv6 message type.")]
FailureReason = Annotated[str, SchemaDoc("Reason a DHCPv6 message could not be sent.")]


class ShowIpv6DhcpStatisticsResult(TypedDict):
    """DHCPv6 totals and optional message and send failure tables."""

    counters: dict[Counter, int]
    messages: NotRequired[dict[Direction, dict[MessageType, int]]]
    send_failures: NotRequired[dict[FailureReason, int]]


_SUMMARY = re.compile(
    r"(Messages (?:received|sent|discarded|could not be sent))\s+(.+)"
)
_DIRECTION = re.compile(r"Messages\s+(Received|Sent)")


def _counter(table: dict[str, int], name: str, value: str, line: str) -> None:
    check_new(table, name, line)
    if (number := count(value, line)) is not None:
        table[name] = number


def _table_row(table: dict[str, int], line: str, *, failures: bool) -> None:
    if failures and re.fullmatch(r"Reason\s+Count", line):
        return
    pattern = r"(.+?)\s+((?i:not set)|\S+)" if failures else r"(\S+)\s+(.+)"
    row = re.fullmatch(pattern, line)
    if not row:
        raise ValueError(f"Invalid DHCPv6 statistics row: {line}")
    _counter(table, row[1], row[2], line)


@register(OS.CISCO_IOSXE, "show ipv6 dhcp statistics")
class ShowIpv6DhcpStatisticsParser(
    BaseParser[ShowIpv6DhcpStatisticsResult, "ShowIpv6DhcpStatisticsResultWithNulls"]
):
    """Parse show ipv6 dhcp statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpStatisticsResult:
        """Read message counts by direction and failure counts by reason."""
        result = ShowIpv6DhcpStatisticsResult(counters={})
        table = None
        for raw in cli_lines(output, cls.command):
            line = raw.strip()
            if not line:
                continue
            if match := _SUMMARY.fullmatch(line):
                name = match[1].lower().replace(" ", "_")
                _counter(result["counters"], name, match[2], line)
            elif match := _DIRECTION.fullmatch(line):
                table = result.setdefault("messages", {}).setdefault(
                    match[1].lower(), {}
                )
            elif line == "Send message failed due to:":
                table = result.setdefault("send_failures", {})
            elif table is not None:
                _table_row(table, line, failures=table is result.get("send_failures"))
            else:
                raise ValueError(f"Invalid DHCPv6 statistics row: {line}")
        if not result["counters"]:
            raise ValueError("Missing DHCPv6 message totals")
        return result
