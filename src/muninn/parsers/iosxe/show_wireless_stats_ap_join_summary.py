"""Parse show wireless stats ap join summary on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.parsers.iosxe._wireless import (
    WORDS,
    aligned_row,
    fields,
    heading,
    read_count,
    table,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_stats_ap_join_summary import (
        ShowWirelessStatsApJoinSummaryResultWithNulls,
    )


BaseMac = Annotated[str, SchemaDoc("Base MAC address of the AP.")]


class ApJoin(TypedDict, total=False):
    """AP join status and details of the last failure."""

    visitors_mac: str
    ap_name: str
    ip_address: str
    status: str
    last_failure_phase: str
    last_disconnect_reason: str


class ShowWirelessStatsApJoinSummaryResult(TypedDict):
    """AP joins by base MAC address."""

    number_of_aps: NotRequired[int]
    aps: dict[BaseMac, ApJoin]


_ROW = (
    rf"({MAC_ADDRESS})\s+(?P<visitors_mac>{MAC_ADDRESS}|{MISSING})\s+"
    rf"(?P<ap_name>{CELL})\s+(?P<ip_address>{IP_ADDRESS}|{MISSING})\s+"
    r"(?P<status>\S+(?: \S+)*)(?:\s{2,}(?P<last_failure_phase>\S+(?: \S+)*)"
    r"(?:\s{2,}(?P<last_disconnect_reason>.+))?)?"
)


@register(OS.CISCO_IOSXE, "show wireless stats ap join summary")
class ShowWirelessStatsApJoinSummaryParser(
    BaseParser[
        ShowWirelessStatsApJoinSummaryResult,
        "ShowWirelessStatsApJoinSummaryResultWithNulls",
    ]
):
    """Parse show wireless stats ap join summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessStatsApJoinSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        count = read_count(lines, "Number of APs")
        columns = lines.next_line
        header = heading(
            lines,
            "Base MAC visitors MAC AP Name IP Address Status "
            "Last Failure Phase Last Disconnect Reason",
        )
        aps: dict[str, ApJoin] = {}
        for line in table(lines, header, count):
            row = aligned_row(
                _ROW,
                line,
                columns,
                "visitors",
                "AP Name",
                "IP Address",
                "Status",
                "Last Failure",
                "Last Disconnect",
                token_pattern=WORDS,
            )
            add(aps, row[1], cast(ApJoin, fields(row)), line)
        result = ShowWirelessStatsApJoinSummaryResult(aps=aps)
        if count is not None:
            result["number_of_aps"] = count
        return result
