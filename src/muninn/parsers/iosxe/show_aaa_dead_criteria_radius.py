"""Parse IOS-XE show aaa dead-criteria radius output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, seconds
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_dead_criteria_radius import (
        ShowAaaDeadCriteriaRadiusResultWithNulls,
    )


class ServerDetails(TypedDict):
    """RADIUS endpoint and ports."""

    address: NotRequired[str]
    auth_port: NotRequired[int]
    accounting_port: NotRequired[int]


class DeadCriteria(TypedDict):
    """Configured and computed criteria."""

    configured_retransmits: NotRequired[int]
    configured_timeout: NotRequired[int | str]
    estimated_outstanding_access_transactions: NotRequired[int]
    estimated_outstanding_accounting_transactions: NotRequired[int]
    dead_detect_time_seconds: NotRequired[str | int]
    computed_retransmit_tries: NotRequired[int]


class Statistics(TypedDict):
    """Maximum values since the last successful transaction."""

    max_computed_outstanding_transactions: NotRequired[int]
    max_computed_dead_detect_time_seconds: NotRequired[str | int]
    max_computed_retransmits: NotRequired[int]


class ShowAaaDeadCriteriaRadiusResult(TypedDict):
    """Dead criteria and statistics for a RADIUS server."""

    server: ServerDetails
    server_group: NotRequired[str]
    server_group_specified: NotRequired[bool]
    dead_criteria: NotRequired[DeadCriteria]
    statistics: NotRequired[Statistics]


def _server(lines: Lines) -> ServerDetails:
    lines.expect("Server Details:")
    server = ServerDetails()
    if address := lines.value(r"Address\s*:\s*(\S+)"):
        server["address"] = address
    if (auth := lines.number(r"Auth Port\s*:\s*(.+)")) is not None:
        server["auth_port"] = auth
    if (acct := lines.number(r"Acct Port\s*:\s*(.+)")) is not None:
        server["accounting_port"] = acct
    if not server:
        raise ValueError(f"Missing server details: {lines.next_line}")
    return server


def _criteria(lines: Lines) -> DeadCriteria:
    criteria = DeadCriteria()
    if (n := lines.number(r"Configured Retransmits\s*:\s*(.+)")) is not None:
        criteria["configured_retransmits"] = n
    if timeout := lines.value(r"Configured Timeout\s*:\s*(.+)"):
        criteria["configured_timeout"] = (
            int(timeout) if timeout.isdecimal() else timeout
        )
    if (
        n := lines.number(r"Estimated Outstanding Access Transactions:\s*(.+)")
    ) is not None:
        criteria["estimated_outstanding_access_transactions"] = n
    if (
        n := lines.number(r"Estimated Outstanding Accounting Transactions:\s*(.+)")
    ) is not None:
        criteria["estimated_outstanding_accounting_transactions"] = n
    if value := lines.value(r"Dead Detect Time\s*:\s*(.+)"):
        criteria["dead_detect_time_seconds"] = seconds(value)
    if (n := lines.number(r"Computed Retransmit Tries:\s*(.+)")) is not None:
        criteria["computed_retransmit_tries"] = n
    return criteria


def _statistics(lines: Lines) -> Statistics:
    stats = Statistics()
    if (
        n := lines.number(r"Max Computed Outstanding Transactions:\s*(.+)")
    ) is not None:
        stats["max_computed_outstanding_transactions"] = n
    if value := lines.value(r"Max Computed Dead Detect Time:\s*(.+)"):
        stats["max_computed_dead_detect_time_seconds"] = seconds(value)
    if (n := lines.number(r"Max Computed Retransmits\s*:\s*(.+)")) is not None:
        stats["max_computed_retransmits"] = n
    return stats


@register(
    OS.CISCO_IOSXE,
    rf"show aaa dead-criteria radius (?P<address>{IPV4_ADDRESS}) "
    r"auth-port (?P<auth_port>\d+) acct-port (?P<acct_port>\d+)",
    doc_template=(
        "show aaa dead-criteria radius <address> "
        "auth-port <auth-port> acct-port <acct-port>"
    ),
)
class ShowAaaDeadCriteriaRadiusParser(
    BaseParser[
        ShowAaaDeadCriteriaRadiusResult, "ShowAaaDeadCriteriaRadiusResultWithNulls"
    ]
):
    """Parse show aaa dead-criteria radius on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaDeadCriteriaRadiusResult:
        """Read the CLI output."""
        lines = Lines(
            output, r"show aaa dead-criteria radius \S+ auth-port \d+ acct-port \d+"
        )
        default = lines.value(r"RADIUS: No server group specified\. Using (\S+)")
        lines.expect("RADIUS Server Dead Criteria:")
        lines.expect("=+")
        result = ShowAaaDeadCriteriaRadiusResult(server=_server(lines))
        if default:
            result["server_group_specified"] = False
        row = lines.next_line
        group = lines.value(r"Server Group\s*:\s*(\S+)")
        if group and default and group != default:
            raise ValueError(f"Conflicting RADIUS server group: {row}")
        if name := group or default:
            result["server_group"] = name
        if lines.take("Dead Criteria Details:"):
            result["dead_criteria"] = _criteria(lines)
        if lines.take("Statistics Gathered Since Last Successful Transaction"):
            lines.expect("=+")
            result["statistics"] = _statistics(lines)
        lines.finish()
        return result
