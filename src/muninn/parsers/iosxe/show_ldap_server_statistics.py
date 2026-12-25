"""Parse IOS-XE show ldap server statistics output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, counters
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ldap_server_statistics import (
        ShowLdapServerStatisticsResultWithNulls,
    )


class MessageCounts(TypedDict):
    """LDAP messages by direction."""

    sent: NotRequired[int]
    received: NotRequired[int]


class ResponseDelay(TypedDict):
    """LDAP response times in milliseconds."""

    average: NotRequired[int]
    maximum: NotRequired[int]


class SearchCounts(TypedDict):
    """Search requests and result messages."""

    request: NotRequired[int]
    result_entry: NotRequired[int]
    result_done: NotRequired[int]


class OperationCounts(TypedDict):
    """Request and response counts for an LDAP operation."""

    request: NotRequired[int]
    response: NotRequired[int]


class OperationResults(TypedDict):
    """Outcomes of search or bind operations."""

    success: NotRequired[int]
    failures: NotRequired[int]


class ConnectionCounts(TypedDict):
    """LDAP connection events."""

    closes: NotRequired[int]
    aborts: NotRequired[int]
    fails: NotRequired[int]
    timeouts: NotRequired[int]


class ShowLdapServerStatisticsResult(TypedDict):
    """Statistics for the selected LDAP server."""

    total_messages: NotRequired[MessageCounts]
    response_delay_ms: NotRequired[ResponseDelay]
    total_search: NotRequired[SearchCounts]
    total_bind: NotRequired[OperationCounts]
    total_extended: NotRequired[OperationCounts]
    total_compare: NotRequired[OperationCounts]
    search: NotRequired[OperationResults]
    bind: NotRequired[OperationResults]
    missing_attrs_in_entry: NotRequired[int]
    connection: NotRequired[ConnectionCounts]


_COMMAND = r"show ldap server (?P<server_name>[^\s|]+) statistics"
_OPERATION = r"Request:\s*(?P<request>[^,]*),\s*Response:\s*(?P<response>.*)"
_RESULTS = r"Success:\s*(?P<success>[^,]*),\s*Failures:\s*(?P<failures>.*)"
_ROWS = (
    (
        "total_messages",
        "Total messages",
        r"Sent:\s*(?P<sent>[^,]*),\s*Received:\s*(?P<received>.*)",
    ),
    (
        "response_delay_ms",
        r"Response delay\(ms\)",
        r"Average:\s*(?P<average>[^,]*),\s*Maximum:\s*(?P<maximum>.*)",
    ),
    (
        "total_search",
        "Total search",
        r"Request:\s*(?P<request>[^,]*),\s*ResultEntry:\s*(?P<result_entry>[^,]*),"
        r"\s*ResultDone:\s*(?P<result_done>.*)",
    ),
    ("total_bind", "Total bind", _OPERATION),
    ("total_extended", "Total extended", _OPERATION),
    ("total_compare", "Total compare", _OPERATION),
    ("search", "Search", _RESULTS),
    ("bind", "Bind", _RESULTS),
)


def _counts(row: re.Match[str]) -> dict[str, int]:
    values = {k: v.strip() for k, v in row.groupdict().items() if v.strip()}
    return counters(row[0], **values)


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show ldap server <server-name> statistics",
)
class ShowLdapServerStatisticsParser(
    BaseParser[
        ShowLdapServerStatisticsResult, "ShowLdapServerStatisticsResultWithNulls"
    ]
):
    """Parse LDAP message, operation, and connection statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowLdapServerStatisticsResult:
        """Read each bracketed row, retaining reported zero counts."""
        lines = Lines(output, _COMMAND)
        lines.expect(SEPARATOR_DASH)
        lines.expect(r"\* LDAP STATISTICS \*")
        result: dict[str, dict[str, int] | int] = {}
        for field, label, pattern in _ROWS:
            if row := lines.take(rf"{label}\s+\[{pattern}\]"):
                if values := _counts(row):
                    result[field] = values
        missing = lines.number(r"Missing attrs in Entry\s+\[\s*(.*?)\s*\]")
        if missing is not None:
            result["missing_attrs_in_entry"] = missing
        if row := lines.take(
            r"Connection\s+\[Closes:\s*(?P<closes>[^,]*),\s*Aborts:\s*(?P<aborts>[^,]*),"
            r"\s*Fails:\s*(?P<fails>[^,]*),\s*Timeouts:\s*(?P<timeouts>.*)\]"
        ):
            if values := _counts(row):
                result["connection"] = values
        lines.expect(SEPARATOR_DASH)
        lines.finish()
        if not result:
            raise ValueError("No LDAP statistics found")
        return cast(ShowLdapServerStatisticsResult, result)
