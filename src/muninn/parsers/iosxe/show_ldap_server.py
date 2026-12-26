"""Parse IOS-XE show ldap server output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_fields, read_fields
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ldap_server import ShowLdapServerResultWithNulls


ServerName = Annotated[str, SchemaDoc("LDAP server name.")]


class Messages(TypedDict):
    """LDAP message counts."""

    sent: NotRequired[int]
    received: NotRequired[int]


class ResponseDelay(TypedDict):
    """Response delay in milliseconds."""

    average_ms: NotRequired[int]
    maximum_ms: NotRequired[int]


class SearchTotals(TypedDict):
    """Search operations and results."""

    request: NotRequired[int]
    result_entry: NotRequired[int]
    result_done: NotRequired[int]


class OperationTotals(TypedDict):
    """Requests and responses for one LDAP operation."""

    request: NotRequired[int]
    response: NotRequired[int]


class Outcomes(TypedDict):
    """Operation outcomes."""

    success: NotRequired[int]
    failures: NotRequired[int]


class Connections(TypedDict):
    """Connection event counters."""

    closes: NotRequired[int]
    aborts: NotRequired[int]
    fails: NotRequired[int]
    timeouts: NotRequired[int]


class LdapStatistics(TypedDict):
    """Message, operation, and connection statistics."""

    total_messages: NotRequired[Messages]
    response_delay: NotRequired[ResponseDelay]
    total_search: NotRequired[SearchTotals]
    total_bind: NotRequired[OperationTotals]
    total_extended: NotRequired[OperationTotals]
    total_compare: NotRequired[OperationTotals]
    search: NotRequired[Outcomes]
    bind: NotRequired[Outcomes]
    missing_attrs_in_entry: NotRequired[int]
    connection: NotRequired[Connections]


class LdapServer(TypedDict):
    """Server configuration, status, and optional statistics."""

    server_address: NotRequired[str]
    listening_port: NotRequired[int]
    bind_root_dn: NotRequired[str]
    server_mode: NotRequired[str]
    cipher_suite: NotRequired[str]
    authentication_sequence: NotRequired[str]
    authentication_procedure: NotRequired[str]
    base_dn: NotRequired[str]
    request_timeout: NotRequired[int | str]
    deadtime_minutes: NotRequired[int | str]
    state: NotRequired[str]
    statistics: NotRequired[LdapStatistics]
    active_connections: NotRequired[int]


class ShowLdapServerResult(TypedDict):
    """LDAP server details by name."""

    servers: dict[ServerName, LdapServer]


_FIELDS = {
    "Server Address": "server_address",
    "Server listening Port": "listening_port",
    "Bind Root-dn": "bind_root_dn",
    "Server mode": "server_mode",
    "Cipher Suite": "cipher_suite",
    "Authentication Seq": "authentication_sequence",
    "Authentication Procedure": "authentication_procedure",
    "Base-Dn": "base_dn",
    "Request timeout": "request_timeout",
    "Deadtime in Mins": "deadtime_minutes",
    "State": "state",
}
_OPERATIONS = {"Request": "request", "Response": "response"}
_OUTCOMES = {"Success": "success", "Failures": "failures"}
_GROUPS = {
    "Total messages": ("total_messages", {"Sent": "sent", "Received": "received"}),
    "Response delay(ms)": (
        "response_delay",
        {"Average": "average_ms", "Maximum": "maximum_ms"},
    ),
    "Total search": (
        "total_search",
        {
            "Request": "request",
            "ResultEntry": "result_entry",
            "ResultDone": "result_done",
        },
    ),
    "Total bind": ("total_bind", _OPERATIONS),
    "Total extended": ("total_extended", _OPERATIONS),
    "Total compare": ("total_compare", _OPERATIONS),
    "Search": ("search", _OUTCOMES),
    "Bind": ("bind", _OUTCOMES),
    "Connection": (
        "connection",
        {
            "Closes": "closes",
            "Aborts": "aborts",
            "Fails": "fails",
            "Timeouts": "timeouts",
        },
    ),
}


def _statistics(lines: Lines) -> LdapStatistics:
    lines.expect(r"\* LDAP STATISTICS \*")
    stats: dict[str, object] = {}
    while row := lines.take(r"(.+?)\s+\[(.+)\]"):
        if row[1] == "Missing attrs in Entry":
            if has_value(row[2]):
                if not row[2].isdecimal():
                    raise ValueError(f"Invalid missing attribute count: {row[0]}")
                add(stats, "missing_attrs_in_entry", int(row[2]), row[0])
            continue
        if row[1] not in _GROUPS:
            raise ValueError(f"Unexpected LDAP statistics: {row[0]}")
        field, labels = _GROUPS[row[1]]
        try:
            counts = counter_fields([row[2]], labels)
        except ValueError as exc:
            raise ValueError(f"Invalid LDAP counters: {row[0]}") from exc
        add(stats, field, counts, row[0])
    lines.expect("-+")
    return cast(LdapStatistics, stats)


def _server(lines: Lines, name: str) -> LdapServer:
    lines.expect("=+")
    if server := lines.take(r"Server name\s*:\s*(.+)"):
        if has_value(server[1]) and server[1] != name:
            raise ValueError(f"Conflicting LDAP server: {server[0]}")
    fields = []
    while row := lines.take(r"(?!No\. of active connections)[^:]+:.*"):
        fields.append(row[0])
    values = read_fields(fields, _FIELDS, {"listening_port"}, strict=True)
    for timer in ("request_timeout", "deadtime_minutes"):
        if str(value := values.get(timer, "")).isdecimal():
            values[timer] = int(value)
    entry = cast(LdapServer, values)
    if lines.take("-+") and lines.next_line == "* LDAP STATISTICS *":
        entry["statistics"] = _statistics(lines)
    if (count := lines.number(r"No\. of active connections\s*:\s*(.+)")) is not None:
        entry["active_connections"] = count
    lines.take("-+")
    return entry


@register(OS.CISCO_IOSXE, "show ldap server all")
@register(
    OS.CISCO_IOSXE,
    r"show ldap server (?P<name>[^\s|]+) summary",
    doc_template="show ldap server <name> summary",
)
class ShowLdapServerParser(
    BaseParser[ShowLdapServerResult, "ShowLdapServerResultWithNulls"]
):
    """Parse show ldap server on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLdapServerResult:
        """Read the CLI output."""
        lines = Lines(output, r"show ldap server (?:all|\S+ summary)")
        result = ShowLdapServerResult(servers={})
        while lines.next_line:
            row = lines.expect(r"Server Information for (.+)")
            add(result["servers"], row[1], _server(lines, row[1]), row[0])
        return result
