"""Parse IOS-XE show cts policy-server statistics output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cts_servers import ServerName
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_policy_server_statistics import (
        ShowCtsPolicyServerStatisticsResultWithNulls,
    )


HttpCode = Annotated[str, SchemaDoc("HTTP response code.")]


class Response(TypedDict):
    """Printed HTTP reason and count."""

    reason: str
    count: NotRequired[int]


class Server(TypedDict):
    """State, request and response counts, and errors."""

    state: str
    requests_sent: NotRequired[int]
    requests_sent_fail: NotRequired[int]
    responses_received: NotRequired[int]
    responses_recv_fail: NotRequired[int]
    http_responses: NotRequired[dict[HttpCode, Response]]
    tcp_or_tls_handshake_error: NotRequired[int]
    http_other_error: NotRequired[int]


class ShowCtsPolicyServerStatisticsResult(TypedDict):
    """Policy server statistics by name."""

    servers: dict[ServerName, Server]


def _server(lines: Lines) -> Server:
    server = Server(state=lines.expect(r"server state\s*:\s*(.+)")[1])
    if (sent := lines.number(r"number of request sent\s*:\s*(.+)")) is not None:
        server["requests_sent"] = sent
    if (failed := lines.number(r"number of request sent fail\s*:\s*(.+)")) is not None:
        server["requests_sent_fail"] = failed
    if (
        received := lines.number(r"number of response received\s*:\s*(.+)")
    ) is not None:
        server["responses_received"] = received
    if (failed := lines.number(r"number of response recv fail\s*:\s*(.+)")) is not None:
        server["responses_recv_fail"] = failed
    while row := lines.take(rf"http (\d{{3}}) (.+?)\s*:\s*{NUMBER}"):
        responses = server.setdefault("http_responses", {})
        if row[1] in responses:
            raise ValueError(f"Duplicate HTTP response code: {row[0]}")
        response = Response(reason=row[2])
        if row[3]:
            response["count"] = int(row[3])
        responses[row[1]] = response
    if (errors := lines.number(r"tcp or tls handshake error\s*:\s*(.+)")) is not None:
        server["tcp_or_tls_handshake_error"] = errors
    if (other := lines.number(r"http other error\s*:\s*(.+)")) is not None:
        server["http_other_error"] = other
    return server


@register(
    OS.CISCO_IOSXE,
    r"show cts policy-server statistics name (?P<server_name>[^\s|]+)",
    doc_template="show cts policy-server statistics name <server-name>",
)
@register(OS.CISCO_IOSXE, "show cts policy-server statistics active")
@register(OS.CISCO_IOSXE, "show cts policy-server statistics all")
class ShowCtsPolicyServerStatisticsParser(
    BaseParser[
        ShowCtsPolicyServerStatisticsResult,
        "ShowCtsPolicyServerStatisticsResultWithNulls",
    ]
):
    """Parse show cts policy-server statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsPolicyServerStatisticsResult:
        """Read request, response, and error statistics."""
        lines = Lines.cts(
            output, r"show cts policy-server statistics (?:all|active|name [^\s|]+)"
        )
        servers: dict[str, Server] = {}
        while header := lines.take(r"server name\s*:\s*(\S+)"):
            if header[1] in servers:
                raise ValueError(f"Duplicate policy server: {header[0]}")
            servers[header[1]] = _server(lines)
        lines.finish()
        if not servers:
            raise ValueError("Missing policy server statistics")
        return ShowCtsPolicyServerStatisticsResult(servers=servers)
