"""Parse IOS-XE show cts policy-server details output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cts_servers import HttpEndpoint, ServerName, read_endpoint
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_policy_server_details import (
        ShowCtsPolicyServerDetailsResultWithNulls,
    )


class Server(HttpEndpoint):
    """Policy server status, endpoints, and request settings."""

    status: str
    retransmit_count: NotRequired[int]
    timeout: NotRequired[int]
    app_content_type: NotRequired[str]


class ShowCtsPolicyServerDetailsResult(TypedDict):
    """Policy servers by name."""

    servers: dict[ServerName, Server]


def _server(lines: Lines) -> Server:
    server = Server(status=lines.expect(r"(?i)server status\s*:\s*(.+)")[1])
    read_endpoint(lines, server)
    if (count := lines.number(r"(?i)retransmit count\s*:\s*(.+)")) is not None:
        server["retransmit_count"] = count
    if (timeout := lines.number(r"(?i)timeout\s*:\s*(.+)")) is not None:
        server["timeout"] = timeout
    if content := lines.value(r"(?i)app content type\s*:\s*(.+)"):
        server["app_content_type"] = content
    if chain := lines.value(r"(?i)trustpoint chain\s*:\s*(.+)"):
        server["trustpoint_chain"] = chain
    return server


@register(
    OS.CISCO_IOSXE,
    r"show cts policy-server details name (?P<server_name>[^\s|]+)",
    doc_template="show cts policy-server details name <server-name>",
)
@register(OS.CISCO_IOSXE, "show cts policy-server details active")
@register(OS.CISCO_IOSXE, "show cts policy-server details all")
class ShowCtsPolicyServerDetailsParser(
    BaseParser[
        ShowCtsPolicyServerDetailsResult, "ShowCtsPolicyServerDetailsResultWithNulls"
    ]
):
    """Parse show cts policy-server details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsPolicyServerDetailsResult:
        """Read each named policy server independently."""
        lines = Lines.cts(
            output, r"show cts policy-server details (?:all|active|name [^\s|]+)"
        )
        servers: dict[str, Server] = {}
        while header := lines.take(r"(?i)server name\s*:\s*(\S+)"):
            if header[1] in servers:
                raise ValueError(f"Duplicate policy server: {header[0]}")
            servers[header[1]] = _server(lines)
        lines.finish()
        if not servers:
            raise ValueError("Missing policy servers")
        return ShowCtsPolicyServerDetailsResult(servers=servers)
