"""Parse Huawei VRP 'display telnet server status' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import fields, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_telnet_server_status import (
        DisplayTelnetServerStatusResultWithNulls,
    )


_LABELS = {
    "TELNET IPv4 server": "ipv4_server",
    "TELNET IPv6 server": "ipv6_server",
    "TELNET server port": "server_port",
    "TELNET server source address": "server_source_address",
    "ACL4 number": "acl4_number",
    "ACL6 number": "acl6_number",
}


class DisplayTelnetServerStatusResult(TypedDict, total=False):
    """Telnet listeners, source address and access lists."""

    ipv4_server: Required[str]
    ipv6_server: str
    server_port: int
    server_source_address: str
    acl4_number: int
    acl6_number: int


@register(OS.HUAWEI_VRP, "display telnet server status")
class DisplayTelnetServerStatusParser(
    BaseParser[
        DisplayTelnetServerStatusResult, "DisplayTelnetServerStatusResultWithNulls"
    ]
):
    """Parse 'display telnet server status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayTelnetServerStatusResult:
        """Read the reported telnet server status data."""
        result = fields(
            lines(output),
            _LABELS,
            numbers=(
                "server_port",
                "acl4_number",
                "acl6_number",
            ),
        )

        if "ipv4_server" not in result:
            raise ValueError("Missing display telnet server status fields")
        return cast(DisplayTelnetServerStatusResult, result)
