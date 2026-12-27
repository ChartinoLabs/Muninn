"""Parse Huawei VRP 'display http server' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import fields, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_http_server import (
        DisplayHttpServerResultWithNulls,
    )


_LABELS = {
    "HTTP Server Status": "http_server_status",
    "HTTP Server Port": "http_server_port",
    "HTTP Timeout Interval": "http_timeout_interval",
    "Current Online Users": "current_online_users",
    "Maximum Users Allowed": "maximum_users_allowed",
    "HTTP Secure-server Status": "http_secure_server_status",
    "HTTP Secure-server Port": "http_secure_server_port",
    "HTTP SSL Policy": "http_ssl_policy",
    "HTTP IPv6 Server Status": "http_ipv6_server_status",
    "HTTP IPv6 Server Port": "http_ipv6_server_port",
    "HTTP IPv6 Secure-server Status": "http_ipv6_secure_server_status",
    "HTTP IPv6 Secure-server Port": "http_ipv6_secure_server_port",
    "HTTP server source address": "http_server_source_address",
}


class DisplayHttpServerResult(TypedDict, total=False):
    """HTTP and HTTPS settings, including both printed port values."""

    http_server_status: Required[str]
    http_server_port: str
    http_timeout_interval: int
    current_online_users: int
    maximum_users_allowed: int
    http_secure_server_status: str
    http_secure_server_port: str
    http_ssl_policy: str
    http_ipv6_server_status: str
    http_ipv6_server_port: str
    http_ipv6_secure_server_status: str
    http_ipv6_secure_server_port: str
    http_server_source_address: str


@register(OS.HUAWEI_VRP, "display http server")
class DisplayHttpServerParser(
    BaseParser[DisplayHttpServerResult, "DisplayHttpServerResultWithNulls"]
):
    """Parse 'display http server'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayHttpServerResult:
        """Read the reported http server data."""
        result = fields(
            lines(output),
            _LABELS,
            numbers=(
                "http_timeout_interval",
                "current_online_users",
                "maximum_users_allowed",
            ),
        )

        if "http_server_status" not in result:
            raise ValueError("Missing display http server fields")
        return cast(DisplayHttpServerResult, result)
