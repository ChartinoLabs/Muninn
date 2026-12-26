"""Parse IOS-XE show call-home mail-server status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.parsers.iosxe.show_call_home import MailServerIndex
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_mail_server_status import (
        ShowCallHomeMailServerStatusResultWithNulls,
    )


class Server(TypedDict):
    """Mail server configuration and availability."""

    address: str
    priority: NotRequired[int]
    secure: NotRequired[str]
    status: str


class ShowCallHomeMailServerStatusResult(TypedDict):
    """Mail servers by index."""

    mail_servers: dict[MailServerIndex, Server]


@register(OS.CISCO_IOSXE, "show call-home mail-server status")
class ShowCallHomeMailServerStatusParser(
    BaseParser[
        ShowCallHomeMailServerStatusResult,
        "ShowCallHomeMailServerStatusResultWithNulls",
    ]
):
    """Parse show call-home mail-server status on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeMailServerStatusResult:
        """Read show call-home mail-server status output."""
        lines = Lines(output, "show call-home mail-server status")
        servers: dict[str, Server] = {}
        while lines.rows:
            row = lines.expect(
                r"Mail-server\[(\d+)\]:\s*Address:\s*(\S+)\s+"
                rf"Priority:\s*{NUMBER}\s+Secure:\s*(\S+)\s+\[([^\]]+)\]"
            )
            entry = Server(address=row[2], status=row[5])
            if row[3]:
                entry["priority"] = int(row[3])
            if has_value(row[4]):
                entry["secure"] = row[4]
            add(servers, row[1], entry, row[0])
        return {"mail_servers": servers}
