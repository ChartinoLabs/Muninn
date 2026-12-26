"""Parse IOS-XE show ldap server connections output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ldap_server_connections import (
        ShowLdapServerConnectionsResultWithNulls,
    )


class ShowLdapServerConnectionsResult(TypedDict):
    """Reported number of active LDAP connections."""

    active_connections: int


@register(
    OS.CISCO_IOSXE,
    r"show ldap server (?P<name>[^\s|]+) connections",
    doc_template="show ldap server <name> connections",
)
class ShowLdapServerConnectionsParser(
    BaseParser[
        ShowLdapServerConnectionsResult, "ShowLdapServerConnectionsResultWithNulls"
    ]
):
    """Parse show ldap server connections on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLdapServerConnectionsResult:
        """Read the CLI output."""
        lines = Lines(output, r"show ldap server \S+ connections")
        row = lines.expect(r"No\. of active connections\s*:\s*(\d+)")
        lines.finish()
        return ShowLdapServerConnectionsResult(active_connections=int(row[1]))
