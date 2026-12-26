"""Parse IOS-XE show cts rbacl output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cts_rbacl import AclName, Rbacl, read_acl
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_rbacl import ShowCtsRbaclResultWithNulls


class ShowCtsRbaclResult(TypedDict):
    """Supported IP versions and named role-based ACLs."""

    rbacl_ip_version_supported: str
    rbacls: dict[AclName, Rbacl]


@register(OS.CISCO_IOSXE, "show cts rbacl")
class ShowCtsRbaclParser(BaseParser[ShowCtsRbaclResult, "ShowCtsRbaclResultWithNulls"]):
    """Parse show cts rbacl."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsRbaclResult:
        """Read show cts rbacl output."""
        lines = Lines.cts(output, "show cts rbacl")
        lines.expect("CTS RBACL Policy")
        lines.expect("=+")
        versions = lines.expect(r"RBACL IP Version Supported:\s*(.+)")
        acls: dict[str, Rbacl] = {}
        while lines.rows:
            row = lines.next_line
            name, acl = read_acl(lines)
            add(acls, name, acl, row)
        if not acls:
            raise ValueError("Missing RBACL policy entries")
        return {"rbacl_ip_version_supported": versions[1], "rbacls": acls}
