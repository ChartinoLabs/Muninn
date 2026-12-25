"""Configured ACLs on an IOS-XE GDOI key server."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import GdoiLines, GroupName, insert
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_acl import (
        ShowCryptoGdoiKsAclResultWithNulls,
    )


AclName = Annotated[str, SchemaDoc("Configured access list name.")]


class ConfiguredAcls(TypedDict):
    """Ordered access rules for each configured ACL."""

    configured_acls: dict[AclName, list[str]]


class ShowCryptoGdoiKsAclResult(TypedDict):
    """Configured access lists by GDOI group."""

    groups: dict[GroupName, ConfiguredAcls]


@register(OS.CISCO_IOSXE, "show crypto gdoi ks acl")
class ShowCryptoGdoiKsAclParser(
    BaseParser[ShowCryptoGdoiKsAclResult, "ShowCryptoGdoiKsAclResultWithNulls"]
):
    """Parse IOS-XE show crypto gdoi ks acl output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsAclResult:
        """Retain repeated rules and ACLs shared across groups."""
        lines = GdoiLines(output, cls.command)
        groups: dict[str, ConfiguredAcls] = {}
        while lines.next_line:
            header = lines.expect(r"Group Name\s*:\s*(\S+)")
            lines.expect("Configured ACL:")
            acls: dict[str, list[str]] = {}
            while row := lines.take(r"access-list\s+(\S+)\s+(\S+\s+\S+\s+\S+\s+.+)"):
                acls.setdefault(row[1], []).append(" ".join(row[2].split()))
            if not acls:
                raise ValueError(f"Missing configured ACL: {lines.next_line}")
            insert(groups, header[1], ConfiguredAcls(configured_acls=acls), header[0])
        if not groups:
            raise ValueError("No configured GDOI ACLs")
        return {"groups": groups}
