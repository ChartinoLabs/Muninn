"""Group-member downloaded and local GDOI ACLs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_gm_acl import GroupAclResultWithNulls

KeyServerAddress = Annotated[
    str, SchemaDoc("IP address of the key server that supplied the ACL.")
]
GroupName = Annotated[str, SchemaDoc("GDOI group name.")]


class Download(TypedDict):
    """Preserve rule order, including repeated permits or denies."""

    policy: str


class GroupAcl(TypedDict, total=False):
    """Local policy and policy received from each key server."""

    downloaded: dict[KeyServerAddress, Download]
    local_policy: str
    default_bypass: bool


class GroupAclResult(TypedDict):
    """ACLs indexed by configured group name."""

    groups: dict[GroupName, GroupAcl]


def _section(group: GroupAcl, section: str) -> None:
    """Do not mix local and downloaded rules on the combined display."""
    header, *rows = section.splitlines()
    rules = [
        " ".join(row.strip().removeprefix("access-list ").split())
        for row in rows
        if row.strip().startswith("access-list ")
    ]
    policy = "\n".join(rules)
    if server := re.fullmatch(r"ACL Downloaded From KS (\S+):", header.strip()):
        if policy:
            servers = group.setdefault("downloaded", {})
            if server[1] in servers:
                raise ValueError("Duplicate server ACL in GDOI group")
            servers[server[1]] = {"policy": policy}
    elif header.strip() == "ACL Configured Locally:" and policy:
        if "local_policy" in group:
            raise ValueError("Duplicate local ACL in GDOI group")
        group["local_policy"] = policy
    elif header.strip().startswith("ACL of default GDOI bypass policy:"):
        group["default_bypass"] = not header.strip().endswith("Disabled")


@register(OS.CISCO_IOSXE, "show crypto gdoi gm acl download")
@register(OS.CISCO_IOSXE, "show crypto gdoi gm acl local")
class ShowCryptoGdoiGmAclParser(BaseParser[GroupAclResult, "GroupAclResultWithNulls"]):
    """Parse both filtered forms of the GM ACL display."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> GroupAclResult:
        """Split at group and ACL headings before collecting ordered rules."""
        groups: dict[str, GroupAcl] = {}
        blocks = re.split(r"(?m)^[ \t]*Group Name\s*:\s*(\S+)", output)
        for name, body in zip(blocks[1::2], blocks[2::2], strict=True):
            group: GroupAcl = {}
            for section in re.split(r"(?m)^[ \t]*(?=ACL )", body)[1:]:
                _section(group, section)
            if group:
                if name in groups:
                    raise ValueError("Duplicate GDOI group")
                groups[name] = group
        if not groups:
            raise ValueError("No group member ACLs")
        return {"groups": groups}
