"""Group-member downloaded and local GDOI ACLs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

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
    default_bypass_policy: dict[InterfaceName, list[str]]


class GroupAclResult(TypedDict):
    """ACLs indexed by configured group name."""

    groups: dict[GroupName, GroupAcl]


def join_acl_rows(output: str) -> str:
    """Join rules wrapped after an interface name or between address columns."""
    return re.sub(
        rf"(?m)^([ \t]*(?:{INTERFACE_NAME}:|access-list\b[^\n]*?))"
        rf"[ \t]*\r?\n[ \t]*(?=(?:permit|deny|host|any|{IPV4_ADDRESS})\s)",
        r"\1 ",
        output,
    )


def acl_rule(text: str, row: str) -> str:
    """Keep rule order and require the action, protocol, source and destination."""
    words = text.split()
    if (
        len(words) < 4
        or words[0] not in {"permit", "deny"}
        or re.fullmatch(
            rf"(?:host \S+|{IPV4_ADDRESS} {IPV4_ADDRESS})(?: eq \S+)?",
            " ".join(words[2:]),
        )
    ):
        raise ValueError(f"Invalid GDOI ACL rule: {row}")
    return " ".join(words)


def _bypass(group: GroupAcl, rows: list[str]) -> None:
    """Keep the bypass rules in CLI order for each interface."""
    for row in rows:
        if match := re.fullmatch(rf"({INTERFACE_NAME}):\s*(.*)", row.strip()):
            interface = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            rules = group.setdefault("default_bypass_policy", {})
            rules.setdefault(interface, []).append(acl_rule(match[2], row))
        elif re.match(rf"(?:{INTERFACE_NAME}\s+)?(?:permit|deny)\b", row.strip()):
            raise ValueError(f"Missing GDOI bypass interface or delimiter: {row}")


def _section(group: GroupAcl, section: str) -> None:
    """Do not mix local and downloaded rules on the combined display."""
    header, *rows = section.splitlines()
    header = header.strip()
    if header == "ACL of default bypass policy for group-key management traffic:":
        _bypass(group, rows)
        return
    policy = "\n".join(
        acl_rule(rule[1], row)
        for row in rows
        if (rule := re.fullmatch(r"access-list\b\s*(.*)", row.strip()))
    )
    if server := re.fullmatch(r"ACL Downloaded From KS\s+(\S+):", header):
        if policy:
            servers = group.setdefault("downloaded", {})
            if server[1] in servers:
                raise ValueError("Duplicate server ACL in GDOI group")
            servers[server[1]] = {"policy": policy}
    elif header.startswith("ACL Downloaded From KS"):
        raise ValueError(f"Invalid GDOI ACL server: {header}")
    elif header == "ACL Configured Locally:" and policy:
        if "local_policy" in group:
            raise ValueError("Duplicate local ACL in GDOI group")
        group["local_policy"] = policy
    elif header.startswith("ACL of default GDOI bypass policy:"):
        group["default_bypass"] = not header.endswith("Disabled")


@register(OS.CISCO_IOSXE, "show crypto gdoi gm acl")
@register(OS.CISCO_IOSXE, "show crypto gdoi gm acl download")
@register(OS.CISCO_IOSXE, "show crypto gdoi gm acl local")
class ShowCryptoGdoiGmAclParser(BaseParser[GroupAclResult, "GroupAclResultWithNulls"]):
    """Parse the combined and filtered GM ACL displays."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> GroupAclResult:
        """Split at group and ACL headings before collecting ordered rules."""
        groups: dict[str, GroupAcl] = {}
        blocks = re.split(r"(?m)^[ \t]*Group Name\s*:\s*(\S+)", join_acl_rows(output))
        for name, body in zip(blocks[1::2], blocks[2::2], strict=True):
            group: GroupAcl = {}
            for section in re.split(
                r"(?m)^[ \t]*(?=ACL "
                r"(?:Downloaded From KS\b|Configured Locally:|of default ))",
                body,
            )[1:]:
                _section(group, section)
            if group:
                if name in groups:
                    raise ValueError("Duplicate GDOI group")
                groups[name] = group
        if not groups:
            raise ValueError("No group member ACLs")
        return {"groups": groups}
