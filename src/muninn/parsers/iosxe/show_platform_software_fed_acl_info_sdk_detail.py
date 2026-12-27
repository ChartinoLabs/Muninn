"""Parse IOS-XE FED ACL SDK class groups."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_acl import ClassGroupId, Direction, ObjectId, SdkAcl, detail_lines, sdk_acls
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_info_sdk_detail import (
        ShowFedAclInfoSdkDetailResultWithNulls,
    )


class ClassGroup(TypedDict):
    """Class group name, policy handle, and programmed ACLs."""

    name: str
    feature: str
    protocol: str
    policy_handle: str
    acls: dict[ObjectId, list[SdkAcl]]


class ShowFedAclInfoSdkDetailResult(TypedDict):
    """Programmed class groups by ID and direction."""

    class_groups: dict[ClassGroupId, dict[Direction, ClassGroup]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"info sdk feature (?P<feature_name>[^\s|]+) dir "
    r"(?P<dir>[^\s|]+) detail asic (?P<asic>[^\s|]+)",
    doc_template="show platform software fed switch <switch> acl info sdk "
    "feature <feature-name> dir <dir> detail asic <asic>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"info sdk feature (?P<feature_name>[^\s|]+) dir "
    r"(?P<dir>[^\s|]+) cgid (?P<cg_id>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl info sdk "
    "feature <feature-name> dir <dir> cgid <cg-id> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"info sdk feature (?P<feature_name>[^\s|]+) detail",
    doc_template="show platform software fed switch <switch> acl info sdk "
    "feature <feature-name> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl info sdk detail",
    doc_template="show platform software fed switch <switch> acl info sdk detail",
)
class ShowFedAclInfoSdkDetailParser(
    BaseParser[ShowFedAclInfoSdkDetailResult, "ShowFedAclInfoSdkDetailResultWithNulls"]
):
    """Parse FED ACL SDK class groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclInfoSdkDetailResult:
        """Read FED ACL SDK class groups."""
        lines = detail_lines(output, "info details")
        groups: dict[str, dict[str, ClassGroup]] = {}
        while lines.rows:
            name = lines.expect(r"Class Group Name:\s*(.+)")
            direction = lines.expect(r"Direction:\s*(\S+)")
            feature = lines.expect(r"Feature\s*:\s*(\S+)")
            protocol = lines.expect(r"Protocol\s*:\s*(\S+)")
            key = lines.expect(r"CG ID\s*:\s*(-?\d+)")
            handle = lines.expect(r"Pol Hdl\s*:\s*(\S+)")
            group = ClassGroup(
                name=name[1],
                feature=feature[1],
                protocol=protocol[1],
                policy_handle=handle[1],
                acls=sdk_acls(lines),
            )
            add(groups.setdefault(key[1], {}), direction[1], group, key[0])
        if not groups:
            raise ValueError("Missing SDK class groups")
        return {"class_groups": groups}
