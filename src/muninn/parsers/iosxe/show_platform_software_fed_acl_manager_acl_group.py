"""Parse IOS-XE FED ACL group handles."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_acl import AsicNumber, Direction, detail_lines
from ._fed_acl_profiles import PacketFormat
from ._fields import add
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_manager_acl_group import (
        ShowFedAclManagerAclGroupResultWithNulls,
    )


GroupName = Annotated[str, SchemaDoc("ACL group name.")]


class ShowFedAclManagerAclGroupResult(TypedDict):
    """Group values by direction, ASIC, and packet format."""

    directions: dict[
        Direction, dict[AsicNumber, dict[PacketFormat, dict[GroupName, str]]]
    ]


def _groups(lines: Lines, heading: str) -> dict[str, str]:
    groups: dict[str, str] = {}
    seen: set[str] = set()
    while group := lines.take(rf"(\S+)\s*:\s*(?:(0x[\da-fA-F]+)|{PLACEHOLDER})"):
        if group[1] in seen:
            raise ValueError(f"Duplicate group: {group[0]}")
        seen.add(group[1])
        if group[2]:
            groups[group[1]] = group[2]
    if not seen:
        raise ValueError(f"Missing groups after {heading}: {lines.next_line}")
    return groups


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl "
    r"manager acl-group iif_id (?P<if_id_num>[^\s|]+)",
    doc_template="show platform software fed <mode> acl manager acl-group "
    "iif_id <if-id-num>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"manager acl-group interface "
    r"(?P<interface>[^\s|]+(?:\s+\d[^\s|]*)?)",
    doc_template="show platform software fed switch <switch> acl manager "
    "acl-group interface <interface>",
)
class ShowFedAclManagerAclGroupParser(
    BaseParser[
        ShowFedAclManagerAclGroupResult, "ShowFedAclManagerAclGroupResultWithNulls"
    ]
):
    """Parse FED ACL group handles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclManagerAclGroupResult:
        """Read FED ACL group handles."""
        lines = detail_lines(output, "Group Info")
        result = ShowFedAclManagerAclGroupResult(directions={})
        while lines.rows:
            row = lines.expect(r"Dir:\s*(\S+)\s+Asic:\s*(\d+)\s+PKT_FMT:\s*(\S+)")
            groups = _groups(lines, row[0])
            asics = result["directions"].setdefault(row[1], {})
            add(asics.setdefault(row[2], {}), row[3], groups, row[0])
        if not result["directions"]:
            raise ValueError("Missing ACL groups")
        return result
