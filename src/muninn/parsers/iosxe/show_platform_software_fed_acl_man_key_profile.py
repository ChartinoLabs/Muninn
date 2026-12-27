"""Parse IOS-XE FED ACL key profiles."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_acl_profiles import PacketFormat, ProfileName, profile_lines, profile_rows
from ._fields import add
from ._security import NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_man_key_profile import (
        ShowFedAclManKeyProfileResultWithNulls,
    )


class Format(TypedDict):
    """Key profile identifiers, merge settings, and matching fields."""

    oids: list[str]
    hw_merge_idx: int
    hw_merge_group: int
    pkp_idx: int
    label: NotRequired[str]
    num_fields: NotRequired[int]
    fields: NotRequired[list[str]]


def _format(lines: Lines) -> Format:
    oids = lines.expect(r"OID:\s*\[\s*(\d+(?:\s+\d+)*)\s*\]")
    row = lines.expect(
        r"HW Merge Idx:\s*(\d+)\s+HW Merge Grp:\s*(\d+)\s+"
        r"PKP Idx:\s*(\d+)\s+Label:\s*(\S+)"
    )
    entry = Format(
        oids=oids[1].split(),
        hw_merge_idx=int(row[1]),
        hw_merge_group=int(row[2]),
        pkp_idx=int(row[3]),
    )
    if has_value(row[4]):
        entry["label"] = row[4]
    if fields := lines.take(
        rf"No of fields:\s*{NUMBER}\s+\[\s*(0x[\da-fA-F]+(?:\s+0x[\da-fA-F]+)*)\s*\]"
    ):
        if fields[1]:
            entry["num_fields"] = int(fields[1])
        entry["fields"] = fields[2].split()
    return entry


class Profile(TypedDict):
    """Profile index and any reported packet formats."""

    index: int
    formats: NotRequired[dict[PacketFormat, Format]]


class ShowFedAclManKeyProfileResult(TypedDict):
    """Named profiles in the reported direction."""

    direction: str
    profiles: dict[ProfileName, Profile]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"man key-profile ingress all",
    doc_template="show platform software fed switch <switch> acl man "
    "key-profile ingress all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"man key-profile egress all",
    doc_template="show platform software fed switch <switch> acl man "
    "key-profile egress all",
)
class ShowFedAclManKeyProfileParser(
    BaseParser[ShowFedAclManKeyProfileResult, "ShowFedAclManKeyProfileResultWithNulls"]
):
    """Parse FED ACL key profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclManKeyProfileResult:
        """Read FED ACL key profiles."""
        lines, direction = profile_lines(output, parallel=False)
        profiles: dict[str, Profile] = {}
        for row, formats in profile_rows(lines, direction, _format, parallel=False):
            profile = Profile(index=int(row[2]))
            if formats:
                profile["formats"] = formats
            add(profiles, row[1], profile, row[0])
        return {"direction": direction, "profiles": profiles}
