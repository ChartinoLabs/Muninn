"""Parse IOS-XE FED ACL parallel key profiles."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_acl_profiles import PacketFormat, ProfileName, profile_lines, profile_rows
from ._fields import add
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_man_parallel_key_profile import (  # noqa: E501
        ShowFedAclManParallelKeyProfileResultWithNulls,
    )


Engine = Annotated[str, SchemaDoc("Printed E row identifier.")]
_TRUE_FALSE = rf"(?:(True|False)|{PLACEHOLDER})"


class Format(TypedDict):
    """Parallel profile references and key profile IDs for one packet format."""

    oids: list[str]
    ref_counts: list[int]
    entries: dict[Engine, list[str]]
    num_key_profiles: NotRequired[int]
    wide: NotRequired[bool]
    rtf: NotRequired[bool]
    stage: NotRequired[str]


def _format(lines: Lines) -> Format:
    oids = lines.expect(r"OID:\s*\[\s*(\d+(?:\s+\d+)*)\s*\]")
    refs = lines.expect(r"Ref cnt:\s*\[\s*(\d+(?:\s+\d+)*)\s*\]")
    entry = Format(
        oids=oids[1].split(), ref_counts=[int(x) for x in refs[1].split()], entries={}
    )
    while row := lines.take(r"(E\d+):\s*(\d+(?:,\s*\d+)*)"):
        add(entry["entries"], row[1], re.split(r",\s*", row[2]), row[0])
    if not entry["entries"]:
        raise ValueError(f"Expected parallel profile entries: {lines.next_line}")
    if summary := lines.take(
        rf"No of Key Prof:\s*{NUMBER}\s+Wide:\s*{_TRUE_FALSE}?\s+"
        rf"RTF:\s*{_TRUE_FALSE}?\s+Stage:\s*(\S+)"
    ):
        if summary[1]:
            entry["num_key_profiles"] = int(summary[1])
        if summary[2]:
            entry["wide"] = summary[2] == "True"
        if summary[3]:
            entry["rtf"] = summary[3] == "True"
        if has_value(summary[4]):
            entry["stage"] = summary[4]
    return entry


class Profile(TypedDict):
    """Profile index and any reported packet formats."""

    index: int
    formats: NotRequired[dict[PacketFormat, Format]]


class ShowFedAclManParallelKeyProfileResult(TypedDict):
    """Named profiles in the reported direction."""

    direction: str
    profiles: dict[ProfileName, Profile]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"man parallel-key-profile ingress all",
    doc_template="show platform software fed switch <switch> acl man "
    "parallel-key-profile ingress all",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"man parallel-key-profile egress all",
    doc_template="show platform software fed switch <switch> acl man "
    "parallel-key-profile egress all",
)
class ShowFedAclManParallelKeyProfileParser(
    BaseParser[
        ShowFedAclManParallelKeyProfileResult,
        "ShowFedAclManParallelKeyProfileResultWithNulls",
    ]
):
    """Parse FED ACL parallel key profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclManParallelKeyProfileResult:
        """Read FED ACL parallel key profiles."""
        lines, direction = profile_lines(output, parallel=True)
        profiles: dict[str, Profile] = {}
        for row, formats in profile_rows(lines, direction, _format, parallel=True):
            profile = Profile(index=int(row[2]))
            if formats:
                profile["formats"] = formats
            add(profiles, row[1], profile, row[0])
        return {"direction": direction, "profiles": profiles}
