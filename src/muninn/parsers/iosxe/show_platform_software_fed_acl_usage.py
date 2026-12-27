"""Parse IOS-XE FED software VMR and ACL usage."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_acl import Direction, Feature
from ._fields import add, cli_lines
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_usage import (
        ShowFedAclUsageResultWithNulls,
    )


AclName = Annotated[str, SchemaDoc("ACL name.")]
AclType = Annotated[str, SchemaDoc("ACL type.")]


class Usage(TypedDict):
    """Reported entry count for one direction."""

    entries_used: NotRequired[int]


class ShowFedAclUsageResult(TypedDict):
    """VMR capacity and entries used per ACL, feature, type, and direction."""

    ace_software_vmr_max: NotRequired[int]
    ace_software_vmr_used: NotRequired[int]
    acls: dict[AclName, dict[Feature, dict[AclType, dict[Direction, Usage]]]]


def _usage_row(lines: Lines) -> re.Match[str]:
    header = lines.expect(r"Feature Type\s+ACL Type\s+Dir\s+Name\s+Entries Used")
    width = header[0].index("Entries Used")
    line = lines.expect(r".+")[0]
    if len(line) >= width and re.fullmatch(NUMBER, lines.next_line):
        line += " " + lines.rows.popleft()
    # Treat an aligned name ending before Entries Used as a blank count.
    if header[0].index("Name") < len(line) < width and not re.search(
        rf"\s{{2,}}{NUMBER}$", line
    ):
        line += " -"
    pattern = rf"(\S+)\s+(\S+)\s+(\S+)\s+(\S.*?)\s+{NUMBER}"
    if match := re.fullmatch(pattern, line) or re.fullmatch(
        pattern, line[:width] + " " + line[width:]
    ):
        return match
    raise ValueError(f"Invalid ACL usage: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl usage",
    doc_template="show platform software fed switch <switch> acl usage",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl usage",
    doc_template="show platform software fed <mode> acl usage",
)
class ShowFedAclUsageParser(
    BaseParser[ShowFedAclUsageResult, "ShowFedAclUsageResultWithNulls"]
):
    """Parse FED software VMR and ACL usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclUsageResult:
        """Read FED software VMR and ACL usage."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("#+")
        lines.expect(r"#+\s+#+")
        lines.expect(r"#+\s+Printing Usage Infos\s+#+")
        lines.expect(r"#+\s+#+")
        lines.expect("#+")
        totals = lines.expect(
            rf"#+\s+ACE Software VMR max:\s*{NUMBER}\s+used:\s*{NUMBER}"
        )
        lines.expect("#+")
        lines.expect("=+")
        result = ShowFedAclUsageResult(acls={})
        if totals[1]:
            result["ace_software_vmr_max"] = int(totals[1])
        if totals[2]:
            result["ace_software_vmr_used"] = int(totals[2])
        while lines.rows:
            row = _usage_row(lines)
            types = result["acls"].setdefault(row[4], {}).setdefault(row[1], {})
            usage = Usage()
            if row[5]:
                usage["entries_used"] = int(row[5])
            add(types.setdefault(row[2], {}), row[3], usage, row[0])
            lines.expect("=+")
        if not result["acls"]:
            raise ValueError("Missing ACL usage rows")
        return result
