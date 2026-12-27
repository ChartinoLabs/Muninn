"""Parse IOS-XE FED ACL class group summaries."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fed_acl import YN, ClassGroupId
from ._fields import CELL, add, cli_lines, is_placeholder, sparse_row
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_info_summary import (
        ShowFedAclInfoSummaryResultWithNulls,
    )


class ClassGroup(TypedDict):
    """ACL attributes and direction flags."""

    acl_name: NotRequired[str]
    feature: NotRequired[str]
    num_aces: NotRequired[int]
    protocol: NotRequired[str]
    ingress: NotRequired[bool]
    egress: NotRequired[bool]


class ShowFedAclInfoSummaryResult(TypedDict):
    """ACL summary by class group ID."""

    class_groups: dict[ClassGroupId, ClassGroup]


def _aligned_summary(row: str, starts: list[int]) -> str:
    """Account for the two-space separator after an overflowing CGACL name."""
    name_start, name_end, following = starts[:3]
    if not row[name_start:name_end].strip():
        return row[:name_start] + "- " + row[name_end:]
    body = row[name_start:]
    name = re.match(r"\S+", body)
    offset = 0
    if name and name_start + name.end() >= following:
        offset = name_start + name.end() + 2 - name_end
    gaps = tuple(start + offset - name_start - 1 for start in starts[1:])
    return row[:name_start] + sparse_row(body, gaps)


def _summary_row(lines: Lines, header: str, pattern: str) -> re.Match[str]:
    """Align short rows before splitting the potentially multiword ACL name."""
    row = lines.rows.popleft()
    labels = ("ACL name", "Feature", "No of ACEs", "Protocol", "Ingress", "Egress")
    starts = [header.index(label) for label in labels if label in header]
    # A long name can push the following columns onto the next line.
    if (
        len(row) >= starts[1]
        and len(row.split()) == 2
        and len(lines.next_line.split()) == len(starts) - 1
    ):
        row += " " + lines.rows.popleft()
    aligned = _aligned_summary(row, starts)
    if match := re.fullmatch(pattern, aligned) or re.fullmatch(pattern, row):
        return match
    # A full name column may touch the feature or ACE count.
    split = starts[1]
    if match := re.fullmatch(pattern, row[:split] + " " + row[split:]):
        return match
    raise ValueError(f"Invalid ACL summary: {row}")


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl "
    r"info db feature (?P<feature_name>[^\s|]+) summary",
    doc_template="show platform software fed switch <switch> acl info db "
    "feature <feature-name> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl info db summary",
    doc_template="show platform software fed <mode> acl info db summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl info db summary",
    doc_template="show platform software fed switch <switch> acl info db summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl info summary",
    doc_template="show platform software fed <mode> acl info summary",
)
class ShowFedAclInfoSummaryParser(
    BaseParser[ShowFedAclInfoSummaryResult, "ShowFedAclInfoSummaryResultWithNulls"]
):
    """Parse FED ACL class group summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclInfoSummaryResult:
        """Read FED ACL class group summaries."""
        lines = Lines.from_rows(cli_lines(output))
        header = lines.expect(
            r"CG id\s+ACL name\s+(Feature\s+)?No of ACEs\s+Protocol\s+Ingress\s+Egress"
        )
        lines.expect("-+")
        feature = rf"(?P<feature>{CELL})\s+" if header[1] else ""
        # A lone placeholder with the other direction blank omits both flags.
        directions = rf"(?:{YN}\s+{YN}|{PLACEHOLDER})"
        groups: dict[str, ClassGroup] = {}
        while lines.rows:
            row = _summary_row(
                lines,
                header[0],
                rf"(-?\d+)\s+(\S.*?)\s+{feature}{NUMBER}\s+({CELL})\s+{directions}",
            )
            entry = ClassGroup()
            if not is_placeholder(row[2]):
                entry["acl_name"] = row[2]
            kind = row.groupdict().get("feature")
            count, protocol, ingress, egress = row.groups()[-4:]
            if kind and not is_placeholder(kind):
                entry["feature"] = kind
            if count:
                entry["num_aces"] = int(count)
            if not is_placeholder(protocol):
                entry["protocol"] = protocol
            if ingress:
                entry["ingress"] = ingress == "Y"
            if egress:
                entry["egress"] = egress == "Y"
            add(groups, row[1], entry, row[0])
        if not groups:
            raise ValueError("Missing ACL summary rows")
        return {"class_groups": groups}
