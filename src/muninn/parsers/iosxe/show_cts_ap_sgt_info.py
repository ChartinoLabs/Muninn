"""Parse IOS-XE show cts ap sgt info <ap-name> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_ap_sgt_info import ShowCtsApSgtInfoResultWithNulls


SecurityGroupTag = Annotated[str, SchemaDoc("Numeric security group tag.")]


class Group(TypedDict):
    """AP policy and client count for a named tag."""

    name: str
    policy_pushed_to_ap: NotRequired[str]
    clients: NotRequired[int]


class ShowCtsApSgtInfoResult(TypedDict):
    """Security groups referenced by the AP."""

    number_of_sgts: NotRequired[int]
    sgts: dict[SecurityGroupTag, Group]


def _group(lines: Lines) -> tuple[str, Group]:
    row = lines.expect(r"(.+?)\((\d+)\)(.*)")
    group = Group(name=row[1])
    columns = row[3]
    if not columns and lines.rows and "(" not in lines.next_line:
        columns = lines.rows.popleft()
    values = re.fullmatch(rf"\s*({PLACEHOLDER}|\S+)(?:\s+{NUMBER})?", columns)
    if not columns:
        return row[2], group
    if not values:
        raise ValueError(f"Invalid SGT columns: {row[0]} {columns}")
    policy, count = values.groups()
    # A lone numeric value belongs to the client count, even with a blank policy.
    if policy.isdecimal() and count is None:
        count, policy = policy, ""
    if has_value(policy):
        group["policy_pushed_to_ap"] = policy
    if count:
        group["clients"] = int(count)
    return row[2], group


@register(
    OS.CISCO_IOSXE,
    r"show cts ap sgt info (?P<ap_name>[^\s|]+)",
    doc_template="show cts ap sgt info <ap-name>",
)
class ShowCtsApSgtInfoParser(
    BaseParser[ShowCtsApSgtInfoResult, "ShowCtsApSgtInfoResultWithNulls"]
):
    """Parse show cts ap sgt info <ap-name>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsApSgtInfoResult:
        """Read show cts ap sgt info <ap-name> output."""
        lines = Lines.cts(output, r"show cts ap sgt info \S+")
        count = lines.number(r"Number of SGTs referred by the AP\.+:\s*(.+)")
        lines.expect(r"SGT\s+PolicyPushedToAP\s+No\.of Clients")
        lines.expect("-+")
        groups: dict[str, Group] = {}
        while lines.rows:
            row = lines.next_line
            tag, group = _group(lines)
            add(groups, tag, group, row)
        if count and not groups:
            raise ValueError("Missing SGT rows")
        result = ShowCtsApSgtInfoResult(sgts=groups)
        if count is not None:
            result["number_of_sgts"] = count
        return result
