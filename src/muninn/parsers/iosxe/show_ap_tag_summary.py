"""Parse show ap tag summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import (
    ApName,
    aligned_row,
    fields,
    heading,
    read_count,
    table,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_tag_summary import ShowApTagSummaryResultWithNulls


class ApTags(TypedDict):
    """Tags assigned to one AP."""

    ap_mac: NotRequired[str]
    site_tag_name: NotRequired[str]
    policy_tag_name: NotRequired[str]
    rf_tag_name: NotRequired[str]
    misconfigured: NotRequired[str]
    tag_source: NotRequired[str]


class ShowApTagSummaryResult(TypedDict):
    """Tag assignments by AP name."""

    number_of_aps: NotRequired[int]
    aps: dict[ApName, ApTags]


_ROW = (
    rf"(\S+)\s+(?P<ap_mac>{MAC_ADDRESS}|{MISSING})\s+"
    rf"(?P<site_tag_name>{CELL})\s+(?P<policy_tag_name>{CELL})\s+"
    rf"(?P<rf_tag_name>{CELL})\s+(?P<misconfigured>{CELL})\s+(?P<tag_source>.+)"
)


@register(OS.CISCO_IOSXE, "show ap tag summary")
class ShowApTagSummaryParser(
    BaseParser[ShowApTagSummaryResult, "ShowApTagSummaryResultWithNulls"]
):
    """Parse show ap tag summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApTagSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        count = read_count(lines, "Number of APs")
        columns = lines.next_line
        header = heading(
            lines,
            "AP Name AP Mac Site Tag Name Policy Tag Name RF Tag Name "
            "Misconfigured Tag Source",
        )
        aps: dict[str, ApTags] = {}
        for line in table(lines, header, count):
            row = aligned_row(
                _ROW,
                line,
                columns,
                "AP Mac",
                "Site Tag",
                "Policy Tag",
                "RF Tag",
                "Misconfigured",
                "Tag Source",
            )
            add(aps, row[1], cast(ApTags, fields(row)), line)
        result = ShowApTagSummaryResult(aps=aps)
        if count is not None:
            result["number_of_aps"] = count
        return result
