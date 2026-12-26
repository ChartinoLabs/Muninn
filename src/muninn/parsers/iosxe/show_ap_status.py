"""Parse show ap status on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import ApName, aligned_row, fields, heading, table
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_status import ShowApStatusResultWithNulls


class ApStatus(TypedDict):
    """AP operating status."""

    status: NotRequired[str]
    mode: NotRequired[str]
    country: NotRequired[str]


class ShowApStatusResult(TypedDict):
    """Status by AP name."""

    aps: dict[ApName, ApStatus]


@register(OS.CISCO_IOSXE, "show ap status")
class ShowApStatusParser(BaseParser[ShowApStatusResult, "ShowApStatusResultWithNulls"]):
    """Parse show ap status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApStatusResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        columns = lines.next_line
        header = heading(lines, "AP Name Status Mode Country")
        aps: dict[str, ApStatus] = {}
        for line in table(lines, header):
            row = aligned_row(
                rf"(\S+)\s+(?P<status>{CELL})\s+(?P<mode>{CELL})\s+(?P<country>{CELL})",
                line,
                columns,
                "Status",
                "Mode",
                "Country",
            )
            add(aps, row[1], cast(ApStatus, fields(row)), line)
        return ShowApStatusResult(aps=aps)
