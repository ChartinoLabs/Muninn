"""Parse IOS-XE show fqdn database statistics output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fqdn_database_statistics import (
        ShowFqdnDatabaseStatisticsResultWithNulls,
    )


class ShowFqdnDatabaseStatisticsResult(TypedDict):
    """Number of FQDNs in the database."""

    total_fqdns: int


@register(OS.CISCO_IOSXE, "show fqdn database statistics")
class ShowFqdnDatabaseStatisticsParser(
    BaseParser[
        ShowFqdnDatabaseStatisticsResult, "ShowFqdnDatabaseStatisticsResultWithNulls"
    ]
):
    """Parse show fqdn database statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFqdnDatabaseStatisticsResult:
        """Read the CLI output."""
        lines = Lines(output, "show fqdn database statistics")
        row = lines.expect(r"Total Number of fqdn:\s*(\d+)")
        lines.finish()
        return ShowFqdnDatabaseStatisticsResult(total_fqdns=int(row[1]))
