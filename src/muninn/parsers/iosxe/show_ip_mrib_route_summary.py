"""Parse IOS-XE show ip mrib route summary."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, read_fields, table_rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mrib_route_summary import (
        ShowIpMribRouteSummaryResultWithNulls,
    )


class ShowIpMribRouteSummaryResult(TypedDict, total=False):
    """MRIB route database counts."""

    star_group: int
    source_group: int
    route_interfaces: int


_FIELDS = (
    r"No\. of \(\*,G\) routes = (?P<star_group>.+)",
    r"No\. of \(S,G\) routes = (?P<source_group>.+)",
    r"No\. of Route x Interfaces \(RxI\) = (?P<route_interfaces>.+)",
)


def _summary_rows(lines: list[str]) -> list[str]:
    # The capture appends a test log repeating the (S,G) count after the CLI.
    rows = table_rows(lines, "MRIB Route-DB Summary")
    for index, line in enumerate(rows):
        if not re.fullmatch(
            r"\S+ MRIB route summary line:\s+No\. of \(S,G\) routes = \d+", line
        ):
            continue
        trailer = rows[index + 1 :]
        if not trailer or not re.fullmatch(
            r"MRIB \(S,G\) route count verified: actual=\d+, expected=\d+", trailer[0]
        ):
            raise ValueError(f"Invalid MRIB verification: {rows[index:]}")
        if len(trailer) > 1:
            raise ValueError(f"Unexpected row after MRIB verification: {trailer[1]}")
        return rows[:index]
    return rows


@register(OS.CISCO_IOSXE, "show ip mrib route summary")
class ShowIpMribRouteSummaryParser(
    BaseParser[ShowIpMribRouteSummaryResult, "ShowIpMribRouteSummaryResultWithNulls"]
):
    """Parse show ip mrib route summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMribRouteSummaryResult:
        """Read the route database counters."""
        fields: dict[str, object] = {}
        for line in _summary_rows(content_lines(output)):
            read_fields(
                fields,
                line,
                _FIELDS,
                {"star_group", "source_group", "route_interfaces"},
            )
        if not fields:
            raise ValueError("Missing MRIB route counts")
        return cast(ShowIpMribRouteSummaryResult, fields)
