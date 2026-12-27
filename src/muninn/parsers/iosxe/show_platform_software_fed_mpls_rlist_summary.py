"""Parse IOS-XE FED MPLS RLIST and RENTRY statistics."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fed_access import fed_lines
from ._fed_ifm import entry
from ._fields import counter_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_mpls_rlist_summary import (
        ShowFedMplsRlistSummaryResultWithNulls,
    )


class Counts(TypedDict, total=False):
    """Paired counts in RLIST and RENTRY order."""

    rlist: int
    rentry: int


class Lspvif(TypedDict, total=False):
    """LSPVIF adjacency and label information counters."""

    current_adjacencies: int
    max_adjacencies: int
    current_adj_label_info: int
    max_adj_label_info: int
    total_retry_adj_label_info: int


class ShowFedMplsRlistSummaryResult(TypedDict):
    """RLIST, RENTRY, and LSPVIF counts."""

    current_count: Counts
    maximum_reached: Counts
    total_retry_count: Counts
    lspvif: NotRequired[Lspvif]


_LABELS = {
    "Current Lspvif Adjacency's Count": "current_adjacencies",
    "Max reached Lspvif Adjacency's": "max_adjacencies",
    "Current Lspvif Adj label info Count": "current_adj_label_info",
    "Max reached Lspvif Adj label info": "max_adj_label_info",
    "Total Retry Lspvif Adj label info Count": "total_retry_adj_label_info",
}


def _counts(lines: Lines, label: str) -> Counts:
    row = lines.expect(rf"{label} \(RLIST/RENTRY\)\s*:\s*({NUMBER})\s*/\s*({NUMBER})")
    return entry(Counts, "rlist rentry", list(row.groups()), row[0])


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) mpls rlist summary",
    doc_template="show platform software fed switch <switch> mpls rlist summary",
)
class ShowFedMplsRlistSummaryParser(
    BaseParser[ShowFedMplsRlistSummaryResult, "ShowFedMplsRlistSummaryResultWithNulls"]
):
    """Parse FED MPLS RLIST and RENTRY statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedMplsRlistSummaryResult:
        """Read MPLS RLIST and RENTRY statistics."""
        lines = fed_lines(output)
        result = ShowFedMplsRlistSummaryResult(
            current_count=_counts(lines, "Current Count"),
            maximum_reached=_counts(lines, "Maximum Reached"),
            total_retry_count=_counts(lines, "Total Retry Count"),
        )
        if lines.rows:
            result["lspvif"] = cast(Lspvif, counter_fields(list(lines.rows), _LABELS))
        return result
