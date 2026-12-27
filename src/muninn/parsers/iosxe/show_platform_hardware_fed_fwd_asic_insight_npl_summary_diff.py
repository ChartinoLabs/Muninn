"""Parse IOS-XE FED Insight NPL summary differences."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, insight_lines
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._isis import aligned_row
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_npl_summary_diff import (  # noqa: E501
        ShowFedInsightNplSummaryDiffResultWithNulls,
    )

TableName = Annotated[str, SchemaDoc("NPL table name.")]


class Comparison(TypedDict):
    """Subtable lengths and counts in each summary."""

    length_subtables_f1: NotRequired[list[int]]
    length_subtables_f2: NotRequired[list[int]]
    nb_subtables_f1: NotRequired[int]
    nb_subtables_f2: NotRequired[int]


class ShowFedInsightNplSummaryDiffResult(TypedDict):
    """NPL summary differences."""

    file_1: str
    file_2: str
    tables: dict[TableName, Comparison]


_LENGTHS = rf"(?:\(\d+(?:,\s*\d+)*,?\)|{PLACEHOLDER})"

_COMPARISON = re.compile(rf"(\S+)\s+({_LENGTHS})\s+({_LENGTHS})\s+{NUMBER}\s+{NUMBER}")


def _comparison(lines: Lines, starts: list[int]) -> re.Match[str]:
    line = lines.rows.popleft()
    if len(line) >= starts[1] and " " not in line and lines.next_line.startswith("("):
        line += " " + lines.rows.popleft()
    match = _COMPARISON.fullmatch(line)
    if not match and len(line) > starts[1] and " " in line:
        match = _COMPARISON.fullmatch(aligned_row(line, _COMPARISON, starts))
    if not match or is_placeholder(match[1]):
        raise ValueError(f"Invalid NPL comparison: {line}")
    return match


def _lengths(value: str) -> list[int]:
    return [int(n) for n in value[1:-1].rstrip(",").split(",")]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npl_summary_diff\((?P<files_compare>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "npl_summary_diff(<files-compare>)",
)
class ShowFedInsightNplSummaryDiffParser(
    BaseParser[
        ShowFedInsightNplSummaryDiffResult,
        "ShowFedInsightNplSummaryDiffResultWithNulls",
    ]
):
    """Parse FED Insight NPL summary differences."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightNplSummaryDiffResult:
        """Read NPL summary differences."""
        lines = insight_lines(output)
        title = lines.expect(r"Comparing summary (\S+) and (\S+) \.\.\.")
        header = lines.expect(
            r"table_name\s+length_subtables_f1\s+length_subtables_f2\s+"
            r"nb_subtables_f1\s+nb_subtables_f2"
        )
        starts = [m.start() for m in re.finditer(r"\S+", header[0])]
        result = ShowFedInsightNplSummaryDiffResult(
            file_1=title[1], file_2=title[2], tables={}
        )
        while lines.rows:
            match = _comparison(lines, starts)
            comparison = Comparison()
            if not is_placeholder(match[2]):
                comparison["length_subtables_f1"] = _lengths(match[2])
            if not is_placeholder(match[3]):
                comparison["length_subtables_f2"] = _lengths(match[3])
            if match[4]:
                comparison["nb_subtables_f1"] = int(match[4])
            if match[5]:
                comparison["nb_subtables_f2"] = int(match[5])
            add(result["tables"], match[1], comparison, match[0])
        if not result["tables"]:
            raise ValueError("Missing NPL table comparisons")
        return result
