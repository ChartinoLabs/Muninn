"""Parse IOS-XE 'show utd engine standard statistics url' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_utd_engine_standard_statistics_url import (
        ShowUtdEngineStandardStatisticsUrlResultWithNulls,
    )


CounterName = Annotated[str, SchemaDoc("URL filter counter label.")]


class Readings(TypedDict, total=False):
    """Unlabeled columns, kept separate even when one reading is missing."""

    first_column: int
    second_column: int


class ShowUtdEngineStandardStatisticsUrlResult(TypedDict):
    """URLF counters in the order of the two unlabeled columns."""

    urlf_statistics: dict[CounterName, Readings]


@register(OS.CISCO_IOSXE, "show utd engine standard statistics url")
class ShowUtdEngineStandardStatisticsUrlParser(
    BaseParser[
        ShowUtdEngineStandardStatisticsUrlResult,
        "ShowUtdEngineStandardStatisticsUrlResultWithNulls",
    ]
):
    """Parser for 'show utd engine standard statistics url' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowUtdEngineStandardStatisticsUrlResult:
        """Keep the two readings in CLI order without assuming engine IDs."""
        lines = Lines(output, "show utd engine standard statistics url")
        lines.expect("UTM Preprocessor URLF Statistics")
        lines.expect("-+")
        counters: dict[str, Readings] = {}
        while lines.rows:
            row = lines.expect(rf"([^:]+):\s*{NUMBER}(?:\s+{NUMBER})?")
            readings = Readings()
            # The two columns start at offsets 40 and 42 in this report.
            if row[2] and row.start(2) >= 42 and row.end(2) == row.end():
                readings["second_column"] = int(row[2])
            elif row[2]:
                readings["first_column"] = int(row[2])
            if row[3]:
                readings["second_column"] = int(row[3])
            add(counters, row[1].rstrip(), readings, row[0])
        if not counters:
            raise ValueError("Missing URLF statistics")
        return {"urlf_statistics": counters}
