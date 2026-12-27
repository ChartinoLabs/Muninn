"""Parse IOS-XE FNF monitor rules."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, column_row, report, table, values
from ._fields import CELL, add
from ._security import PLACEHOLDER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_monitor_rules import (
        ShowPlatformSoftwareFedFnfMonitorRulesResultWithNulls,
    )

RuleId = Annotated[str, SchemaDoc("Printed rule number.")]


class VectorRule(TypedDict, total=False):
    """Vector and value masks."""

    match_any: str
    vector_map: str
    value_map: str


class RuleMap(TypedDict, total=False):
    """Rule enable and mask."""

    enable: str
    match_any: str
    rule_map: str


class ShowPlatformSoftwareFedFnfMonitorRulesResult(TypedDict):
    """Match vectors and rule maps."""

    vectors: dict[RuleId, VectorRule]
    rules: dict[RuleId, RuleMap]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf monitor-rules asic 0",
    doc_template=(
        "show platform software fed switch <switch> fnf monitor-rules asic 0"
    ),
)
class ShowPlatformSoftwareFedFnfMonitorRulesParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfMonitorRulesResult,
        "ShowPlatformSoftwareFedFnfMonitorRulesResultWithNulls",
    ]
):
    """Parse FNF monitor rules."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfMonitorRulesResult:
        """Read FNF monitor rules."""
        lines = report(output)
        lines.expect(r"#\s+MatchAny\s+Vector Map\s+Value Map")
        result = ShowPlatformSoftwareFedFnfMonitorRulesResult(vectors={}, rules={})
        while lines.rows and not lines.next_line.startswith("#"):
            row = column_row(
                lines,
                rf"(\d+)\s+(?P<match_any>{CELL})\s+(?P<vector_map>{HEX}|{PLACEHOLDER})"
                rf"\s+(?P<value_map>{HEX}|{PLACEHOLDER})",
                (3, 14, 27),
            )
            add(result["vectors"], row[1], cast(VectorRule, values(row)), row[0])
        lines.expect(r"#\s+Enable\s+MatchAny\s+Rule Map")
        for row in table(
            lines,
            rf"(\d+)\s+(?P<enable>{CELL})\s+(?P<match_any>{CELL})"
            rf"\s+(?P<rule_map>{HEX}|{PLACEHOLDER})",
            starts=(6, 14, 20),
        ):
            add(result["rules"], row[1], cast(RuleMap, values(row)), row[0])
        if not result["vectors"]:
            raise ValueError("Missing vector rules")
        return result
