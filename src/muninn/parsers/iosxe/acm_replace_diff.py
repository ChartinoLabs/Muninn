"""Parse acm replace <source> diff on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import report_rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.acm_replace_diff import AcmReplaceDiffResultWithNulls


class AcmReplaceDiffResult(TypedDict):
    """Configuration lines in the net difference."""

    net_diff: list[str]


@register(
    OS.CISCO_IOSXE,
    r"acm replace (?P<source>[^\s|]+) diff",
    doc_template="acm replace <source> diff",
)
class AcmReplaceDiffParser(
    BaseParser[AcmReplaceDiffResult, "AcmReplaceDiffResultWithNulls"]
):
    """Parse acm replace <source> diff on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> AcmReplaceDiffResult:
        """Preserve command order and indentation."""
        rows = report_rows(output, r"acm replace \S+ diff")
        header = rows.popleft().strip()
        if header == "Config diff empty. No Diff to Validate/Apply":
            if rows:
                raise ValueError(f"Unexpected line after empty diff: {rows[0]}")
            return {"net_diff": []}
        if header != "Configuration Net-Diff:" or not rows:
            raise ValueError(f"Expected configuration net difference: {header}")
        commands = []
        for line in rows:
            if commands and commands[-1].strip() == "end":
                raise ValueError(f"Unexpected line after configuration: {line}")
            commands.append(line.rstrip())
        return {"net_diff": commands}
