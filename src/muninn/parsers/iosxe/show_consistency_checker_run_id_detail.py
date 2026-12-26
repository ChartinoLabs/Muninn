"""Parse show consistency-checker run-id <id> detail on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_consistency_checker_run_id_detail import (
        ShowConsistencyCheckerRunIdDetailResultWithNulls,
    )


class ShowConsistencyCheckerRunIdDetailResult(TypedDict):
    """Processes participating in the run."""

    processes: NotRequired[list[str]]
    switches: NotRequired[dict[SwitchNumber, list[str]]]


@register(
    OS.CISCO_IOSXE,
    r"show consistency-checker run-id (?P<id>\d+) detail",
    doc_template="show consistency-checker run-id <id> detail",
)
class ShowConsistencyCheckerRunIdDetailParser(
    BaseParser[
        ShowConsistencyCheckerRunIdDetailResult,
        "ShowConsistencyCheckerRunIdDetailResultWithNulls",
    ]
):
    """Parse show consistency-checker run-id <id> detail on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowConsistencyCheckerRunIdDetailResult:
        """Group the listed processes by switch when one is printed."""
        lines = Lines(output, r"show consistency-checker run-id \d+ detail")
        result = ShowConsistencyCheckerRunIdDetailResult()
        while lines.rows:
            row = lines.expect(r"(?:Switch: (\d+) )?Process: (\S+)")
            if row[1]:
                names = result.setdefault("switches", {}).setdefault(row[1], [])
            else:
                names = result.setdefault("processes", [])
            if row[2] in names:
                raise ValueError(f"Duplicate process: {row[0]}")
            names.append(row[2])
        return result
