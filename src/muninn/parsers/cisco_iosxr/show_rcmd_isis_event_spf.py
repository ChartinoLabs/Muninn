"""Parse IOS-XR show rcmd isis <instance> event spf [<run>]."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import IsisInstance
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import TIME, Priority, SpfRun, heading, instances, legend

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_isis_event_spf import ResultWithNulls


class Programming(TypedDict, total=False):
    """Affected prefixes and programming times."""

    prefixes: int
    ip_ms: int
    mpls_ms: int


class Run(TypedDict):
    """SPF run and per-priority totals."""

    status: NotRequired[str]
    trigger_time: str
    duration_ms: NotRequired[int]
    type: str
    lsps: NotRequired[int]
    priorities: dict[Priority, Programming]


class Result(TypedDict):
    """SPF runs per IS-IS instance."""

    instances: dict[IsisInstance, dict[SpfRun, Run]]


_PRIORITIES = ("Critical", "High", "Medium", "Low")
_TIMES = rf"\s+{NUMBER}\s*/\s*{NUMBER}\s*/\s*{NUMBER}"
_RUN = rf"([~^#*]?)\s*(\d+)\s+({TIME})\s+{NUMBER}\s+(\S+)\s+{NUMBER}" + _TIMES * 4


def _run(row: re.Match[str]) -> Run:
    run = Run(
        trigger_time=row[3],
        type=row[5],
        priorities={},
        **numbers(duration_ms=row[4], lsps=row[6]),
    )
    if row[1]:
        run["status"] = row[1]
    for i, priority in enumerate(_PRIORITIES):
        start = 7 + i * 3
        values = numbers(
            prefixes=row[start], ip_ms=row[start + 1], mpls_ms=row[start + 2]
        )
        if values:
            run["priorities"][priority] = Programming(**values)
    return run


def _table(lines: Lines) -> dict[str, Run]:
    heading(lines, "SPF|Trigger Time|Dur|Type|LSPs|Critical|High|Medium|Low")
    runs: dict[str, Run] = {}
    while row := lines.take(_RUN):
        check_new(runs, row[2], row[0])
        runs[row[2]] = _run(row)
    if not runs:
        raise ValueError(lines.line or "Missing SPF runs")
    return runs


@register(
    OS.CISCO_IOSXR,
    r"show rcmd isis (?P<instance>[^\s|]+) event spf(?: (?P<run>\d+))?",
    doc_template="show rcmd isis <instance> event spf [<run>]",
)
class ShowRcmdIsisEventSpfParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd isis <instance> event spf [<run>]."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        legend(
            lines,
            "SPF",
            "Trigger Time",
            "Dur",
            "Type",
            "Critical/High/Medium/Low",
            "For each priority",
            "^",
        )
        names = instances(lines, r"Reporting SPF Events for ISIS Instance\s*:\s*(\S+)")
        return Result(instances={name: _table(lines) for name in names})
