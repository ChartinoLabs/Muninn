"""Parse show consistency-checker run-id <id> on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._crypto_stats import counters
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_consistency_checker_run_id import (
        ShowConsistencyCheckerRunIdResultWithNulls,
    )

Process = Annotated[str, SchemaDoc("Consistency checker process.")]
ObjectType = Annotated[str, SchemaDoc("Type of checked object.")]


class Check(TypedDict):
    """Object scan or consistency statistics."""

    start_time: str
    entries: NotRequired[int]
    exceptions: NotRequired[int]
    flags: NotRequired[list[str]]
    state: NotRequired[str]
    actual: NotRequired[int]
    inherited: NotRequired[int]
    missing: NotRequired[int]
    stale: NotRequired[int]
    hardware: NotRequired[int]
    others: NotRequired[int]


class ShowConsistencyCheckerRunIdResult(TypedDict):
    """Object checks per process and switch."""

    processes: NotRequired[dict[Process, dict[ObjectType, Check]]]
    switches: NotRequired[dict[SwitchNumber, dict[Process, dict[ObjectType, Check]]]]


_START = r"(\S+)\s+(\d+/\d+/\d+ \d+:\d+:\d+)\s+"


def _scans(lines: Lines) -> dict[str, Check]:
    # The flag legend can include extra rows describing miscellaneous flags.
    while lines.take(r"(?:(?:Misc )?Flags:\s+)?\w+\s+-\s+.+"):
        pass
    lines.expect(r"Object-Type\s+Start-time\s+Entries\s+Exceptions\s+Flags")
    scans: dict[str, Check] = {}
    while row := lines.take(_START + rf"{NUMBER}\s+{NUMBER}(?:\s+(.+))?"):
        check = Check(start_time=row[2])
        cast(dict, check).update(counters(("entries", "exceptions"), row.groups()[2:4]))
        if row[5] and is_reported(row[5]):
            check["flags"] = row[5].split()
        add(scans, row[1], check, row[0])
    return scans


def _statistics(lines: Lines) -> dict[str, Check]:
    lines.expect(
        r"\*Statistics\(A/I/M/S/(?:HW/)?Oth\): "
        r"Actual/Inherited/Missing/Stale/(?:Hardware/)?Others"
    )
    header = lines.expect(
        r"Object-Type\s+Start-time\s+State\s+A/\s*I/\s*M/\s*S/\s*(HW/)?Oth"
    )
    stats: dict[str, Check] = {}
    keys = ("actual", "inherited", "missing", "stale")
    if header[1]:
        keys += ("hardware",)
    keys += ("others",)
    values = r"/\s*".join([NUMBER] * len(keys))
    while row := lines.take(_START + r"(.+?)\s+" + values):
        check = Check(start_time=row[2])
        if is_reported(row[3]):
            check["state"] = row[3]
        cast(dict, check).update(counters(keys, row.groups()[3:]))
        add(stats, row[1], check, row[0])
    return stats


@register(
    OS.CISCO_IOSXE,
    r"show consistency-checker run-id (?P<id>\d+)",
    doc_template="show consistency-checker run-id <id>",
)
class ShowConsistencyCheckerRunIdParser(
    BaseParser[
        ShowConsistencyCheckerRunIdResult, "ShowConsistencyCheckerRunIdResultWithNulls"
    ]
):
    """Parse show consistency-checker run-id <id> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowConsistencyCheckerRunIdResult:
        """Keep each process and object table in its printed switch scope."""
        lines = Lines(output, r"show consistency-checker run-id \d+")
        result = ShowConsistencyCheckerRunIdResult()
        while lines.rows:
            header = lines.expect(r"(?:Switch: (\d+) )?Process: (\S+)")
            if header[1]:
                processes = result.setdefault("switches", {}).setdefault(header[1], {})
            else:
                processes = result.setdefault("processes", {})
            objects = (
                _statistics(lines)
                if lines.next_line.startswith("*Statistics")
                else _scans(lines)
            )
            if not objects:
                raise ValueError(f"Missing checks for {header[0]}: {lines.next_line}")
            add(processes, header[2], objects, header[0])
        return result
