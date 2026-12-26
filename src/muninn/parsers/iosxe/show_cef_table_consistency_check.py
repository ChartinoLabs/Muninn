"""Parse IOS-XE show cef table consistency-check output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cef_table_consistency_check import (
        ShowCefTableConsistencyCheckResultWithNulls,
    )


CheckerName = Annotated[str, SchemaDoc("Consistency checker name.")]


class Checker(TypedDict):
    """Checker state, scan interval, and query counters."""

    state: str
    prefixes_checked: NotRequired[int]
    interval_seconds: NotRequired[int]
    queries_sent: NotRequired[int]
    queries_ignored: NotRequired[int]
    queries_checked: NotRequired[int]
    queries_iterated: NotRequired[int]


class Family(TypedDict):
    """Checks and inconsistency handling for one table."""

    checkers: dict[CheckerName, Checker]
    checksum_data_checking: NotRequired[str]
    inconsistency_error_messages: NotRequired[str]
    auto_repair: NotRequired[str]
    delay_seconds: NotRequired[int]
    holddown_seconds: NotRequired[int]
    auto_repair_runs: NotRequired[int]
    confirmed: NotRequired[int]
    recorded: NotRequired[int]
    record_limit: NotRequired[int]


class ShowCefTableConsistencyCheckResult(TypedDict):
    """Master control and consistency checks by address family."""

    master_control: str
    address_families: dict[AddressFamily, Family]


def _checkers(lines: Lines) -> dict[str, Checker]:
    checkers: dict[str, Checker] = {}
    while row := lines.take(
        r"(\S+):\s+(\S+)" rf"(?: \[{NUMBER} prefixes checked every {NUMBER}s\])?"
    ):
        checker = Checker(state=row[2])
        if row[3]:
            checker["prefixes_checked"] = int(row[3])
        if row[4]:
            checker["interval_seconds"] = int(row[4])
        add(checkers, row[1], checker, row[0])
        counts = lines.take(
            rf"{NUMBER}/{NUMBER}/{NUMBER}/{NUMBER}"
            r" queries sent/ignored/checked/iterated"
        )
        if counts is None:
            continue
        if counts[1]:
            checker["queries_sent"] = int(counts[1])
        if counts[2]:
            checker["queries_ignored"] = int(counts[2])
        if counts[3]:
            checker["queries_checked"] = int(counts[3])
        if counts[4]:
            checker["queries_iterated"] = int(counts[4])
    return checkers


def _family(lines: Lines) -> Family:
    lines.expect("Table consistency checker state:")
    family = Family(checkers=_checkers(lines))
    if value := lines.value(r"Checksum data checking (.+)"):
        family["checksum_data_checking"] = value
    if value := lines.value(r"Inconsistency error messages are (.+)"):
        family["inconsistency_error_messages"] = value
    if row := lines.take(
        r"Inconsistency auto-repair is (\S+)"
        rf"(?: \({NUMBER}s delay, {NUMBER}s holddown\))?"
    ):
        family["auto_repair"] = row[1]
        if row[2]:
            family["delay_seconds"] = int(row[2])
        if row[3]:
            family["holddown_seconds"] = int(row[3])
    if (runs := lines.number(r"Inconsistency auto-repair runs: (.+)")) is not None:
        family["auto_repair_runs"] = runs
    _statistics(lines, family)
    return family


def _statistics(lines: Lines, family: Family) -> None:
    if stats := lines.take(
        rf"Inconsistency statistics: {NUMBER} confirmed, {NUMBER}/{NUMBER} recorded"
    ):
        if stats[1]:
            family["confirmed"] = int(stats[1])
        if stats[2]:
            family["recorded"] = int(stats[2])
        if stats[3]:
            family["record_limit"] = int(stats[3])


@register(OS.CISCO_IOSXE, "show cef table consistency-check")
class ShowCefTableConsistencyCheckParser(
    BaseParser[
        ShowCefTableConsistencyCheckResult,
        "ShowCefTableConsistencyCheckResultWithNulls",
    ]
):
    """Parse show cef table consistency-check on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowCefTableConsistencyCheckResult:
        """Read show cef table consistency-check output."""
        lines = Lines(output, "show cef table consistency-check")
        master = lines.expect(r"Consistency checker master control: (.+)")
        result = ShowCefTableConsistencyCheckResult(
            master_control=master[1], address_families={}
        )
        while lines.rows:
            row = lines.expect(r"(\S+):")
            add(result["address_families"], row[1], _family(lines), row[0])
        return result
