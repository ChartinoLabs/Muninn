"""Parse IOS-XE onboard uptime summaries and continuous reset logs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._routing import add
from ._security import NUMBER, Lines, has_value, report_rows, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_rp_uptime_detail import (
        ShowLoggingOnboardRpUptimeDetailResultWithNulls,
    )

Timestamp = Annotated[str, SchemaDoc("Reset date and time.")]


class Duration(TypedDict, total=False):
    """Uptime or downtime in the five displayed units."""

    years: int
    weeks: int
    days: int
    hours: int
    minutes: int


class Summary(TypedDict, total=False):
    """Chassis, reset, and lifetime information."""

    first_customer_power_on: str
    total_uptime: Duration
    total_downtime: Duration
    number_of_resets: int
    number_of_slot_changes: int
    current_reset_reason: str
    current_reset_timestamp: str
    current_slot: str
    chassis_type: str
    current_uptime: Duration


class Reset(TypedDict):
    """Reason for a reset and the corresponding uptime."""

    reset_reason: NotRequired[str]
    uptime: Duration


class ShowLoggingOnboardRpUptimeDetailResult(TypedDict):
    """Uptime summary and reset history."""

    summary: Summary
    continuous: NotRequired[dict[Timestamp, Reset]]


_RP = r"rp (?P<rp>active|standby|\d+) uptime detail"
_SWITCH = (
    r"show logging onboard switch (?P<switch_num>\d+) "
    r"rp (?P<rp>active|standby) uptime detail"
)
_COMMAND = "show logging onboard " + _RP
_UNITS = "years weeks days hours minutes"
_DURATION = r"\s+".join(rf"{NUMBER}\s+{unit}" for unit in _UNITS.split())
_RESET = r"(\d+/\d+/\d+ \d+:\d+:\d+)"
_COLUMNS = r"\s+".join([NUMBER] * 5)


def _duration(values: tuple[str, ...]) -> Duration:
    years, weeks, days, hours, minutes = values
    result: Duration = {}
    if years:
        result["years"] = int(years)
    if weeks:
        result["weeks"] = int(weeks)
    if days:
        result["days"] = int(days)
    if hours:
        result["hours"] = int(hours)
    if minutes:
        result["minutes"] = int(minutes)
    return result


def _summary(lines: Lines) -> Summary:
    result: Summary = {}
    if value := lines.value(r"First customer power on\s*:\s*(.+)"):
        result["first_customer_power_on"] = value
    if row := lines.take(r"Total uptime\s*:\s*" + _DURATION):
        result["total_uptime"] = _duration(row.groups())
    if row := lines.take(r"Total downtime\s*:\s*" + _DURATION):
        result["total_downtime"] = _duration(row.groups())
    if (count := lines.number(r"Number of resets\s*:\s*(.+)")) is not None:
        result["number_of_resets"] = count
    if (count := lines.number(r"Number of slot changes\s*:\s*(.+)")) is not None:
        result["number_of_slot_changes"] = count
    _current(lines, result)
    if not result:
        raise ValueError(f"Missing uptime summary at {lines.next_line}")
    return result


def _current(lines: Lines, summary: Summary) -> None:
    if value := lines.value(r"Current reset reason\s*:\s*(.+)"):
        summary["current_reset_reason"] = value
    if value := lines.value(r"Current reset timestamp\s*:\s*(.+)"):
        summary["current_reset_timestamp"] = value
    if value := lines.value(r"Current slot\s*:\s*(.+)"):
        summary["current_slot"] = value
    if value := lines.value(r"Chassis type\s*:\s*(.+)"):
        summary["chassis_type"] = value
    if row := lines.take(r"Current uptime\s*:\s*" + _DURATION):
        summary["current_uptime"] = _duration(row.groups())
        # The wrapped C9500X display repeats this exact line before the rule.
        if lines.next_line == row[0]:
            lines.rows.popleft()


def _columns(text: str) -> Duration:
    cells = table_fields(text, _UNITS)
    if not text.strip() or any(v and not re.fullmatch(NUMBER, v) for v in cells):
        raise ValueError(f"Invalid reset uptime: {text}")
    return _duration(tuple(v if has_value(v) else "" for v in cells))


def _reset(lines: Lines, row: re.Match[str], start: int) -> Reset:
    if not start:
        reason = row[2]
        uptime = _columns(lines.expect(r".+")[0])
    elif match := re.fullmatch(_RESET + r"(?:\s+(.+?))?\s+" + _COLUMNS, row[0]):
        # A long reason can extend past the start of the uptime columns.
        reason = (match[2] or "").strip()
        uptime = _duration(match.groups()[2:])
    else:
        reason = row[0][len(row[1]) : start].strip()
        if len(row[0]) <= start:
            raise ValueError(f"Missing reset uptime: {row[0]}")
        uptime = _columns(row[0][start:])
    event = Reset(uptime=uptime)
    if has_value(reason):
        event["reset_reason"] = reason
    return event


def _continuous(lines: Lines) -> dict[str, Reset]:
    lines.expect("UPTIME CONTINUOUS INFORMATION")
    lines.expect(SEPARATOR_DASH)
    header = lines.expect(r"Time Stamp\s+\|\s+Reset(?:\s+\|\s+(Uptime))?")
    wrapped = not header[1]
    second = r"MM/DD/YYYY HH:MM:SS\s+\|\s+Reason"
    columns = lines.expect(second if wrapped else second + r"\s+\|\s+" + _UNITS)
    lines.expect(SEPARATOR_DASH)
    if wrapped:
        lines.expect("Uptime")
        lines.expect(_UNITS)
        lines.expect(SEPARATOR_DASH)
    history: dict[str, Reset] = {}
    start = 0 if wrapped else columns[0].index("years")
    while row := lines.take(_RESET + r"(?:\s+(.+))?"):
        add(history, row[1], _reset(lines, row, start), row[0])
    lines.expect(SEPARATOR_DASH)
    if not history:
        raise ValueError("Missing reset history")
    return history


@register(
    OS.CISCO_IOSXE,
    _SWITCH,
    doc_template="show logging onboard switch <switch-num> rp <rp> uptime detail",
)
@register(
    OS.CISCO_IOSXE, _COMMAND, doc_template="show logging onboard rp <rp> uptime detail"
)
class ShowLoggingOnboardRpUptimeDetailParser(
    BaseParser[
        ShowLoggingOnboardRpUptimeDetailResult,
        "ShowLoggingOnboardRpUptimeDetailResultWithNulls",
    ]
):
    """Read RP uptime detail by role or slot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardRpUptimeDetailResult:
        """Read both single-line and wrapped reset records."""
        rows = report_rows(output, r"show logging onboard (?:switch \d+ )?" + _RP)
        lines = Lines.from_rows([line.rstrip() for line in rows])
        lines.expect(SEPARATOR_DASH)
        lines.expect("UPTIME SUMMARY INFORMATION")
        lines.expect(SEPARATOR_DASH)
        result = ShowLoggingOnboardRpUptimeDetailResult(summary=_summary(lines))
        lines.expect(SEPARATOR_DASH)
        if lines.take(SEPARATOR_DASH):
            result["continuous"] = _continuous(lines)
        lines.finish()
        return result
