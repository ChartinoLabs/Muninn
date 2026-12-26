"""Parse IOS-XE onboard uptime summaries and reset histories."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import add, named_blocks, read_fields
from muninn.parsers.iosxe._logging_onboard import Timestamp, report_lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_uptime import (
        ShowLoggingOnboardUptimeResultWithNulls,
    )


class Duration(TypedDict, total=False):
    """Elapsed time in the units printed by the CLI."""

    years: int
    weeks: int
    days: int
    hours: int
    minutes: int


class UptimeSummary(TypedDict, total=False):
    """Power, reset, slot, and chassis information."""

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


class ResetEntry(TypedDict):
    """Reset reason and preceding uptime."""

    reset_reason: NotRequired[str]
    uptime: Duration


class ShowLoggingOnboardUptimeResult(TypedDict):
    """Uptime summary and optional reset history."""

    summary: UptimeSummary
    continuous: NotRequired[dict[Timestamp, ResetEntry]]


_LABELS = {
    "First customer power on": "first_customer_power_on",
    "Total uptime": "total_uptime",
    "Total downtime": "total_downtime",
    "Number of resets": "number_of_resets",
    "Number of slot changes": "number_of_slot_changes",
    "Current reset reason": "current_reset_reason",
    "Current reset timestamp": "current_reset_timestamp",
    "Current slot": "current_slot",
    "Chassis type": "chassis_type",
    "Current uptime": "current_uptime",
}
_UNITS = "years weeks days hours minutes"
_DURATION = re.compile(r"\s+".join(rf"({NUMBER})\s+{unit}" for unit in _UNITS.split()))
_RESET = re.compile(
    r"(\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})(?:[ \t]+(\S.*?))?\s+"
    + r"[ \t]+".join([rf"({NUMBER})"] * 5)
)


def _duration(values: tuple[str, ...]) -> Duration:
    return cast(
        Duration,
        {
            unit: int(value)
            for unit, value in zip(_UNITS.split(), values, strict=True)
            if not is_unset(value)
        },
    )


def _summary(lines: list[str]) -> UptimeSummary:
    fields: dict[str, object] = dict(
        read_fields(
            lines, _LABELS, {"number_of_resets", "number_of_slot_changes"}, strict=True
        )
    )
    for key in ("total_uptime", "total_downtime", "current_uptime"):
        if key in fields:
            match = _DURATION.fullmatch(str(fields[key]))
            if not match:
                raise ValueError(f"Invalid {key} duration: {fields[key]}")
            fields[key] = _duration(match.groups())
    if not fields:
        raise ValueError("Missing uptime summary")
    return cast(UptimeSummary, fields)


def _history(lines: list[str]) -> dict[str, ResetEntry]:
    header = "Time Stamp | Reset"
    subheader = "MM/DD/YYYY HH:MM:SS | Reason"
    wrapped = [header, subheader, "Uptime", _UNITS]
    inline = [header + " | Uptime", subheader + " | " + _UNITS]
    headings = [" ".join(line.split()) for line in lines[:4]]
    if headings == wrapped:
        rows = iter(lines[4:])
        # Keep the line break so the reason cannot consume a malformed
        # duration column on the following line.
        records = (f"{line}\n{next(rows, '')}" for line in rows)
    elif headings[:2] == inline:
        records = iter(lines[2:])
    else:
        raise ValueError(f"Invalid uptime headings: {lines[:4]}")
    history: dict[str, ResetEntry] = {}
    for line in records:
        row = _RESET.fullmatch(line)
        if not row:
            raise ValueError(f"Invalid reset history: {line}")
        entry = ResetEntry(uptime=_duration(row.groups()[2:]))
        if row[2] and not is_unset(row[2]):
            entry["reset_reason"] = row[2]
        add(history, row[1], entry, line)
    if not history:
        raise ValueError("Missing reset history")
    return history


@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) uptime(?: detail)?",
    doc_template="show logging onboard switch <switch> uptime [detail]",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) rp (?P<mode>\S+) uptime",
    doc_template="show logging onboard switch <switch> rp <mode> uptime",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard rp (?P<mode>\S+) uptime",
    doc_template="show logging onboard rp <mode> uptime",
)
class ShowLoggingOnboardUptimeParser(
    BaseParser[
        ShowLoggingOnboardUptimeResult, "ShowLoggingOnboardUptimeResultWithNulls"
    ]
):
    """Read switch and route processor uptime logs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardUptimeResult:
        """Read the summary and any continuous information."""
        blocks = named_blocks(
            report_lines(output), re.compile(r"UPTIME (SUMMARY|CONTINUOUS) INFORMATION")
        )
        result = ShowLoggingOnboardUptimeResult(
            summary=_summary(blocks.get("SUMMARY", []))
        )
        if "CONTINUOUS" in blocks:
            result["continuous"] = _history(blocks["CONTINUOUS"])
        return result
