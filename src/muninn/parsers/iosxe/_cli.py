"""Read IOS-XE command output bounded by an optional echo and prompt."""

import re
from typing import TypedDict, cast

from muninn.parsers.iosxe._fields import is_placeholder
from muninn.parsers.iosxe._security import Lines

UNSET = {"-", "--", "n/a", "none", "unknown", "not set"}
PLACEHOLDER = "(?i:" + "|".join(sorted(UNSET)) + ")"
NUMBER = rf"(?:\d+|{PLACEHOLDER})"


def command_body(output: str, command: str) -> str:
    """Remove only the expected command at the start and a final prompt."""
    rows = output.strip().splitlines()
    if rows and re.fullmatch(r"[\w.-]+[#>]", rows[-1].strip()):
        rows.pop()
    if rows and re.fullmatch(
        rf"(?:[\w.-]+[#>]\s*)?{command}", " ".join(rows[0].split()), re.I
    ):
        rows.pop(0)
    body = "\n".join(rows).strip()
    if not body:
        raise ValueError("Missing command output")
    return body


class CpuLoad(TypedDict, total=False):
    """Reported CPU percentages, excluding unavailable readings."""

    five_seconds_percent: int
    five_seconds_interrupt_percent: int
    one_minute_percent: int
    five_minutes_percent: int


class TimedHeader(TypedDict, total=False):
    """Optional CPU readings, clock source and timestamp."""

    load: CpuLoad
    time_source: str
    time: str


_PERCENT = rf"(?:\d+%|{PLACEHOLDER}%?)"
_LOAD = re.compile(
    rf"Load for five secs:\s*(?P<five_seconds_percent>{_PERCENT})/"
    rf"(?P<five_seconds_interrupt_percent>{_PERCENT});\s*"
    rf"one minute:\s*(?P<one_minute_percent>{_PERCENT});\s*"
    rf"five minutes:\s*(?P<five_minutes_percent>{_PERCENT})"
)


def timed_header(lines: Lines) -> TimedHeader:
    """Consume a load and clock header, preserving individual readings."""
    header = TimedHeader()
    if lines.next_line.startswith("Load for "):
        row = lines.rows.popleft()
        if not (match := _LOAD.fullmatch(row)):
            raise ValueError(f"Invalid CPU load: {row}")
        load = {
            key: int(value[:-1])
            for key, value in match.groupdict().items()
            if value[:-1].isdecimal()
        }
        header["load"] = cast(CpuLoad, load)
    if clock := lines.take(r"Time source is (.*)"):
        source, _, time = clock[1].partition(", ")
        if not is_placeholder(source):
            header["time_source"] = source
        if not is_placeholder(time):
            header["time"] = time
    return header
