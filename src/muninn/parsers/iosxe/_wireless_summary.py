"""Read IOS-XE wireless profile and tag name tables."""

import re
from collections import deque
from typing import NotRequired, TypedDict

from muninn.patterns import SEPARATOR_DASH_RE

from ._fields import add, counter_value, is_placeholder, system_lines


class WirelessSummaryEntry(TypedDict):
    """Description of a named profile or tag."""

    description: NotRequired[str]


def wireless_summary(
    output: str, command: str, title: str
) -> tuple[int | None, dict[str, WirelessSummaryEntry]]:
    """Read the printed count and the name and description columns."""
    lines = deque(system_lines(output, command, aligned=True))
    count = None
    if lines and (
        match := re.fullmatch(rf"Number of {title}s:\s*(.*)", lines[0].strip())
    ):
        count = counter_value(match[1], lines.popleft())
    header = lines.popleft() if lines else ""
    columns = re.fullmatch(rf"\s*{title} Name\s+(Description)", header)
    if not columns:
        raise ValueError(f"Invalid {title} header: {header}")
    divider = lines.popleft() if lines else ""
    if not SEPARATOR_DASH_RE.fullmatch(divider.strip()):
        raise ValueError(f"Invalid {title} divider: {divider}")

    entries = _entries(lines, columns.start(1), title, count)
    if not entries and count != 0:
        raise ValueError(f"Missing {title} rows")
    return count, entries


def _entries(
    lines: deque[str], start: int, title: str, count: int | None
) -> dict[str, WirelessSummaryEntry]:
    entries: dict[str, WirelessSummaryEntry] = {}
    while lines:
        line = lines.popleft()
        name, description = line[:start].strip(), line[start:].strip()
        # A full name can push the description onto the next aligned line.
        if (
            len(line) >= start
            and re.fullmatch(r"\s*\S+", line)
            and lines
            and not lines[0][:start].strip()
        ):
            name, description = line.strip(), lines.popleft().strip()
        if (
            is_placeholder(name)
            or not re.fullmatch(r"\S+", name)
            or len(entries) == count
        ):
            raise ValueError(f"Invalid {title} row: {line}")
        entry = WirelessSummaryEntry()
        if not is_placeholder(description):
            entry["description"] = description
        add(entries, name, entry, line)
    return entries
