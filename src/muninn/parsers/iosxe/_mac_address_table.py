"""Shared IOS-XE MAC address-table values."""

import re

from muninn.parsers.iosxe._columns import is_placeholder

_TOTAL_SPACE_RE = re.compile(
    r"Total\s+Mac\s+Address\s+Space\s+Available\s*:\s*(?P<count>.*)",
    re.IGNORECASE,
)


def unset(value: str) -> bool:
    """Recognize an absent MAC table value."""
    return is_placeholder(value) or value.casefold() in {"not set", "unknown"}


def number(value: str, line: str) -> int | None:
    """Read an optional numeric column without losing zero or the offending row."""
    if unset(value):
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid MAC address-table value: {line}")
    return int(value)


def count_lines(output: str) -> tuple[list[str], int | None]:
    """Separate the optional available address space from the count rows."""
    lines: list[str] = []
    space = None
    seen_space = False
    for raw in output.splitlines():
        line = raw.strip()
        if match := _TOTAL_SPACE_RE.fullmatch(line):
            if seen_space:
                raise ValueError(f"Duplicate MAC address space: {line}")
            seen_space = True
            space = number(match["count"], line)
        elif line:
            lines.append(line)
    return lines, space


def counts(lines: list[str], labels: dict[str, str]) -> dict[str, int]:
    """Read each printed counter once, omitting placeholders."""
    entry: dict[str, int] = {}
    seen: set[str] = set()
    for line in lines:
        label, sep, value = line.partition(":")
        key = labels.get(" ".join(label.split()))
        if not sep or not key:
            raise ValueError(f"Invalid MAC address count: {line}")
        if key in seen:
            raise ValueError(f"Duplicate MAC address count: {line}")
        seen.add(key)
        if (count := number(value.strip(), line)) is not None:
            entry[key] = count
    return entry
