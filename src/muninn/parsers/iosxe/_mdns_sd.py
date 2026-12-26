"""Read IOS-XE mDNS labeled fields and counters."""

import re
from typing import cast

from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._multicast import counter, unset


def labeled_fields(
    lines: list[str], labels: dict[str, str], integers: set[str]
) -> dict[str, str | int]:
    """Reserve every label, including those with blank or unavailable values."""
    fields: dict[str, str | int] = {}
    seen: set[str] = set()
    for line in lines:
        label, sep, raw = line.partition(":")
        key = labels.get(" ".join(label.split()))
        if not key or not sep or key in seen:
            raise ValueError(f"Invalid or duplicate mDNS field: {line}")
        seen.add(key)
        value = raw.strip()
        if key in integers:
            if (count := counter(value, line)) is not None:
                fields[key] = count
        elif not unset(value):
            fields[key] = value
    return fields


def counter_fields(lines: list[str], labels: dict[str, str]) -> dict[str, int]:
    """Read one labeled counter per line, including unavailable counts."""
    if not lines:
        raise ValueError("Missing mDNS counters")
    return cast(dict[str, int], labeled_fields(lines, labels, set(labels.values())))


def keyed_counts(lines: list[str], identifier: str) -> dict[str, int]:
    """Check for duplicate identifiers even when a count is unavailable."""
    pattern = re.compile(rf"({identifier})\s*:\s*(.+)")
    counts: dict[str, int | None] = {}
    for line in lines:
        row = pattern.fullmatch(line)
        if not row or unset(row[1].rsplit(" ", 1)[-1]):
            raise ValueError(f"Invalid mDNS counter: {line}")
        add(counts, row[1], counter(row[2], line), line)
    return {key: value for key, value in counts.items() if value is not None}
