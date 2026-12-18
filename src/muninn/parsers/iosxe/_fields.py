"""Extract labeled values from IOS-XE reports."""

import re
from typing import TypedDict


class CpuLoad(TypedDict):
    """CPU percentages from the load header."""

    five_seconds_percent: int
    five_seconds_interrupt_percent: int
    one_minute_percent: int
    five_minutes_percent: int


def cpu_load(value: str) -> CpuLoad | None:
    """Parse the four percentages following 'Load for'."""
    match = re.fullmatch(
        r"five secs:\s*(\d+)%/(\d+)%;\s*one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%",
        value,
    )
    if not match:
        return None
    return CpuLoad(
        five_seconds_percent=int(match[1]),
        five_seconds_interrupt_percent=int(match[2]),
        one_minute_percent=int(match[3]),
        five_minutes_percent=int(match[4]),
    )


def read_fields(
    lines: list[str], labels: dict[str, str], integers: set[str]
) -> dict[str, str | int]:
    """Read known labels once, preserving embedded colons."""
    fields: dict[str, str | int] = {}
    for line in lines:
        label, sep, value = line.partition(":")
        key = labels.get(" ".join(label.split()))
        if key is None:
            continue
        value = value.strip()
        if sep and not value:
            continue
        if not sep or key in fields:
            raise ValueError(f"Invalid or duplicate field: {line}")
        if value.lower() not in {"none", "n/a", "-"}:
            fields[key] = int(value) if key in integers else value
    return fields
