"""Extract labeled values from IOS-XE reports."""

import re
from collections.abc import Iterator
from typing import TypedDict, TypeVar

T = TypeVar("T")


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


def counter_fields(lines: list[str], labels: dict[str, str]) -> dict[str, int]:
    """Read labeled discovery counters, including comma-separated CDP fields."""
    counters: dict[str, int] = {}
    seen: set[str] = set()
    for line in lines:
        for item in line.rstrip(",").split(","):
            label, sep, value = item.partition(":")
            key = labels.get(label.strip())
            value = value.strip()
            if not key or not sep or not value or key in seen:
                raise ValueError(f"Unexpected or duplicate counter: {line}")
            seen.add(key)
            if value.lower() in {"-", "--", "n/a", "none", "not set", "unknown"}:
                continue
            if not value.isdecimal():
                raise ValueError(f"Invalid counter: {line}")
            counters[key] = int(value)
    if not seen:
        raise ValueError("Missing counters")
    return counters


def add(entries: dict[str, T], key: str, entry: T, line: str) -> None:
    """Reject duplicate identifiers."""
    if key in entries:
        raise ValueError(f"Duplicate entry: {line}")
    entries[key] = entry


def blocks(lines: list[str], pattern: str) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split a sequence of sections at their identifier lines."""
    header = None
    body: list[str] = []
    for line in lines:
        if match := re.fullmatch(pattern, line):
            if header is not None:
                yield header, body
            header, body = match, []
        elif header is None:
            raise ValueError(f"Missing section header before: {line}")
        else:
            body.append(line)
    if header is not None:
        yield header, body


def cli_lines(output: str, *, aligned: bool = False) -> list[str]:
    """Remove surrounding prompts and command echoes, keeping the data intact."""
    rows = [line.expandtabs().rstrip() for line in output.splitlines() if line.strip()]
    while rows and re.fullmatch(r"[\w.-]+[>#]", rows[-1].strip()):
        rows.pop()
    while rows and re.fullmatch(
        r"(?:[\w.-]+[>#]\s*)?show\s+.+"
        r"|\+\+\+ \S+: executing command 'show pagp internal' \+\+\+",
        rows[0].strip(),
        re.I,
    ):
        rows.pop(0)
    return rows if aligned else [line.lstrip() for line in rows]
