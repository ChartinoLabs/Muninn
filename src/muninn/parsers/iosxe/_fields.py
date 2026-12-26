"""Extract labeled values from IOS-XE reports."""

import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping
from typing import TypedDict, TypeVar

from muninn.parsers.iosxe._columns import is_unset

T = TypeVar("T")

# A counter placeholder can occupy two words in a whitespace-separated row.
CELL = r"(?:(?i:not set)\b|\S+)"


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


def named_blocks(
    lines: Iterable[str], heading: re.Pattern[str], *, keep_spacing: bool = False
) -> dict[str, list[str]]:
    """Group nonblank lines by the identifier in each heading."""
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if match := heading.fullmatch(line):
            name = match[1]
            if name in blocks:
                raise ValueError(f"Repeated heading: {line}")
            current = blocks[name] = []
        elif current is None:
            raise ValueError(f"Expected heading, got: {line}")
        else:
            current.append(raw if keep_spacing else line)
    if not blocks:
        raise ValueError("No entries found")
    return blocks


def is_placeholder(value: str) -> bool:
    """Recognize empty fields in IOS-XE reports."""
    return value.casefold() in {"", "none", "n/a", "-", "--", "not set", "unknown"}


def counter_value(value: str, line: str) -> int | None:
    """Parse a decimal counter or omit its placeholder, identifying invalid rows."""
    if is_placeholder(value):
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid counter: {line}")
    return int(value)


class ReportHeader(TypedDict, total=False):
    """Optional CPU load and time source printed before a report."""

    load: CpuLoad
    time_source: str


def report_header(lines: list[str]) -> ReportHeader:
    """Consume load and clock rows at the start of a report."""
    header = ReportHeader()
    if lines and lines[0].startswith("Load for "):
        row = lines.pop(0)
        load = cpu_load(row.removeprefix("Load for "))
        if not load:
            raise ValueError(f"Invalid CPU load: {row}")
        header["load"] = load
    if lines and lines[0].startswith("Time source is "):
        header["time_source"] = lines.pop(0).removeprefix("Time source is ")
    return header


def number_fields(row: re.Match[str], *keys: str) -> dict[str, int]:
    """Map NUMBER groups to fields, omitting placeholders without shifting columns."""
    return {
        key: int(value)
        for key, value in zip(keys, row.groups(), strict=True)
        if value is not None
    }


def read_fields(
    lines: list[str],
    labels: Mapping[str, str],
    integers: set[str],
    *,
    strict: bool = False,
    unique_labels: bool = False,
    units: dict[str, str] | None = None,
) -> dict[str, str | int]:
    """Read labeled values once, optionally validating all rows and stripping units."""
    fields: dict[str, str | int] = {}
    seen: set[str] = set()
    for line in lines:
        label, sep, value = line.partition(":")
        key = labels.get(" ".join(label.split()))
        if key is None:
            if strict and line.strip():
                raise ValueError(f"Unrecognized field: {line}")
            continue
        value = value.strip()
        if unique_labels and key in seen:
            raise ValueError(f"Duplicate field: {line}")
        seen.add(key)
        if sep and not value:
            continue
        if not sep or key in fields:
            raise ValueError(f"Invalid or duplicate field: {line}")
        if units and key in units:
            value = value.removesuffix(" " + units[key]).strip()
        if value.lower() in {"none", "n/a", "-"} or (strict and is_placeholder(value)):
            continue
        if key in integers and strict and not value.isdecimal():
            raise ValueError(f"Invalid counter: {line}")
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


def report_cells(line: str, starts: list[int]) -> list[str]:
    """Keep empty columns and allow a wide gap to end a shortened field."""
    values = [""] * len(starts)
    offset = end = column = 0
    for word in re.finditer(CELL, line):
        position = bisect_right(starts, word.start() - offset) - 1
        if word.start() - end > 1:
            position = max(position, column + 1)
        column = max(column, position)
        if column == len(starts) - 1:
            values[column] = line[word.start() :]
            break
        values[column] = (values[column] + " " + word[0]).strip()
        end = word.end()
        # A name or state that fills its field pushes later columns right.
        offset = max(offset, end + 1 - starts[column + 1])
    return values


def labeled_fields(
    lines: list[str],
    labels: Mapping[str, str],
    integers: set[str] | None = None,
    *,
    units: dict[str, str] | None = None,
) -> dict[str, object]:
    """Validate unique labels even when their values are blank or omitted."""
    seen: set[str] = set()
    rows = []
    for line in lines:
        label, sep, value = line.partition(":")
        key = labels.get(" ".join(label.split()))
        if not sep or not key or key in seen:
            raise ValueError(f"Unexpected or duplicate field: {line}")
        seen.add(key)
        value = value.strip()
        if is_placeholder(value) or value.casefold() in {"<none>", "not specified"}:
            continue
        if units and key in units and not value.endswith(" " + units[key]):
            raise ValueError(f"Invalid unit: {line}")
        rows.append(line)
    return dict(read_fields(rows, labels, integers or set(), strict=True, units=units))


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


def system_lines(output: str, *commands: str, aligned: bool = False) -> list[str]:
    """Remove a system command echo and final prompt, keeping table alignment."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    if lines and re.fullmatch(r"[\w.-]+[#>]", lines[-1].strip()):
        lines.pop()
    if lines:
        echo = re.sub(r"^[\w.-]+[#>]\s*", "", lines[0].strip())
        if echo.lower() in commands:
            lines.pop(0)
    return lines if aligned else [line.lstrip() for line in lines]


def sparse_row(line: str, gaps: tuple[int, ...]) -> str:
    """Mark blank cells before splitting a fixed-width system table on spaces.

    Each gap is a separator position in the captured layout. Compact rows and
    values overflowing a column must still go through the normal row parser.
    """
    if any(line[i : i + 1].strip() for i in gaps):
        return line
    cells = [
        line[start:end].strip()
        for start, end in zip((0, *gaps), (*gaps, len(line)), strict=True)
    ]
    if not cells[0] or not any(cells[1:]) or all(cells):
        return line
    if any(" " in cell for cell in cells[1:-1]):
        return line
    return " ".join(cell or "-" for cell in cells)


def reported(value: str | None) -> bool:
    """Check for a value in an optional column or labeled field."""
    return value is not None and not is_unset(value)


def labeled_field(
    entry: dict, line: str, labels: dict[str, str], numbers: set[str]
) -> None:
    """Read one field in a mixed section, checking for duplicates across lines."""
    label, _, value = line.partition(":")
    if not value.strip():
        raise ValueError(f"Invalid field: {line}")
    if label.strip() in labels and is_unset(value.strip()):
        return
    for name, parsed in read_fields([line], labels, numbers, strict=True).items():
        add(entry, name, parsed, line)
