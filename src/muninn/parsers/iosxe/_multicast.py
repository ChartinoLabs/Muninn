"""Shared IOS-XE multicast value handling."""

import re
from collections.abc import Iterator


def missing(value: str) -> bool:
    """Identify CLI placeholders without treating zero or stopped timers as unset."""
    return value.casefold() in {"", "-", "---", "?", "na", "n/a", "none", "not set"}


def unfold_flags(output: str, *, heading: str, column: str) -> list[str]:
    """Join wrapped flag lists aligned under their table column."""
    lines: list[str] = []
    offset = None
    for raw in output.expandtabs().splitlines():
        line = " ".join(raw.split())
        if not line:
            continue
        if line.startswith(heading) and column in raw:
            offset = raw.index(column)
        elif line.startswith("Interface:"):
            offset = None
        elif offset and len(raw) - len(raw.lstrip()) >= offset:
            lines[-1] += " " + line
            continue
        lines.append(line)
    return lines


def unset(value: str) -> bool:
    """Include additional placeholders without changing released parsers."""
    return missing(value) or value.casefold() in {"--", "unknown"}


def content_lines(output: str, *, aligned: bool = False) -> list[str]:
    """Remove only the initial multicast command echo and final prompt."""
    lines = [raw.expandtabs().rstrip() for raw in output.splitlines() if raw.strip()]
    if lines and re.fullmatch(
        r"(?:\S+[#>]\s*)?sh(?:ow)? ip(?:v6)? (?:pim|mfib|mrib|igmp|multicast)\b.*",
        lines[0].strip(),
        re.I,
    ):
        lines.pop(0)
    if lines and re.fullmatch(r"\S+[#>]", lines[-1].strip()):
        lines.pop()
    return lines if aligned else [line.lstrip() for line in lines]


def aligned_row(raw: str, offsets: list[int]) -> str:
    """Recover blank cells from the heading when whitespace splitting fails."""
    cells = [
        raw[start:end].strip()
        for start, end in zip(offsets, [*offsets[1:], len(raw)], strict=True)
    ]
    if any(len(cell.split()) > 1 for cell in cells):
        raise ValueError(f"Invalid multicast row: {raw}")
    return " ".join([cells[0], *(cell or "-" for cell in cells[1:])]).strip()


def mfib_tables(lines: list[str]) -> Iterator[tuple[str, list[str]]]:
    """Split MFIB summaries and counts at printed table headings."""
    name = None
    rows: list[str] = []
    seen: set[str] = set()
    for line in lines:
        if line == "Default" or re.fullmatch(r"VRF \S+", line):
            if name is not None:
                yield name, rows
            name = line.removeprefix("VRF ")
            if name in seen:
                raise ValueError(f"Duplicate MFIB table: {line}")
            seen.add(name)
            rows = []
        elif name is None:
            raise ValueError(f"Expected MFIB table: {line}")
        else:
            rows.append(line)
    if name is None:
        raise ValueError("Missing MFIB table")
    yield name, rows


def read_fields(
    fields: dict[str, object],
    line: str,
    patterns: tuple[str, ...],
    numeric: set[str],
) -> None:
    """Read a labeled line into fields named by the matching pattern."""
    for pattern in patterns:
        if match := re.fullmatch(pattern, line):
            break
    else:
        raise ValueError(f"Invalid multicast line: {line}")
    for key, value in match.groupdict().items():
        if value is None or unset(value.strip()):
            continue
        value = value.strip()
        if key in fields:
            raise ValueError(f"Duplicate multicast field: {line}")
        if key in numeric:
            if not value.isdecimal():
                raise ValueError(f"Invalid multicast counter: {line}")
            fields[key] = int(value)
        else:
            fields[key] = value


def table_rows(lines: list[str], heading: str, *, wrap_column: str = "") -> list[str]:
    """Require a multicast table heading and at least one data row."""
    if not lines or " ".join(lines[0].split()) != heading:
        raise ValueError(f"Expected {heading}, got {lines[:1]}")
    if len(lines) == 1:
        raise ValueError(f"No rows under {heading}")
    if not wrap_column:
        return lines[1:]
    offset = lines[0].index(wrap_column)
    rows: list[str] = []
    for raw in lines[1:]:
        line = raw.lstrip()
        if rows and len(raw) - len(line) >= offset:
            rows[-1] += " " + line
        else:
            rows.append(line)
    return rows


# Keep a multiword placeholder in one cell of a whitespace-separated row.
CELL = r"(?:(?i:not set)|\S+)"


def counter(value: str, line: str) -> int | None:
    """Read an optional decimal counter and identify malformed rows."""
    if unset(value):
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid multicast counter: {line}")
    return int(value)


def counter_pair(value: str, line: str) -> tuple[int | None, int | None]:
    """Split two slash-separated counters or a placeholder for the pair."""
    if unset(value):
        return None, None
    match = re.fullmatch(r"((?i:n/a)|[^/]+)/((?i:n/a)|[^/]+)", value)
    if not match:
        raise ValueError(f"Invalid multicast counters: {line}")
    return counter(match[1], line), counter(match[2], line)
