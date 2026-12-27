"""Shared readers for IOS-XE FED reports and counter tables."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.schema import SchemaDoc

from ._fields import cli_lines, sparse_row
from ._security import Lines, is_unset
from ._timing import Fields, read_field

Asic = Annotated[str, SchemaDoc("ASIC number.")]
QueueId = Annotated[str, SchemaDoc("CPU queue ID.")]
HEX = r"0x[\da-fA-F]+"


def report(output: str) -> Lines:
    """Remove command echoes, prompts and horizontal rules."""
    rows = [
        line for line in cli_lines(output) if not re.fullmatch(r"=+|\+?-{3,}\+?", line)
    ]
    if not rows:
        raise ValueError("Missing FED report")
    return Lines.from_rows(rows)


def column_row(
    lines: Lines, pattern: str, starts: tuple[int, ...], *, name_end: int = 0
) -> re.Match[str]:
    """Recover blank cells only at intact column boundaries."""
    line = lines.rows.popleft()
    padded = sparse_row(line, tuple(start - 1 for start in starts))
    match = re.fullmatch(pattern, padded)
    # A full-width queue name can touch the first counter.
    if not match and name_end and line[name_end : name_end + 1].isdigit():
        match = re.fullmatch(pattern, line[:name_end] + " " + line[name_end:])
    if not match:
        raise ValueError(f"Invalid FED row: {line}")
    return match


def table(
    lines: Lines, pattern: str, *, starts: tuple[int, ...] = (), name_end: int = 0
) -> Iterator[re.Match[str]]:
    """Require a nonempty table and validate each complete row."""
    if not lines.rows:
        raise ValueError("Missing FED table rows")
    while lines.rows:
        yield (
            column_row(lines, pattern, starts, name_end=name_end)
            if starts
            else lines.expect(pattern)
        )


def values(row: re.Match[str], *numbers: str) -> dict[str, int | str]:
    """Convert named decimal fields while keeping IDs, masks and handles intact."""
    entry: dict[str, int | str] = {}
    for key, value in row.groupdict().items():
        if not value or not value.strip() or is_unset(value.strip()):
            continue
        if key in numbers:
            if not value.isdecimal():
                raise ValueError(f"Invalid {key}: {row[0]}")
            entry[key] = int(value)
        else:
            entry[key] = value
    return entry


def ptp_fields(body: list[str], fields: Fields) -> dict[str, object]:
    """Handle PTP labels separated by whitespace, a colon, or two colons."""
    entry: dict[str, object] = {}
    for line in body:
        for label in fields:
            if value := re.fullmatch(
                re.escape(label) + r"(?:\s*:\s*(?::\s*)?|\s+)(.*)", line
            ):
                read_field(entry, fields, f"{label}: {value[1]}")
                break
        else:
            raise ValueError(f"Unknown PTP field: {line}")
    if not entry:
        raise ValueError("Missing PTP data")
    return entry
