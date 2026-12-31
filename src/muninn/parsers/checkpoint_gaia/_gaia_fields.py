"""Read Gaia tables and validate identifiers and numeric fields."""

import re
from collections.abc import Iterator
from typing import TypeVar

from muninn.parsers._fields import cli_lines, populated

_T = TypeVar("_T")


def lines(output: str, command: str, *, alias: str | None = None) -> list[str]:
    """Strip the terminal prompt and an echo of either registered spelling."""
    if alias and (
        match := re.match(rf"\s*[^\s#>]*[>#][ \t]*({alias})\s*$", output, re.M)
    ):
        command = match[1]
    rows = cli_lines(output, command)
    if not rows:
        raise ValueError("Missing Gaia output")
    return rows


def table(lines: list[str], heading: str, *, title: str | None = None) -> list[str]:
    """Require the printed headings and at least one row."""
    headers = (title, heading) if title else (heading,)
    for index, expected in enumerate(headers):
        if index >= len(lines) or " ".join(lines[index].split()) != expected:
            raise ValueError(f"Expected {expected} in {lines[:2]}")
    if len(lines) == len(headers):
        raise ValueError(f"Missing rows under {heading}")
    return lines[len(headers) :]


def columns(row: str, header: str, labels: tuple[str, ...]) -> list[str]:
    """Locate blank and full-width cells using the printed column starts."""
    starts = [header.strip().index(label) for label in labels]
    return [row[a:b].strip() for a, b in zip(starts, [*starts[1:], None], strict=True)]


def aligned_rows(
    lines: list[str], labels: tuple[str, ...]
) -> Iterator[tuple[str, str]]:
    """Keep blank columns aligned after a wrapped or overlong first value."""
    rows = table(lines, " ".join(labels))
    header = lines[0].strip()
    width = header.index(labels[1])
    index = 0
    while index < len(rows):
        row = rows[index].strip()
        index += 1
        if len(row.split()) == 1 and index < len(rows) and rows[index][0].isspace():
            tail = rows[index]
            index += 1
            start = max(width, len(row) + 1)
            rest = tail[width:] if tail[:width].isspace() else tail.lstrip()
            row = row.ljust(start) + rest
        elif first := re.match(r"\S+ (?=\S)", row):
            start = first.end()
        else:
            start = width
        yield row, header[:width].ljust(start) + header[width:]


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Require a populated, unique identifier within a collection."""
    if not populated(key) or key in entries:
        raise ValueError(f"Missing or duplicate {key}: {row}")
    entries[key] = value


def number(value: str, row: str) -> int:
    """Read an integer and include the source row in conversion errors."""
    if not value.isdecimal():
        raise ValueError(f"Invalid number: {row}")
    return int(value)
