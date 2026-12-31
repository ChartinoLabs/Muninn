"""Read FastIron table headings, sections, and fields."""

import re
from collections.abc import Iterable, Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import cli_lines, populated
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")


def lines(output: str, command: str, *, aligned: bool = False) -> list[str]:
    """Strip terminal padding without changing spacing within a row."""
    rows = cli_lines(output, command)
    if not rows:
        raise ValueError("Missing FastIron output")
    return rows if aligned else [line.strip() for line in rows]


def named_rows(rows: list[str], width: int) -> Iterator[str]:
    """Join wrapped first columns to their indented continuations."""
    while rows:
        row = rows.pop(0)
        if (
            len(row) >= width
            and len(row.split()) == 1
            and rows
            and rows[0][:width].isspace()
        ):
            row += " " + rows.pop(0).lstrip()
        yield row


def take_total(rows: list[str], label: str) -> int | None:
    """Consume a trailing total, identifying any unexpected data after it."""
    for i, row in enumerate(rows):
        if row.startswith(label):
            if i + 1 < len(rows):
                raise ValueError(f"Unexpected row after total: {rows[i + 1]}")
            return int(match_row(label + r"\s*:\s*(\d+)", rows.pop())[1])
    return None


def columns(row: str, heading: str, *, text: tuple[int, ...] = ()) -> list[str]:
    """Recover blank or touching cells using single-word column headings."""
    starts = [m.start() for m in re.finditer(r"\S+", heading)]
    cells = [
        row[a:b].strip() for a, b in zip(starts, [*starts[1:], len(row)], strict=True)
    ]
    if any(len(cell.split()) > 1 and i not in text for i, cell in enumerate(cells)):
        raise ValueError(f"Invalid columns: {row}")
    return cells


def match_row(pattern: str, row: str) -> re.Match[str]:
    """Require a complete row and include the text in diagnostics."""
    match = re.fullmatch(pattern, row)
    if not match:
        raise ValueError(f"Unexpected FastIron row: {row}")
    return match


def take(rows: list[str], pattern: str) -> re.Match[str]:
    """Consume a required heading or summary line."""
    if not rows:
        raise ValueError(f"Missing FastIron row matching {pattern}")
    return match_row(pattern, rows.pop(0))


def blocks(
    rows: Iterable[str], pattern: str
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group data under each instance of a printed heading."""
    header = None
    body: list[str] = []
    for row in rows:
        if match := re.fullmatch(pattern, row):
            if header:
                yield header, body
            header, body = match, []
        elif header:
            body.append(row)
        else:
            raise ValueError(f"Missing heading before: {row}")
    if not header:
        raise ValueError("Missing FastIron section")
    yield header, body


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Keep unique entries without silently replacing a duplicate."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {row}")
    entries[key] = value


def port(name: str, row: str) -> str:
    """Validate a local port and return its brief spelling."""
    name = canonical_interface_name(name, os=OS.RUCKUS_FASTIRON)
    if not re.fullmatch(r"[a-zA-Z]*\d+(?:/\d+){0,2}", name):
        raise ValueError(f"Invalid port: {row}")
    return name


def flag(word: str, row: str, *, short: bool = False) -> bool:
    """Read a Yes/No or Y/N column."""
    values = ("N", "Y") if short else ("No", "Yes")
    if word not in values:
        raise ValueError(f"Invalid flag: {row}")
    return word == values[1]


def number(word: str, row: str) -> int:
    """Read a decimal value."""
    if not word.isdecimal():
        raise ValueError(f"Invalid number: {row}")
    return int(word)


def fields(
    row: str, keys: str, values: Iterable[str | None], *, numbers: tuple[str, ...] = ()
) -> dict:
    """Read a sequence of columns with optional values."""
    result = {}
    for key, value in zip(keys.split(), values, strict=True):
        if populated(value):
            result[key] = number(value, row) if key in numbers else value
    return result
