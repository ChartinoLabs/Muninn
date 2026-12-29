"""Read AOS-CX section headings, padded fields, and table rows."""

import re
from collections.abc import Iterable, Iterator, Mapping
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import cli_lines, populated, unwrap_names
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")


def interface(name: str) -> str:
    """Keep native AOS-CX port names."""
    return canonical_interface_name(name, os=OS.ARUBA_AOSCX)


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Reject duplicate keys before adding a row."""
    if key in entries or not populated(key):
        raise ValueError(f"Duplicate or missing identifier: {row}")
    entries[key] = value


def lines(output: str, command: str, *, unwrap: bool = False) -> list[str]:
    """Strip padding, blank lines, and section rules."""
    rows = []
    for raw in cli_lines(output, command):
        row = raw.strip()
        if not row.strip("="):
            continue
        if row.startswith("---") and SEPARATOR_DASH_SPACE_RE.fullmatch(row):
            continue
        rows.append(raw)
    if not rows:
        raise ValueError("Missing AOS-CX data")
    return [row.strip() for row in (unwrap_names(rows) if unwrap else rows)]


def table(rows: list[str], heading: str) -> list[str]:
    """Require the expected columns and at least one data row."""
    if not rows or " ".join(rows[0].split()) != heading or len(rows) < 2:
        raise ValueError(f"Expected {heading} table, got {rows[:1]}")
    return rows[1:]


def blocks(
    rows: Iterable[str], heading: re.Pattern[str]
) -> list[tuple[re.Match[str], list[str]]]:
    """Group rows under matching headings."""
    groups: list[tuple[re.Match[str], list[str]]] = []
    for row in rows:
        if match := heading.fullmatch(row):
            groups.append((match, []))
        elif groups:
            groups[-1][1].append(row)
        else:
            raise ValueError(f"Expected section heading: {row}")
    if not groups:
        raise ValueError("Missing section")
    return groups


def field_rows(
    rows: Iterable[str], labels: Mapping[str, str]
) -> Iterator[tuple[str, str, str]]:
    """Keep the original CLI row for diagnostics when converting padded fields."""
    seen: set[str] = set()
    for row in rows:
        label, separator, value = row.partition(":")
        key = labels.get(label.rstrip())
        if not separator or not key or key in seen:
            raise ValueError(f"Unexpected or duplicate field: {row}")
        seen.add(key)
        value = value.strip()
        if populated(value):
            yield key, value, row


def fields(rows: Iterable[str], labels: Mapping[str, str]) -> dict[str, str]:
    """Read the populated text fields of a section."""
    return {key: value for key, value, _ in field_rows(rows, labels)}


def number(value: str, row: str) -> int:
    """Validate a populated counter or integer measurement."""
    if not value.isdecimal():
        raise ValueError(f"Invalid number: {row}")
    return int(value)


def quantity(value: str, suffix: str, row: str) -> int | None:
    """Validate the unit before reading an integer or a placeholder."""
    raw = value.removesuffix(suffix)
    if not populated(raw):
        return None
    if raw == value:
        raise ValueError(f"Missing unit: {row}")
    return number(raw, row)


def boolean(value: str, row: str, *, true_false: bool = False) -> bool:
    """Accept only the printed pair of boolean values for a field."""
    yes, no = ("true", "false") if true_false else ("yes", "no")
    if value.lower() not in (yes, no):
        raise ValueError(f"Invalid boolean: {row}")
    return value.lower() == yes


def cells(
    row: str,
    keys: tuple[str, ...],
    values: Iterable[str],
    *,
    numbers: tuple[str, ...] = (),
    ports: tuple[str, ...] = (),
) -> dict[str, str | int]:
    """Read optional cells of a table without shifting placeholders."""
    result: dict[str, str | int] = {}
    for key, value in zip(keys, values, strict=True):
        if not populated(value):
            continue
        if key in numbers:
            result[key] = number(value, row)
        elif key in ports:
            result[key] = interface(value)
        else:
            result[key] = value
    return result


def columns(row: str, heading: str, *, full: bool = False) -> list[str]:
    """Read left-aligned cells using the multi-line table's full heading row."""
    starts = [m.start() for m in re.finditer(r"\S+", heading)]
    if not full and any(
        row[i - 1 : i].strip() and row[i : i + 1].strip() for i in starts[1:]
    ):
        raise ValueError(f"Misaligned columns: {row}")
    return [row[i:j].strip() for i, j in zip(starts, [*starts[1:], None], strict=True)]


def words(row: str, heading: str) -> list[str]:
    """Use the heading positions when a single-word column is blank."""
    parts = row.split()
    if len(parts) == len(heading.split()):
        return parts
    parts = columns(row, heading)
    if any(len(part.split()) > 1 for part in parts):
        raise ValueError(f"Invalid table row: {row}")
    return parts


def split_at(rows: list[str], heading: re.Pattern[str]) -> tuple[list[str], list[str]]:
    """Separate a summary from the first matching section and its successors."""
    for i, row in enumerate(rows):
        if heading.fullmatch(row):
            return rows[:i], rows[i:]
    return rows, []


def measurement(value: str, unit: str, row: str) -> float | None:
    """Read a numeric measurement with its printed unit."""
    raw = value.removesuffix(unit).strip()
    if not populated(raw):
        return None
    if not value.endswith(unit) or not re.fullmatch(r"[+-]?\d+(?:\.\d+)?", raw):
        raise ValueError(f"Invalid measurement: {row}")
    return float(raw)
