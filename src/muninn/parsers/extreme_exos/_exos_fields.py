"""Shared EXOS table, section, and port handling."""

import re
from collections.abc import Mapping
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
PORT = r"(?:\d+(?::\d+){0,2}|mgmt)"
_PORT_ITEM = r"\d+(?::(?:\d+|\*)){0,2}"
PORT_LIST = rf"{_PORT_ITEM}(?:[,-]{_PORT_ITEM})*"


def port(name: str) -> str:
    """Keep the printed port, including slot, lane, or display string."""
    return canonical_interface_name(name, os=OS.EXTREME_EXOS)


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Reject a repeated identifier within the same table."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {row}")
    entries[key] = value


def boolean(value: str, row: str, *, abbreviated: bool = False) -> bool:
    """Parse a populated Yes/No or Y/N column."""
    yes, no = ("y", "n") if abbreviated else ("yes", "no")
    if value.lower() == yes:
        return True
    if value.lower() == no:
        return False
    raise ValueError(f"Invalid boolean: {row}")


def lines(output: str) -> list[str]:
    """Remove boundary prompts and command echoes without shifting columns."""
    rows = [row.rstrip() for row in output.splitlines() if row.strip()]
    prompt = r"(?:\*\s*)?(?:Slot-\d+\s+)?[^\s#>]*\s*[#>]"
    if rows and re.fullmatch(rf"{prompt}\s*show\s+.+", rows[0].strip(), re.I):
        rows.pop(0)
    if rows and re.fullmatch(prompt, rows[-1].strip(), re.I):
        rows.pop()
    return rows


def heading(rows: list[str], *labels: str) -> list[str]:
    """Match a complete table heading and require data below it."""
    for index, label in enumerate(labels):
        if index >= len(rows) or " ".join(rows[index].split()) != label:
            raise ValueError(f"Expected {label}: {rows[index : index + 1]}")
    if len(rows) <= len(labels):
        raise ValueError(f"Missing rows after {labels[-1]}")
    return rows[len(labels) :]


def table(rows: list[str], divider: str) -> tuple[list[str], list[str]]:
    """Split a ruled table from its trailing legends and totals."""
    data = unframed(rows, divider)
    for index, row in enumerate(data):
        if re.fullmatch(divider, row):
            if index == 0:
                raise ValueError("Missing data rows")
            return data[:index], data[index + 1 :]
    return data, []


def unframed(rows: list[str], divider: str) -> list[str]:
    """Read a table with a single rule below its heading."""
    if len(rows) < 2 or not re.fullmatch(divider, rows[0]):
        raise ValueError(f"Missing divider or data: {rows[:1]}")
    return rows[1:]


def sections(rows: list[str], pattern: str) -> list[tuple[str, list[str]]]:
    """Collect section bodies before checking their scoped identifiers."""
    groups: list[tuple[str, list[str]]] = []
    for row in rows:
        if match := re.fullmatch(pattern, row):
            groups.append((match[1], []))
        elif groups:
            groups[-1][1].append(row)
        else:
            raise ValueError(f"Expected a section heading: {row}")
    if not groups or not all(data for _, data in groups):
        raise ValueError(f"Missing section data: {rows}")
    return groups


def number(value: str, row: str) -> int:
    """Validate a populated decimal column with row context."""
    if not value.isdecimal():
        raise ValueError(f"Invalid number: {row}")
    return int(value)


def fields(
    row: str, values: Mapping[str, str | None], *, numbers: tuple[str, ...] = ()
) -> dict[str, str | int]:
    """Drop empty cells and parse numeric columns with row context."""
    result: dict[str, str | int] = {}
    for key, value in values.items():
        if not populated(value):
            continue
        result[key] = number(value, row) if key in numbers else value
    return result
