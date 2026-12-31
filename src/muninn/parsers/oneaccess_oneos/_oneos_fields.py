"""Shared OneOS section, field, and table readers."""

import re
from collections.abc import Callable, Iterable, Mapping
from typing import TypeGuard, TypeVar

from muninn.exceptions import EmptyOutputError
from muninn.os import OS
from muninn.parsers._fields import cli_lines, populated
from muninn.utils import canonical_interface_name

# N/A may appear on either side of the slash separating two counters.
PAIR = r"(?i:(N/A|[^/\s]+)/(N/A|[^/\s]+))"
COUNT = r"(?i:\d+|-{1,3}|N/A|none|unknown)"

_T = TypeVar("_T")
Converters = Mapping[str, Callable[[str], object]]
Patterns = Mapping[str, tuple[str, ...]]


def lines(output: str, command: str) -> list[str]:
    """Strip padding but retain internal spacing in descriptions and tables."""
    rows = cli_lines(output, command)
    if not rows:
        raise EmptyOutputError(OS.ONEACCESS_ONEOS.value.name, command)
    return [row.lstrip() for row in rows]


def present(value: str | None) -> TypeGuard[str]:
    """Recognize placeholders including angle-bracketed OneOS values."""
    return populated(value) and value.lower() not in {
        "---",
        "<not available>",
        "<unassigned>",
        "(null)",
        "n.a.",
    }


def boolean(value: str) -> bool:
    """Read a OneOS Yes/No column."""
    states = {"yes": True, "no": False}
    if value.lower() not in states:
        raise ValueError(f"Invalid boolean: {value}")
    return states[value.lower()]


def port(name: str) -> str:
    """Keep OneOS interface names in their native form."""
    return canonical_interface_name(name, os=OS.ONEACCESS_ONEOS)


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Prevent duplicate sections, fields, or identifiers from losing data."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {row}")
    entries[key] = value


def require(pattern: str, row: str) -> re.Match[str]:
    """Match a whole row or report the original line."""
    match = re.fullmatch(pattern, row)
    if not match:
        raise ValueError(f"Unexpected OneOS row: {row}")
    return match


def table(rows: list[str], heading: str) -> list[str]:
    """Check a table header and require data."""
    if len(rows) < 2 or " ".join(rows[0].split()) != heading:
        raise ValueError(f"Missing {heading} table: {rows[:1]}")
    return rows[1:]


def blocks(rows: Iterable[str], pattern: str) -> list[tuple[re.Match[str], list[str]]]:
    """Split repeated sections on their identifier lines."""
    result: list[tuple[re.Match[str], list[str]]] = []
    for row in rows:
        if match := re.fullmatch(pattern, row):
            result.append((match, []))
        elif result:
            result[-1][1].append(row)
        else:
            raise ValueError(f"Expected a section heading: {row}")
    if not result:
        raise ValueError("Missing OneOS section")
    return result


def cells(
    row: str,
    keys: tuple[str, ...],
    values: Iterable[str | None],
    convert: Converters | None = None,
) -> dict:
    """Parse optional table cells and attach the row to conversion errors."""
    result: dict = {}
    try:
        for key, value in zip(keys, values, strict=True):
            if present(value):
                result[key] = (
                    convert[key](value) if convert and key in convert else value
                )
    except ValueError as exc:
        raise ValueError(f"Invalid field in {row}") from exc
    return result


def read_fields(
    result: dict, row: str, patterns: Patterns, convert: Converters | None = None
) -> None:
    """Read one supported line with one or more fields."""
    for pattern, keys in patterns.items():
        if match := re.fullmatch(pattern, row):
            for key, value in cells(row, keys, match.groups(), convert).items():
                insert(result, key, value, row)
            return
    raise ValueError(f"Unexpected OneOS field: {row}")


def fields(
    rows: Iterable[str], patterns: Patterns, convert: Converters | None = None
) -> dict:
    """Read a section with optional lines in any order."""
    result: dict = {}
    for row in rows:
        read_fields(result, row, patterns, convert)
    return result


def labeled(
    rows: Iterable[str], labels: Mapping[str, str], convert: Converters | None = None
) -> dict:
    """Read known labels separated from their values by a colon."""
    result: dict = {}
    for row in rows:
        label, sep, value = row.partition(":")
        key = labels.get(label.strip())
        if not key or not sep:
            raise ValueError(f"Unexpected OneOS label: {row}")
        for name, item in cells(row, (key,), (value.strip(),), convert).items():
            insert(result, name, item, row)
    return result
