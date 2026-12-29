"""Read Comware prompts, sections, and optional table cells."""

import re
from collections.abc import Iterable
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.patterns import INTERFACE_NAME_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
_PROMPT = re.compile(r"(?:<[^<>]+>|\[[^\]]+\])(?:\s*dis(?:play)?\s+.+)?", re.I)


def lines(output: str, *, aligned: bool = False) -> list[str]:
    """Remove prompt lines and command echoes, retaining alignment on request."""
    rows = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or _PROMPT.fullmatch(line):
            continue
        if not rows and re.fullmatch(r"dis(?:play)?\s+.+", line, re.I):
            continue
        rows.append(raw.rstrip() if aligned else line)
    if not rows:
        raise ValueError("Missing Comware output")
    return rows


def table(rows: list[str], heading: str) -> list[str]:
    """Require a recognizable heading followed by data rows."""
    if not rows or " ".join(rows[0].split()) != heading or len(rows) < 2:
        raise ValueError(f"Expected {heading} and data: {rows[:1]}")
    return rows[1:]


def blocks(
    rows: Iterable[str], pattern: re.Pattern[str]
) -> list[tuple[re.Match[str], list[str]]]:
    """Group rows under full-line section headings."""
    groups: list[tuple[re.Match[str], list[str]]] = []
    for row in rows:
        if match := pattern.fullmatch(row):
            groups.append((match, []))
        elif groups:
            groups[-1][1].append(row)
        else:
            raise ValueError(f"Missing section heading: {row}")
    if not groups:
        raise ValueError("Missing sections")
    return groups


def port(name: str, row: str) -> str:
    """Validate and expand a Comware interface name."""
    if not INTERFACE_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid interface: {row}")
    return canonical_interface_name(name, os=OS.HP_COMWARE)


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Reject duplicate keys at the level where they occur."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {row}")
    entries[key] = value


def number(value: str, row: str) -> int:
    """Read a decimal counter or report its source row."""
    if not value.isdecimal():
        raise ValueError(f"Invalid number: {row}")
    return int(value)


def cells(
    row: str,
    keys: tuple[str, ...],
    values: Iterable[str | None],
    *,
    numbers: tuple[str, ...] = (),
) -> dict[str, str | int]:
    """Read a fixed sequence of columns with possible placeholders."""
    result: dict[str, str | int] = {}
    for key, value in zip(keys, values, strict=True):
        if populated(value):
            result[key] = number(value, row) if key in numbers else value
    return result


def columns(row: str, starts: list[int]) -> list[str]:
    """Read aligned columns, including blank cells and a short last column."""
    return [
        row[a:b].strip() for a, b in zip(starts, [*starts[1:], len(row)], strict=True)
    ]
