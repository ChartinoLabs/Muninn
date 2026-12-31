"""Read ProCurve column groups, labeled sections, and port names."""

import re
from collections.abc import Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import cli_lines, populated
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Reject missing identifiers and duplicate entries."""
    if not populated(key) or key in entries:
        raise ValueError(f"Missing or duplicate identifier {key!r}: {row}")
    entries[key] = value


def port(name: str, row: str) -> str:
    """Validate a local port, including a printed or truncated trunk suffix."""
    if not re.fullmatch(r"[A-Za-z]*\d+(?:/\d+)*(?:-(?:Trk\d+|\.\.\.))?", name):
        raise ValueError(f"Invalid port: {row}")
    return canonical_interface_name(name, os=OS.HP_PROCURVE)


def number(value: str, row: str) -> int:
    """Read signed decimal values and comma-separated counters."""
    if not re.fullmatch(r"-?\d+(?:,\d+)*", value):
        raise ValueError(f"Invalid number: {row}")
    return int(value.replace(",", ""))


def yes_no(value: str, row: str) -> bool:
    """Read a Yes/No column."""
    if value not in ("Yes", "No"):
        raise ValueError(f"Expected Yes or No: {row}")
    return value == "Yes"


def lines(output: str, command: str, title: str = "") -> list[str]:
    """Keep column alignment below the command's title."""
    rows = cli_lines(output, command)
    if title:
        if not rows or rows[0].strip() != title:
            raise ValueError(f"Expected {title}: {rows[:1]}")
        rows.pop(0)
    if not rows:
        raise ValueError(f"Missing {command} data")
    return rows


def split_at(rows: list[str], pattern: str) -> tuple[list[str], list[str]]:
    """Split before the first matching section heading."""
    for index, row in enumerate(rows):
        if re.fullmatch(pattern, row.strip()):
            return rows[:index], rows[index:]
    return rows, []


def blocks(rows: list[str], pattern: str) -> Iterator[tuple[str, list[str]]]:
    """Group rows by a printed identifier on a heading line."""
    key = ""
    body: list[str] = []
    for row in rows:
        if match := re.fullmatch(pattern, row.strip()):
            if key:
                yield key, body
            key, body = match[1], []
        elif key:
            body.append(row)
        else:
            raise ValueError(f"Unexpected row before section: {row}")
    if key:
        yield key, body


def fields(
    rows: list[str],
    labels: dict[str, str],
    *,
    numbers: tuple[str, ...] = (),
    flags: tuple[str, ...] = (),
) -> dict[str, object]:
    """Read labeled values, rejecting unknown and repeated labels even if blank."""
    values: dict[str, object] = {}
    seen: set[str] = set()
    for row in rows:
        label, sep, text = row.partition(":")
        key = labels.get(" ".join(label.split()))
        if not sep or not key or key in seen:
            raise ValueError(f"Unexpected or duplicate field: {row}")
        seen.add(key)
        value = text.strip()
        if not populated(value):
            continue
        if key in numbers:
            values[key] = number(value, row)
        elif key in flags:
            values[key] = yes_no(value, row)
        else:
            values[key] = value
    return values


def columns(row: str, ruler: str) -> list[str]:
    """Read fixed-width values using the printed ruler."""
    # A plus on the ruler occupies the same position as a pipe in each row.
    cells = []
    end = 0
    for match in re.finditer(r"-+|\+", ruler):
        if row[end : match.start()].strip():
            raise ValueError(f"Misaligned row: {row}")
        end = match.end()
        value = row[match.start() : end].strip()
        if match[0] == "+":
            if value != "|":
                raise ValueError(f"Missing column divider: {row}")
        else:
            cells.append(value)
    if row[end:].strip():
        # The last token can exceed its heading width (e.g. Trk12 under Port).
        if not cells or not re.fullmatch(r"\S+", row[end - 1 :]):
            raise ValueError(f"Unexpected trailing data: {row}")
        cells[-1] += row[end:]
    return cells


def table(rows: list[str], *headings: str) -> Iterator[tuple[str, list[str]]]:
    """Read a ruled table, matching all heading lines in order."""
    header, data = split_at(rows, r"[-+ ]+")
    heading = " ".join(" ".join(header).split())
    if heading not in headings or len(data) < 2:
        raise ValueError(f"Invalid or missing table: {rows[:3]}")
    ruler = data[0]
    if not all(columns(header[-1], ruler)):
        raise ValueError(f"Invalid column ruler: {ruler}")
    for row in data[1:]:
        yield row, columns(row, ruler)


def trunk(name: str) -> str | None:
    """Return a fully printed trunk suffix without guessing truncated names."""
    match = re.search(r"-(Trk\d+)$", name)
    return canonical_interface_name(match[1], os=OS.HP_PROCURVE) if match else None
