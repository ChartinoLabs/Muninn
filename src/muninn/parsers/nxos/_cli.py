"""NX-OS table rows, missing values, and unique identifiers."""

import re
from collections.abc import Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")


def lines(output: str, echo: str, *, keep_indent: bool = False) -> Iterator[str]:
    """Strip table dividers, an initial command echo, and a final prompt."""
    rows = output.strip().splitlines()
    for index, raw in enumerate(rows):
        line = raw.strip()
        if not line or SEPARATOR_DASH_RE.fullmatch(line):
            continue
        if index == 0 and re.fullmatch(rf"(?:\S*#\s*)?{echo}", line, re.I):
            continue
        if index == len(rows) - 1 and re.fullmatch(r"\S*#", line):
            continue
        yield raw.rstrip() if keep_indent else line


def insert(entries: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Reject duplicate identifiers, including aliases of a canonical port."""
    if key in entries:
        raise ValueError(f"Duplicate {key} in {line}")
    entries[key] = value


def placeholder(value: str) -> bool:
    """Recognize empty NX-OS table cells."""
    return not value or value.lower() in {
        "-",
        "--",
        "n/a",
        "none",
        "not set",
        "unknown",
    }


def aligned_cells(
    line: str, positions: tuple[int, ...], *, right: bool = False, skip: int = 0
) -> list[str]:
    """Use column positions when whitespace splitting loses an empty cell."""
    tokens = list(re.finditer(r"\S+", line[skip:]))
    if len(tokens) == len(positions):
        return [token[0] for token in tokens]
    cells = [""] * len(positions)
    for token in tokens:
        # Wide counters can extend a few places past the heading.
        offset = skip + ((token.start() + token.end()) / 2 if right else token.start())
        index = min(range(len(positions)), key=lambda i: abs(positions[i] - offset))
        if cells[index]:
            raise ValueError(f"Misaligned columns: {line}")
        cells[index] = token[0]
    return cells


def counts(columns: tuple[str, ...], cells: list[str], line: str) -> dict[str, int]:
    """Read non-placeholder integer columns and identify a malformed row."""
    result: dict[str, int] = {}
    for column, value in zip(columns, cells, strict=True):
        if placeholder(value):
            continue
        if not value.isdecimal():
            raise ValueError(f"Invalid {column} in {line}")
        result[column] = int(value)
    return result


def port_cells(
    line: str, positions: tuple[int, ...], *, right: bool = False
) -> tuple[str, list[str]]:
    """Separate an interface from its aligned data, preserving column offsets."""
    port = line.split(maxsplit=1)[0]
    if not INTERFACE_NAME_RE.fullmatch(port) or (port == line and len(positions) != 1):
        raise ValueError(f"Invalid interface row: {line}")
    return canonical_interface_name(port, os=OS.CISCO_NXOS), aligned_cells(
        line, positions, right=right, skip=len(port)
    )
