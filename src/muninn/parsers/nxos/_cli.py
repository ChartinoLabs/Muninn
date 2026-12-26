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


def named_rows(
    rows: list[str], width: int, next_column: int
) -> Iterator[tuple[str, str, int]]:
    """Separate long names without shifting the following columns."""
    source = iter(rows)
    for raw in source:
        row = raw.strip()
        if re.fullmatch(r"[-= ]+", row):
            continue
        name = row.split()[0]
        if len(name) >= width and row == name:
            continuation = next(source, "")
            if not continuation.startswith(" "):
                raise ValueError(f"Incomplete table row: {row}")
            yield name, continuation[len(raw) - len(raw.lstrip()) :], 0
        else:
            # Split a run-on name only when the following column lines up.
            tail = row[len(name) :]
            following = len(row) - len(tail.lstrip())
            if len(name) > width and (
                following in (next_column, next_column + 1)
                or (
                    following == len(name) + 1
                    and row[next_column - 2 : next_column] == "  "
                )
            ):
                name = row[:width]
            yield name, row, len(name)


def text_cells(row: str, positions: tuple[int, ...], skip: int = 0) -> list[str]:
    """Locate multiword columns split by padding, including blank cells."""
    tokens = list(re.compile(r"\S+(?: \S+)*").finditer(row, skip))
    if (positions[0] == 0 and len(tokens) < 2) or (
        skip and tokens and tokens[0].start() < positions[0] - 4
    ):
        raise ValueError(f"Invalid table row: {row}")
    if len(tokens) == len(positions):
        return [token[0] for token in tokens]
    if not tokens or len(tokens) > len(positions):
        raise ValueError(f"Invalid table row: {row}")
    cells = [""] * len(positions)
    for token in tokens:
        index = min(
            range(len(positions)), key=lambda i: abs(positions[i] - token.start())
        )
        if cells[index] or abs(positions[index] - token.start()) > 4:
            raise ValueError(f"Misaligned table row: {row}")
        cells[index] = token[0]
    return cells
