"""Guest inventories with a VMID or CTID in the first column."""

import re
from collections.abc import Iterator

from muninn.parsers._fields import populated

from ._shell_output import command_lines


def _fill_blanks(header: str, row: str) -> str:
    """Locate sparse rows by the column headings, allowing right-aligned IDs."""
    columns = list(re.finditer(r"\S+", header))
    values = list(re.finditer(r"\S+", row))
    if len(values) >= len(columns):
        return row
    if len(values) < 2:
        raise ValueError(row)
    shift = (
        0
        if header.startswith("VMID ") and "Lock" in header
        else (columns[0].end() - values[0].end())
    )
    cells = [values[0][0], *(["-"] * (len(columns) - 1))]
    previous = 0
    for value in values[1:]:
        position = value.start() + shift
        # NPROC and BOOTDISK are right aligned.
        for index, column in enumerate(columns[1:], 1):
            if position == column.start() or (
                column[0] in {"NPROC", "BOOTDISK(GB)"}
                and value.end() + shift == column.end()
            ):
                if index <= previous:
                    raise ValueError(row)
                cells[index] = value[0]
                previous = index
                break
        else:
            raise ValueError(row)
    return " ".join(cells)


def guest_rows(
    output: str, command: str, heading: str, pattern: str
) -> Iterator[re.Match[str]]:
    """Verify the column heading and unique numeric guest identifiers."""
    rows = command_lines(output, command)
    if not rows or " ".join(rows[0].split()) != heading:
        raise ValueError(f"Expected {heading}, got {rows[:1]}")
    seen: set[str] = set()
    for row in rows[1:]:
        if not (m := re.fullmatch(pattern, _fill_blanks(rows[0], row))) or m[1] in seen:
            raise ValueError(row)
        seen.add(m[1])
        yield m
    if not seen:
        raise ValueError(f"No guests under {heading}")


def counts(row: re.Match[str], **values: str) -> dict[str, int]:
    """Convert populated counts while keeping the original row for diagnostics."""
    result: dict[str, int] = {}
    for field, value in values.items():
        if populated(value):
            if not value.isdecimal():
                raise ValueError(row[0])
            result[field] = int(value)
    return result
