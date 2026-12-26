"""Read ordered QFP datapath counters and variable-width processor tables."""

import re
from collections import deque
from collections.abc import Sequence

from ._fields import CELL, counter_value


def read_row(rows: deque[str], pattern: str) -> re.Match[str]:
    """Consume a complete row, allowing variable spacing between labels."""
    line = rows.popleft() if rows else "<end of output>"
    match = re.fullmatch(r"\s*" + pattern.replace(" ", r"\s+"), line)
    if not match:
        raise ValueError(f"Expected {pattern}, got: {line}")
    return match


def column_ids(header: re.Match[str]) -> list[str]:
    """Read the numbered columns in order and reject duplicate IDs."""
    ids = header[1].split()
    if len(ids) != len(set(ids)):
        raise ValueError(f"Duplicate column: {header[0]}")
    return ids


def cells(row: re.Match[str], ends: list[int]) -> list[str]:
    """Place sparse cells by their right edge, retaining compact full rows."""
    tokens = list(re.compile(CELL).finditer(row[0], row.start(row.re.groups)))
    if len(tokens) == len(ends):
        return [token[0] for token in tokens]
    values = [""] * len(ends)
    for token in tokens:
        if token.end() not in ends:
            raise ValueError(f"Misaligned counter: {row[0]}")
        values[ends.index(token.end())] = token[0]
    return values


def counters(
    row: re.Match[str], keys: Sequence[str], ends: list[int]
) -> dict[str, int]:
    """Pair the final group of counter cells with the corresponding headings."""
    return {
        key: value
        for key, cell in zip(keys, cells(row, ends), strict=True)
        if (value := counter_value(cell, row[0])) is not None
    }


def count_fields(groups: tuple[str | None, ...], *fields: str) -> dict[str, int]:
    """Read NUMBER groups, whose placeholders have no capture."""
    return {
        key: int(value)
        for key, value in zip(fields, groups, strict=True)
        if value is not None
    }


def read_counts(rows: deque[str], *patterns: tuple[str, ...]) -> dict[str, int]:
    """Read ordered counter lines, leaving the next section for its caller."""
    values: dict[str, int] = {}
    for pattern, *fields in patterns:
        if rows and (row := re.fullmatch(pattern.replace(" ", r"\s+"), rows[0])):
            rows.popleft()
            values.update(count_fields(row.groups(), *fields))
    return values
