"""Row and section handling shared by NX-OS routing tables."""

import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping
from typing import TypeVar, cast

from muninn.patterns import IPV4_ADDRESS_RE

_T = TypeVar("_T")


NUMBER = r"(?:\d+|(?i:--?|n/a|none|not set|unknown))"


def raw_lines(output: str) -> list[str]:
    """Keep column positions while removing the CLI echo and final prompt."""
    rows = [row.expandtabs().rstrip() for row in output.splitlines() if row.strip()]
    if rows and re.match(r"(?:\S*[#>]\s*)?show\s", rows[0].lstrip(), re.I):
        rows.pop(0)
    if rows and re.fullmatch(r"\S*[#>]", rows[-1].strip()):
        rows.pop()
    return rows


def lines(
    output: str, columns: Mapping[str, tuple[int, ...]] | None = None
) -> Iterator[str]:
    """Preserve empty cells in short rows before stripping column padding."""
    starts: tuple[int, ...] = ()
    for row in raw_lines(output):
        tokens = row.split()
        line = " ".join(tokens)
        if columns and line in columns:
            starts = columns[line]
        elif (
            starts
            and len(starts) - 2 <= len(tokens) < len(starts)
            and (tokens[0].isdecimal() or IPV4_ADDRESS_RE.fullmatch(tokens[0]))
        ):
            line = _padded(row.lstrip(), starts)
        yield line


def _padded(row: str, starts: tuple[int, ...]) -> str:
    """Use the captured column boundaries only when the tokens still align."""
    cells = ["-"] * len(starts)
    occupied: set[int] = set()
    for token in re.finditer(r"\S+", row):
        column = bisect_right(starts, token.start()) - 1
        if column in occupied:
            return " ".join(row.split())
        occupied.add(column)
        cells[column] = token[0]
    return " ".join(cells)


def wrapped(rows: Iterable[str], pattern: str) -> Iterator[str]:
    """Join a split table row only when the whole pair fits its grammar."""
    previous = ""
    for row in rows:
        if previous:
            joined = f"{previous} {row}"
            if re.fullmatch(pattern, joined):
                yield joined
                previous = ""
                continue
            yield previous
        if re.fullmatch(pattern, row):
            yield row
            previous = ""
        else:
            previous = row
    if previous:
        yield previous


def blocks(
    rows: Iterable[str], header: str
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group rows under their full heading, rejecting any orphan data."""
    pattern = re.compile(header)
    current = None
    body: list[str] = []
    for row in rows:
        if match := pattern.fullmatch(row):
            if current:
                yield current, body
            current, body = match, []
        elif current:
            body.append(row)
        else:
            raise ValueError(f"Expected heading before {row}")
    if current is None:
        raise ValueError("Missing table heading")
    yield current, body


def check_new(table: Mapping[str, object], key: str, row: str) -> None:
    """Reject a repeated section or value before updating a TypedDict."""
    if key in table:
        raise ValueError(f"Duplicate {key}: {row}")


def insert(table: dict[str, _T], key: str, value: _T) -> _T:
    """Store a new keyed entry without overwriting an earlier one."""
    if key in table:
        raise ValueError(f"Duplicate entry for {key}")
    table[key] = value
    return value


def present(value: str | None) -> bool:
    """Check an optional column or detail for missing data."""
    return bool(
        value and value.lower() not in {"-", "--", "n/a", "none", "not set", "unknown"}
    )


def number_or_word(value: str) -> int | str:
    """Keep states such as never or Inaccessible in numeric columns."""
    return int(value) if value.isdecimal() else value


def fields(
    row: str, patterns: tuple[str, ...], target: Mapping[str, object], numbers: set[str]
) -> bool:
    """Extract named fields into a TypedDict, preserving nonnumeric IDs."""
    for pattern in patterns:
        if match := re.fullmatch(pattern, row):
            for key, value in match.groupdict().items():
                if present(value):
                    parsed = (
                        int(value) if key in numbers and value.isdecimal() else value
                    )
                    insert(cast(dict[str, object], target), key, parsed)
            return True
    return False
