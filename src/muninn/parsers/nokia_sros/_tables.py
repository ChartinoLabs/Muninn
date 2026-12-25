"""Shared handling for SR OS tables and their printed counts."""

import re
from collections.abc import Iterator
from typing import Annotated, TypedDict, TypeVar

from muninn.schema import SchemaDoc

ServiceId = Annotated[str, SchemaDoc("Service ID.")]
_T = TypeVar("_T")
_CELL = re.compile(r"(?i:not set)\b|\S+")
_SEPARATOR = re.compile(r"={3,}|-{3,}")
_ECHO = re.compile(r"\S+[#>]\s*show\s+.+", re.IGNORECASE)
_PROMPT = re.compile(r"\S+[#>]")
_TRUNCATION_NOTE = (
    "* indicates that the corresponding row element may have been truncated."
)


def table_lines(output: str, *headings: str) -> Iterator[str]:
    """Remove table rules and known headers while preserving indentation."""
    lines = output.strip("\r\n").splitlines()
    if lines and _ECHO.fullmatch(lines[0].strip()):
        lines.pop(0)
    if lines and _PROMPT.fullmatch(lines[-1].strip()):
        lines.pop()
    for raw in lines:
        line = raw.rstrip()
        if not line or _SEPARATOR.fullmatch(line.strip()):
            continue
        if line == _TRUNCATION_NOTE or " ".join(line.split()) in headings:
            continue
        yield line


def table_columns(
    line: str, starts: tuple[int, ...], start: int = 0, *, gap: int | None = None
) -> list[str]:
    """Use the printed column positions to locate blanks in sparse rows."""
    tokens = list(_CELL.finditer(line, start))
    if len(tokens) == len(starts):
        return [token[0] for token in tokens]
    # A blank Primary or Far End leaves the full width of that column
    # between tokens, even if a long state shifts later columns.
    if (
        gap is not None
        and len(tokens) == len(starts) - 1
        and tokens[gap].start() - tokens[gap - 1].end() >= starts[gap + 1] - starts[gap]
    ):
        values = [token[0] for token in tokens]
        values.insert(gap, "")
        return values
    columns = [""] * len(starts)
    for token in tokens:
        if token.start() not in starts:
            raise ValueError(f"Misaligned table row: {line}")
        columns[starts.index(token.start())] = token[0]
    return columns


def counted_rows(
    output: str, count_label: str, *headings: str
) -> tuple[list[str], int]:
    """Separate the printed count from the table, including any continuation rows."""
    rows = list(table_lines(output, *headings))
    footer = rows.pop() if rows else ""
    match = re.fullmatch(rf"{re.escape(count_label)}\s*:\s*(\d+)", footer)
    if not match:
        raise ValueError(f"Expected {count_label} footer, got {footer!r}")
    count = int(match[1])
    if count and not rows:
        raise ValueError(f"Missing rows for {footer}")
    return rows, count


def add_entry(entries: dict[str, _T], key: str, entry: _T, line: str) -> None:
    """Keep the row in the diagnostic when an identifier repeats."""
    if key in entries:
        raise ValueError(f"Duplicate {key!r} in row: {line}")
    entries[key] = entry


def reported(value: str | None) -> bool:
    """Check for an absent value or a placeholder in an optional column."""
    return value is not None and value.casefold() not in {
        "",
        "-",
        "--",
        "n/a",
        "none",
        "not set",
        "unknown",
        "(not specified)",
    }


class MtuFields(TypedDict, total=False):
    """MTU columns shared by the service point tables."""

    admin_mtu: int
    oper_mtu: int


def set_mtus(entry: MtuFields, admin: str, oper: str, line: str) -> None:
    """Parse both MTUs, keeping zero distinct from a missing value."""
    try:
        if reported(admin):
            entry["admin_mtu"] = int(admin)
        if reported(oper):
            entry["oper_mtu"] = int(oper)
    except ValueError as exc:
        raise ValueError(f"Invalid MTU in service point row: {line}") from exc
