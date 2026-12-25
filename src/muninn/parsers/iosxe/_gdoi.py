"""Shared identifiers and labeled fields in IOS-XE GDOI reports."""

import re
from typing import Annotated, TypeVar

from muninn.parsers.iosxe._columns import is_placeholder
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

GroupName = Annotated[str, SchemaDoc("GDOI group name.")]
MemberId = Annotated[str, SchemaDoc("Group member ID.")]
KeyServerAddress = Annotated[str, SchemaDoc("Key server IP address.")]
Spi = Annotated[str, SchemaDoc("Hexadecimal security parameter index.")]

_T = TypeVar("_T")
# The clock format in Rekey Rcvd(hh:mm:ss) contains embedded colons.
_LABEL = re.compile(r"([^:]+?(?:\(hh:mm:ss\))?)\s*:\s*(.*)")
CELL = re.compile(r"not (?:set|applicable)\b|\S+", re.IGNORECASE)


class GdoiLines(Lines):
    """Read GDOI reports with repeated command echoes and empty cells."""

    def __init__(self, output: str, command: str) -> None:
        super().__init__(command_body(output, command))
        while self.take(rf"(?i)(?:\S+[>#]\s*)?(?:{command})"):
            pass

    def value(self, pattern: str) -> str | None:
        """Use the same placeholders for single fields and table cells."""
        match = self.take(pattern)
        return match[1] if match and present(match[1]) else None


def expect_header(lines: Lines, pattern: str) -> re.Match[str]:
    """Accept a long group heading wrapped between its labeled columns."""
    if header := lines.take(pattern):
        return header
    if len(lines.rows) > 1 and re.fullmatch(
        pattern, f"{lines.next_line} {lines.rows[1]}"
    ):
        first = lines.rows.popleft()
        lines.rows[0] = f"{first} {lines.rows[0]}"
    return lines.expect(pattern)


def insert(entries: dict[str, _T], key: str, entry: _T, row: str) -> None:
    """Protect group, server, and member records from silent replacement."""
    if key in entries:
        raise ValueError(f"Duplicate GDOI entry {key}: {row}")
    entries[key] = entry


def present(value: str) -> bool:
    """Exclude empty table cells and unassigned settings."""
    return not is_placeholder(value) and value.casefold() not in {
        "not set",
        "not applicable",
        "unknown",
    }


def number(value: str, row: str) -> int:
    """Keep the full source row in conversion errors."""
    if not value.isdecimal():
        raise ValueError(f"Expected a number: {row}")
    return int(value)


def timer(value: str, row: str) -> int | str:
    """Preserve a meaningful never while validating numeric times."""
    return value if value.casefold() == "never" else number(value, row)


def table_cells(row: str, starts: list[int]) -> list[str]:
    """Use heading positions to locate gaps in a partially populated row."""
    tokens = list(CELL.finditer(row))
    if len(tokens) == len(starts):
        return [token[0] for token in tokens]
    cells = [""] * len(starts)
    for token in tokens:
        index = min(range(len(starts)), key=lambda i: abs(starts[i] - token.start()))
        if cells[index]:
            raise ValueError(f"Misaligned GDOI row: {row}")
        cells[index] = token[0]
    return cells


def fields(
    lines: Lines,
    text: dict[str, str],
    numbers: dict[str, str] | None = None,
    *,
    separator: str | None = None,
    timers: dict[str, str] | None = None,
) -> dict[str, str | int]:
    """Consume consecutive labeled fields, leaving the next section for its caller."""
    numbers = numbers or {}
    timers = timers or {}
    names = text | numbers | timers
    result: dict[str, str | int] = {}
    seen: set[str] = set()
    while (first := _LABEL.fullmatch(lines.next_line)) and first[1] in names:
        row = lines.rows.popleft()
        for part in re.split(separator, row) if separator else [row]:
            match = _LABEL.fullmatch(part)
            if not match or match[1] not in names or match[1] in seen:
                raise ValueError(f"Invalid or duplicate GDOI field: {row}")
            key, value = match.groups()
            seen.add(key)
            if key in timers:
                value = value.removesuffix(" sec").rstrip()
                if present(value):
                    result[names[key]] = timer(value, row)
                continue
            if present(value):
                result[names[key]] = number(value, row) if key in numbers else value
    return result
