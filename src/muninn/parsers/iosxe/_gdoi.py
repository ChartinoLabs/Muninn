"""Shared identifiers and labeled fields in IOS-XE GDOI reports."""

import re
from collections.abc import Callable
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
            if not match or match[1] not in names or names[match[1]] in seen:
                raise ValueError(f"Invalid or duplicate GDOI field: {row}")
            key, value = match.groups()
            seen.add(names[key])
            if key in timers:
                value = re.sub(r" secs?$", "", value).rstrip()
                if present(value):
                    result[names[key]] = timer(value, row)
                continue
            if present(value):
                result[names[key]] = number(value, row) if key in numbers else value
    return result


def sid_groups(
    output: str, command: str, heading: str, read_group: Callable[[GdoiLines], _T]
) -> dict[str, _T]:
    """Read sender ID groups shared by the brief and detailed reports."""
    lines = GdoiLines(output, command.removesuffix(" detail") + r"(?: detail)?")
    groups: dict[str, _T] = {}
    while lines.rows:
        header = expect_header(lines, heading + r" Information for Group (\S+):")
        group = read_group(lines)
        if not group:
            raise ValueError(
                f"Missing sender ID information: {lines.next_line or header[0]}"
            )
        insert(groups, header[1], group, header[0])
    if not groups:
        raise ValueError("Missing sender ID groups")
    return groups


def sid_length(lines: GdoiLines, suffix: str = "") -> dict[str, str | int]:
    """Separate the SID length in bits from the parenthesized group size."""
    row = lines.take(rf"SID Length \(Group Size\){suffix}\s*:\s*(.*)")
    if not row or not present(row[1]):
        return {}
    size = re.fullmatch(r"(.+?)\s+bits\s+\((.+)\)", row[1])
    if not size:
        raise ValueError(f"Invalid SID length: {row[0]}")
    prefix = suffix.strip().lower() + "_" if suffix else ""
    result: dict[str, str | int] = {}
    if present(size[1]):
        result[prefix + "sid_length_bits"] = number(size[1], row[0])
    if present(size[2]):
        result[prefix + "group_size"] = size[2]
    return result
