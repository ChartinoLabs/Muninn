"""Read the titled, dash-delimited tables in SR OS router output."""

import re
from collections.abc import Container, Iterator

from muninn.os import OS
from muninn.patterns import IPV4_ADDRESS
from muninn.utils import canonical_interface_name


def is_placeholder(value: str) -> bool:
    """Identify unreported table values."""
    return value.casefold() in {"-", "--", "n/a", "none", "not set", "unknown"}


def match_row(pattern: str, line: str) -> re.Match[str]:
    """Require the entire row to match, including any continuation columns."""
    match = re.fullmatch(pattern, line.strip())
    if not match:
        raise ValueError(f"Unexpected row: {line}")
    return match


def read_number(value: str, line: str) -> int:
    """Keep the offending row in errors for optional numeric columns."""
    if not value.isdecimal():
        raise ValueError(f"Invalid number in row: {line}")
    return int(value)


def address_line(lines: list[str]) -> str | None:
    """Read a single optional IPv4 address on its own continuation line."""
    if len(lines) > 1:
        raise ValueError(f"Extra address row: {lines[1]}")
    if not lines or is_placeholder(lines[0].strip()):
        return None
    return match_row(IPV4_ADDRESS, lines[0])[0]


def data_lines(output: str) -> list[str]:
    """Remove table rules and blank lines, keeping continuation indentation."""
    return [
        line.rstrip()
        for line in output.splitlines()
        if line.strip() and not re.fullmatch(r"={3,}|-{3,}", line.strip())
    ]


def after_headings(lines: list[str], columns: tuple[str, ...]) -> list[str]:
    """Check each heading line before returning the data below it."""
    for index, expected in enumerate(columns):
        if index >= len(lines):
            raise ValueError(f"Missing heading: {expected}")
        if lines[index].split() != expected.split():
            raise ValueError(f"Unexpected heading: {lines[index]}")
    return lines[len(columns) :]


def read_table(
    lines: list[str],
    title: str,
    columns: tuple[str, ...],
    footer: str = r"Interfaces\s*:\s*(\d+)",
) -> tuple[re.Match[str], list[str], re.Match[str]]:
    """Read the title and totals, checking each line of the column headings."""
    if len(lines) < len(columns) + 2:
        raise ValueError(f"Incomplete table: {lines}")
    heading = match_row(title, lines[0])
    rows = after_headings(lines[1:-1], columns)
    totals = match_row(footer, lines[-1])
    if not rows and int(totals[1]):
        raise ValueError(f"Missing rows for {lines[-1]}")
    return heading, rows, totals


def records(rows: list[str]) -> Iterator[tuple[str, list[str]]]:
    """Group each left-aligned row with its indented continuation lines."""
    start = 0
    while start < len(rows):
        if rows[start][0].isspace():
            raise ValueError(f"Unexpected continuation: {rows[start]}")
        end = start + 1
        while end < len(rows) and rows[end][0].isspace():
            end += 1
        yield rows[start], rows[start + 1 : end]
        start = end


def interface_name(row: re.Match[str], interfaces: Container[str]) -> str:
    """Check the first column for duplicate interface names."""
    name = canonical_interface_name(row[1], os=OS.NOKIA_SROS)
    if name in interfaces:
        raise ValueError(f"Duplicate interface: {row.string}")
    return name
