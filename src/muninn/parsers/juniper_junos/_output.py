"""Read Junos command output and validate table rows."""

import re
from collections.abc import Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.utils import canonical_interface_name

PLACEHOLDER = r"(?i:--?|n/a|none|unknown|not set)"
NUMBER = rf"(?:\d+|{PLACEHOLDER})"

_T = TypeVar("_T")
_ROLE = re.compile(r"\{(?:master|primary)(?::\S+)?\}")
_TERMINAL = re.compile(r"[^\s>#]*\s*[>#]")
_USER_PROMPT = re.compile(r"\S+@[^> ]+>")


def interface_name(value: str) -> str:
    """Keep Junos interface names in their native form."""
    return canonical_interface_name(value, os=OS.JUNIPER_JUNOS)


def lines_for(
    output: str, command: str, *, terminal: re.Pattern[str] = _TERMINAL
) -> list[str]:
    """Strip boundary prompts and the initial command echo, keeping column offsets."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    while lines and (
        _ROLE.fullmatch(lines[0].strip()) or terminal.fullmatch(lines[0].strip())
    ):
        lines.pop(0)
    if lines and re.fullmatch(
        rf"(?:\S*\s*[>#]\s*)?(?:{command})", " ".join(lines[0].split())
    ):
        lines.pop(0)
    while lines and (
        _ROLE.fullmatch(lines[-1].strip()) or terminal.fullmatch(lines[-1].strip())
    ):
        lines.pop()
    return lines


def output_lines(output: str, command: str, *, indent: bool = False) -> list[str]:
    """Require data and avoid treating a filename ending in # or > as a prompt."""
    lines = lines_for(output, command, terminal=_USER_PROMPT)
    if not lines:
        raise ValueError("Missing Junos output")
    return lines if indent else [line.strip() for line in lines]


def table_rows(lines: list[str], header: str) -> list[str]:
    """Check the column heading before reading a table."""
    if not lines or " ".join(lines[0].split()) != header:
        raise ValueError(f"Expected {header}, got {lines[:1]}")
    if len(lines) == 1:
        raise ValueError(f"No rows under {header}")
    return lines[1:]


def match_row(pattern: re.Pattern[str], line: str) -> re.Match[str]:
    """Require the entire row to match and identify an unreadable row."""
    match = pattern.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid row: {line}")
    return match


def _aligned_values(line: str, ends: list[int]) -> list[str]:
    """Match right-aligned values to heading ends, including blank columns."""
    positions = {m.end(): m[0] for m in list(re.finditer(r"\S+", line))[1:]}
    if not positions.keys() <= set(ends):
        raise ValueError(f"Misaligned columns: {line}")
    return [positions.get(end, "-") for end in ends]


def match_usage_row(
    pattern: re.Pattern[str], line: str, header: str, count: int
) -> re.Match[str]:
    """Recover blank, right-aligned usage columns between a name and a suffix."""
    if row := pattern.fullmatch(line):
        return row
    ends = [m.end() for m in re.finditer(r"\S+", header)][1 : count + 1]
    prefix = line[: ends[-1]]
    if not prefix.strip() or not line[ends[-1] :].startswith(" "):
        raise ValueError(f"Invalid row: {line}")
    name = prefix.split()[0]
    padded = " ".join([name, *_aligned_values(prefix, ends)])
    row = pattern.fullmatch(padded + line[ends[-1] :])
    if not row:
        raise ValueError(f"Invalid row: {line}")
    return row


def counter_row(
    line: str, header: str, fields: tuple[str, ...]
) -> tuple[str, dict[str, int]]:
    """Read a name and right-aligned counts, retaining gaps in sparse rows."""
    name, *values = line.split()
    if not values or len(values) > len(fields):
        raise ValueError(f"Invalid counter row: {line}")
    if len(values) < len(fields):
        ends = [m.end() for m in re.finditer(r"\S+", header)][-len(fields) :]
        values = _aligned_values(line, ends)
    return name, counters(line, values, fields)


def insert(entries: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Reject duplicate identifiers before inserting a row."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {line}")
    entries[key] = value


def number(value: str, line: str) -> int:
    """Read a numeric value with the full offending row in errors."""
    if not value.isdecimal():
        raise ValueError(f"Invalid counter: {line}")
    return int(value)


def counters(line: str, values: list[str], fields: tuple[str, ...]) -> dict[str, int]:
    """Read a fixed number of counter columns, allowing missing values."""
    if len(values) != len(fields):
        raise ValueError(f"Wrong counter column count: {line}")
    return {
        key: number(value, line)
        for key, value in zip(fields, values, strict=True)
        if populated(value)
    }


def blocks(
    lines: list[str], header: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Match section headings without losing indentation in the data rows."""
    current = None
    rows: list[str] = []
    for line in lines:
        if match := header.fullmatch(line.strip()):
            if current:
                yield current, rows
            current, rows = match, []
        elif current:
            rows.append(line)
        else:
            raise ValueError(f"Unexpected line before heading: {line}")
    if current:
        yield current, rows


def sections(
    lines: list[str], pattern: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Require at least one section for system and firewall reports."""
    if not lines:
        raise ValueError("Missing section heading")
    return blocks(lines, pattern)
