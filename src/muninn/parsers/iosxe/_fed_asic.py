"""Shared IOS-XE FED ASIC command prefixes and table validation."""

import re
from typing import Annotated

from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import CELL, add, cli_lines, is_placeholder
from muninn.schema import SchemaDoc

SWITCH = r"show platform hardware fed switch (?P<switch>[^\s|]+) "
MODE = r"show platform hardware fed (?P<mode>active|standby) "
Asic = Annotated[str, SchemaDoc("ASIC number.")]


def rows(output: str, *, aligned: bool = False) -> list[str]:
    """Discard table rules, preserving all headers and data for validation."""
    return [
        line
        for line in cli_lines(output, aligned=aligned)
        if not re.fullmatch(r"-{3,}|={3,}", line.strip())
    ]


def table(lines: list[str], header: str) -> list[str]:
    """Require the column names and at least one row."""
    if len(lines) < 2 or " ".join(lines[0].split()) != header:
        raise ValueError(f"Expected {header}, got: {lines[:2]}")
    return lines[1:]


def readings(
    line: str, start: int, positions: tuple[int, ...], *, left: bool = False
) -> list[str]:
    """Locate missing readings by column, allowing complete rows to overflow."""
    words = list(re.compile(CELL).finditer(line, start))
    if len(words) == len(positions):
        return [word[0] for word in words]
    if not words or len(words) > len(positions):
        raise ValueError(f"Invalid FED row: {line}")
    values = [""] * len(positions)
    for word in words:
        offset = word.start() if left else word.end()
        column = min(range(len(positions)), key=lambda i: abs(positions[i] - offset))
        if values[column] or abs(positions[column] - offset) > 4:
            raise ValueError(f"Misaligned FED row: {line}")
        values[column] = word[0]
    return values


def hex_fields(lines: list[str], pattern: str) -> dict[str, str]:
    """Read unique register or virtual bin fields without converting hex values."""
    fields: dict[str, str] = {}
    for line in lines:
        row = re.fullmatch(rf"{pattern}\s*(0x[\da-fA-F]+|{PLACEHOLDER})", line)
        if not row:
            raise ValueError(f"Invalid hexadecimal field: {line}")
        add(fields, row[1], row[2], line)
    if not fields:
        raise ValueError("Missing hexadecimal fields")
    return {k: v for k, v in fields.items() if not is_placeholder(v)}
