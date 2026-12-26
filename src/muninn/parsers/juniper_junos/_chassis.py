"""Shared Junos chassis table and section handling."""

import re
from collections.abc import Mapping, Sequence
from textwrap import dedent
from typing import Annotated, NotRequired, TypedDict

from muninn.schema import SchemaDoc

PLACEHOLDER = r"(?i:-{1,3}|n/a|none|unknown|not set)"
TEMPERATURE = rf"(-?\d+|{PLACEHOLDER}) degrees C / (-?\d+|{PLACEHOLDER}) degrees F"
_PROMPT = r"\S+[>#]"

SlotNumber = Annotated[str, SchemaDoc("Slot number.")]
PlaneNumber = Annotated[str, SchemaDoc("Fabric plane number.")]
ComponentName = Annotated[str, SchemaDoc("Hardware component name.")]


def lines(output: str, echo: str) -> list[str]:
    """Remove command echoes, prompts, and common indentation, keeping columns."""
    rows = [line.rstrip() for line in output.splitlines() if line.strip()]
    prompt = rf"(?:{_PROMPT}|\{{[^{{}}]+\}})"
    while rows and re.fullmatch(
        rf"{prompt}|(?:{_PROMPT}\s*)?{echo}", rows[0].strip(), re.I
    ):
        rows.pop(0)
    while rows and re.fullmatch(prompt, rows[-1].strip()):
        rows.pop()
    return dedent("\n".join(rows)).splitlines()


def present(value: str) -> bool:
    """Check for a reported value in an optional column."""
    return bool(value) and not re.fullmatch(PLACEHOLDER, value)


class Temperature(TypedDict):
    """Temperature readings in the reported scales."""

    temperature_c: NotRequired[int]
    temperature_f: NotRequired[int]


def set_temperature(result: Temperature, celsius: str, fahrenheit: str) -> None:
    """Keep each scale independently when the other is unavailable."""
    if present(celsius):
        result["temperature_c"] = int(celsius)
    if present(fahrenheit):
        result["temperature_f"] = int(fahrenheit)


def columns_at(row: str, starts: Sequence[int]) -> list[str]:
    """Read a sparse line without moving values into blank columns."""
    return [
        row[start:end].strip()
        for start, end in zip(starts, (*starts[1:], len(row)), strict=True)
    ]


def check_new(entries: Mapping[str, object], key: str, line: str) -> None:
    """Reject a duplicate identifier before assigning its value."""
    if key in entries:
        raise ValueError(f"Duplicate {key!r} in row: {line}")


def blocks(
    rows: list[str], header: str, *, keep_indent: bool = False
) -> dict[str, list[str]]:
    """Group rows by the identifier in each section header."""
    groups: dict[str, list[str]] = {}
    current = None
    for row in rows:
        line = row.strip()
        if match := re.fullmatch(header, line):
            key = match[1]
            check_new(groups, key, line)
            current = groups[key] = []
        elif current is not None:
            current.append(row if keep_indent else line)
        else:
            raise ValueError(f"Expected section header: {line}")
    if not groups:
        raise ValueError("No sections found")
    return groups
