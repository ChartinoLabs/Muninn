"""Read FortiOS CLI lines and keyed entries."""

import re
from typing import Annotated, TypeVar

from muninn.parsers._fields import populated, unwrap_names
from muninn.schema import SchemaDoc

VdomName = Annotated[str, SchemaDoc("Virtual domain name.")]
# A slash can also be the separator between two counters.
COUNTER = r"(?i:\d+|--?|n/a|none|unknown|not set)"
_T = TypeVar("_T")


def lines(output: str, *, unwrap: bool = False) -> list[str]:
    """Remove FortiGate prompts and command echoes only at the boundaries."""
    rows = [line.rstrip() for line in output.splitlines() if line.strip()]
    prompt = r"[^\s#]+(?:\s+\([^)]+\))?\s*#"
    if rows and re.fullmatch(
        rf"{prompt}(?:\s*(?:get|diagnose|execute|fnsysctl)\s+.+)?", rows[0].strip()
    ):
        rows.pop(0)
    if rows and re.fullmatch(prompt, rows[-1].strip()):
        rows.pop()
    if unwrap:
        rows = unwrap_names(rows)
    return [row.strip() for row in rows]


def match_row(pattern: str, line: str) -> re.Match[str]:
    """Require a complete row and identify malformed CLI output."""
    match = re.fullmatch(pattern, line)
    if not match:
        raise ValueError(f"Unexpected FortiOS row: {line}")
    return match


def insert(entries: dict[str, _T], key: str, entry: _T, line: str) -> None:
    """Keep distinct printed identifiers without overwriting an earlier row."""
    if key in entries or not populated(key):
        raise ValueError(f"Repeated or missing identifier: {line}")
    entries[key] = entry


def number(value: str, line: str) -> int:
    """Read an integer counter with the original row in any error."""
    if not value.isdecimal():
        raise ValueError(f"Invalid counter: {line}")
    return int(value)


def read_fields(
    entry: dict, schema: type, keys: tuple[str, ...], values: tuple, line: str
) -> None:
    """Keep reported scalar values and validate numeric columns."""
    for key, value in zip(keys, values, strict=True):
        if not populated(value):
            continue
        kind = schema.__annotations__[key]
        if kind is int:
            value = number(value, line)
        elif kind is float:
            if not re.fullmatch(r"\d+(?:\.\d+)?", value):
                raise ValueError(f"Invalid measurement: {line}")
            value = float(value)
        insert(entry, key, value, line)


def read_row(
    entry: dict, schema: type, patterns: dict[str, tuple[str, ...]], line: str
) -> bool:
    """Read the first matching set of scalar fields, omitting placeholders."""
    for pattern, keys in patterns.items():
        if match := re.fullmatch(pattern, line):
            read_fields(entry, schema, keys, match.groups(), line)
            return True
    return False
