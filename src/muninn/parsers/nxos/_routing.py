"""Shared section and field parsing for NX-OS routing output."""

import re
from collections.abc import Callable, Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
MISSING = r"(?i:-{1,3}|n/a|none|not set|unknown)"


def interface_name(value: str) -> str:
    """Expand NX-OS interface abbreviations."""
    return canonical_interface_name(value, os=OS.CISCO_NXOS)


def present(value: str | None) -> bool:
    """Check an optional column for a missing value."""
    return bool(value and not re.fullmatch(MISSING, value))


def lines_of(output: str) -> list[str]:
    """Strip blanks, initial command echoes, and a final prompt."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    while lines and re.fullmatch(
        r"(?:\S*[#>]\s*)?sh(?:ow)?\s+ip(?:v6)?\s+.+", lines[0], re.I
    ):
        lines.pop(0)
    if lines and re.fullmatch(r"[\w.:-]*(?:\([^)]+\))?[#>]", lines[-1]):
        lines.pop()
    return lines


def blocks(
    lines: list[str], header: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group rows under their headings, rejecting any orphaned rows."""
    current = None
    body: list[str] = []
    for line in lines:
        if match := header.fullmatch(line):
            if current:
                yield current, body
            current, body = match, []
        elif current:
            body.append(line)
        else:
            raise ValueError(f"Expected section heading, got {line!r}")
    if not current:
        raise ValueError("Missing routing section")
    yield current, body


def insert(entries: dict[str, _T], key: str, entry: _T, line: str) -> None:
    """Reject a repeated identifier within the same parent."""
    if key in entries:
        raise ValueError(f"Duplicate {key!r} in {line!r}")
    entries[key] = entry


def fields(
    lines: list[str], patterns: tuple[str, ...], **converters: Callable[[str], object]
) -> dict[str, object]:
    """Read named fields from optional rows, with per-field conversions."""
    result: dict[str, object] = {}
    for line in lines:
        for pattern in patterns:
            if match := re.fullmatch(pattern, line):
                break
        else:
            raise ValueError(f"Unrecognized routing row: {line!r}")
        for key, value in row_fields(match, **converters).items():
            insert(result, key, value, line)
    return result


def row_fields(
    match: re.Match[str], **converters: Callable[[str], object]
) -> dict[str, object]:
    """Convert named columns without losing the original row on errors."""
    result: dict[str, object] = {}
    for key, value in match.groupdict().items():
        if present(value):
            try:
                result[key] = converters.get(key, str)(value)
            except ValueError as exc:
                raise ValueError(f"Invalid {key} in {match[0]!r}") from exc
    return result
