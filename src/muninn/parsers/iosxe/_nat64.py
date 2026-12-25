"""Shared readers for wrapped IOS-XE NAT64 and NAT66 tables."""

import re
from collections.abc import Iterator
from typing import TypeVar

from muninn.parsers.iosxe._columns import is_placeholder
from muninn.parsers.iosxe._command_output import command_body

MISSING = r"(?i:-{1,3}|n/?a|none|unknown|not set)"
NUMBER = rf"(?:\d+|{MISSING})"
FLAG = rf"(?:{MISSING}|[A-Za-z][\w-]*)"
IPV6_ADDRESS = r"[0-9a-fA-F]*:[0-9a-fA-F:.]+"
IPV6_PREFIX = rf"{IPV6_ADDRESS}/\d+"

_T = TypeVar("_T")


def missing(value: str | None) -> bool:
    """Recognize unreported NAT fields, including textual placeholders."""
    return (
        value is None
        or is_placeholder(value)
        or value.casefold() in {"unknown", "not set"}
    )


def numbers(**values: str | None) -> dict[str, int]:
    """Keep reported counts and identifiers, including zero."""
    return {
        key: int(value) for key, value in values.items() if value and not missing(value)
    }


def flags(**values: str | None) -> dict[str, bool | str]:
    """Translate explicit flags and retain unfamiliar state words."""
    states = {"true": True, "false": False}
    return {
        key: states.get(value.casefold(), value)
        for key, value in values.items()
        if value and not missing(value)
    }


def prefix_flags(row: re.Match[str], **values: str | None) -> dict[str, bool | str]:
    """Require a recognizable flag when the trailing prefix column is blank."""
    states = flags(**values)
    if row.groups()[-1] is None and not any(
        isinstance(v, bool) for v in states.values()
    ):
        raise ValueError(f"Invalid NAT64 prefix row: {row[0]}")
    return states


def table_lines(
    output: str, *headings: str, wrap_before: str | None = None
) -> Iterator[str]:
    """Skip blank lines and exact column headings, including repeated headers."""
    body = command_body(output, r"sh(?:ow)? nat6[46] [^|]+")
    if wrap_before:
        body = re.sub(rf"\r?\n[ \t]*(?={wrap_before})", " ", body)
    for raw in body.splitlines():
        line = raw.strip()
        if line and " ".join(line.split()) not in headings:
            yield line


def match_row(pattern: re.Pattern[str], line: str) -> re.Match[str]:
    """Require a full row so unexpected columns cannot disappear."""
    match = pattern.fullmatch(line)
    if not match:
        raise ValueError(f"Unexpected NAT row: {line}")
    return match


def continuation(
    lines: Iterator[str], first: str, pattern: re.Pattern[str]
) -> re.Match[str]:
    """Read one required continuation, identifying incomplete wrapped rows."""
    line = next(lines, None)
    if line is None:
        raise ValueError(f"Incomplete NAT row: {first}")
    match = pattern.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid NAT continuation after {first}: {line}")
    return match


def insert(entries: dict[str, _T], key: str, entry: _T, line: str) -> None:
    """Reject a repeated identifier instead of replacing the earlier row."""
    if key in entries:
        raise ValueError(f"Duplicate NAT entry: {line}")
    entries[key] = entry
