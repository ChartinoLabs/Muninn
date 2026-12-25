"""Wrapped names and optional numeric columns in IOS-XR system tables."""

import re

from muninn.parsers.cisco_iosxr._cli_lines import Lines, placeholder


def table_row(lines: Lines, prefix: str) -> str:
    """Join a name printed alone with its indented columns."""
    line = lines.require(".+")[0]
    if re.fullmatch(prefix, line) and lines.indent:
        return (line + " ").ljust(lines.indent) + lines.require(".+")[0]
    return line


def columns(line: str, *starts: int) -> list[str]:
    """Split an aligned row at column starts, preserving blank cells."""
    return [
        line[a:b].strip() for a, b in zip((0, *starts), (*starts, None), strict=True)
    ]


def integers(line: str, **values: str) -> dict[str, int]:
    """Omit unreported counts and identify the whole row on invalid input."""
    result = {}
    for key, value in values.items():
        if not value or placeholder(value):
            continue
        if not value.isdecimal():
            raise ValueError(line)
        result[key] = int(value)
    return result
