"""Shared IOS-XE table conventions."""

import re

MISSING = r"(?i:-{1,3}|n/?a|none|unknown|not set)"
NUMBER = rf"(?:\d+|{MISSING})"


def output_lines(output: str, command: str) -> list[str]:
    """Remove only leading command echoes and a final IOS-XE prompt."""
    lines = [raw.rstrip() for raw in output.splitlines() if raw.strip()]
    if lines and re.fullmatch(r"[\w.-]+[#>]", lines[-1].strip()):
        lines.pop()
    echo = rf"(?:[\w.-]+[#>]\s*)?show (?:{command})"
    start = 0
    while start < len(lines) and re.fullmatch(echo, lines[start].strip(), re.I):
        start += 1
    return lines[start:]


def is_placeholder(value: str) -> bool:
    """Recognize missing values without treating numeric zero as missing."""
    return value.casefold() in {"", "-", "--", "---", "na", "n/a", "none"}


def is_unset(value: str) -> bool:
    """Include explicit unknowns for fields where they indicate missing data."""
    return is_placeholder(value) or value.casefold() in {"unknown", "not set"}
