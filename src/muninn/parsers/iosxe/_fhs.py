"""Shared CLI boundaries and missing values for IOS-XE first-hop security."""

import re

from muninn.parsers.iosxe._security import Lines

MISSING = r"(?i:--?|n/a|none|not set|unknown)"
NUMBER = rf"(?:\d+|{MISSING})"
_PROMPT = r"[\w.-]+[>#]"


def present(value: str | None) -> bool:
    """Keep meaningful words, including the NDP message name NA."""
    return bool(value and not re.fullmatch(MISSING, value))


def report_lines(output: str, command: str) -> Lines:
    """Remove an initial command echo and a final prompt only."""
    lines = Lines(output)
    lines.take(rf"(?i)(?:{_PROMPT}\s*)?(?:{command})")
    if lines.rows and re.fullmatch(_PROMPT, lines.rows[-1]):
        lines.rows.pop()
    if not lines.rows:
        raise ValueError("Missing report after CLI prompt")
    return lines


def counts(values: dict[str, str]) -> dict[str, int]:
    """Omit missing counts after checking all keys for duplicates."""
    return {key: int(value) for key, value in values.items() if value.isdecimal()}
