"""Terminal framing for ASA reports, including multi-context prompts."""

import re

from muninn.parsers.iosxe._fields import cli_lines as _cli_lines

_PROMPT = r"[\w./-]+(?:\([\w-]+\))?[#>]"


def cli_lines(output: str, *, aligned: bool = False) -> list[str]:
    """Keep column spacing while stripping command echoes and trailing prompts."""
    rows = _cli_lines(output, aligned=True)
    while rows and re.fullmatch(
        rf"(?:{_PROMPT}\s*)?sho(?:w)?\s+.+", rows[0].strip(), re.I
    ):
        rows.pop(0)
    if rows and re.fullmatch(_PROMPT, rows[-1].strip()):
        rows.pop()
    return rows if aligned else [row.lstrip() for row in rows]


def counters(keys: tuple[str, ...], *values: str | None) -> dict[str, int]:
    """Convert matched NUMBER columns without shifting missing values."""
    return {
        key: int(value)
        for key, value in zip(keys, values, strict=True)
        if value and value.isdecimal()
    }
