"""Read fixed-width IOS-XE platform software rows with wrapped first columns."""

import re
from collections.abc import Iterator

from ._fields import sparse_row


def platform_row(
    line: str,
    rows: Iterator[str],
    pattern: re.Pattern[str],
    gaps: tuple[int, ...],
    name: str = r"\S+",
) -> re.Match[str]:
    """Keep full rows intact. Locate blank cells relative to the continuation."""
    if match := pattern.fullmatch(line.strip()):
        return match
    if len(line) >= gaps[0] - 1 and re.fullmatch(name, line):
        tail = next(rows, "")
        if not tail.startswith(" "):
            raise ValueError(f"Missing continuation after {line}: {tail}")
        gaps = tuple(len(line) + 1 + gap for gap in gaps)
        line += " " + tail
    match = pattern.fullmatch(sparse_row(line, gaps).strip())
    if not match:
        raise ValueError(f"Invalid platform table row: {line}")
    return match
