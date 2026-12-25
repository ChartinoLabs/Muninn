"""Shared sections of IOS-XE HSR ring listings."""

import re
from collections.abc import Callable
from typing import Annotated, TypeVar

from muninn.patterns import SEPARATOR_DASH_RE
from muninn.schema import SchemaDoc

from ._fields import add, blocks, cli_lines
from ._mpls import NUMBER

RingName = Annotated[str, SchemaDoc("HSR ring name.")]
T = TypeVar("T")


def rings(output: str, read: Callable[[list[str]], T]) -> dict[str, T]:
    """Parse each ring independently and reject repeated names."""
    lines = [
        line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)
    ]
    if not lines or lines[0] != "HSR-ring listing:":
        raise ValueError(f"Expected HSR ring listing: {lines[:1]}")
    result: dict[str, T] = {}
    for header, body in blocks(lines[1:], r"HSR-ring:\s*(\S+)"):
        if not body:
            raise ValueError(f"Missing ring data: {header[0]}")
        add(result, header[1], read(body), header[0])
    if not result:
        raise ValueError("No HSR rings")
    return result


def drop_count(lines: list[str], label: str) -> int | None:
    """Read the single filter drop counter in a ring section."""
    text = "\n".join(lines)
    if not (match := re.fullmatch(rf"{label} filter drop count\s*:\s*{NUMBER}", text)):
        raise ValueError(f"Invalid HSR drop counter: {text}")
    return int(match[1]) if match[1] else None
