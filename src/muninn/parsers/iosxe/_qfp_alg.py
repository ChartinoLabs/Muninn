"""Counter groups in IOS-XE QFP ALG statistics."""

import re
from typing import Annotated

from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER
from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

Counter = Annotated[str, SchemaDoc("Counter label as printed by the ALG.")]
Resource = Annotated[str, SchemaDoc("Memory resource name.")]


def alg_lines(output: str, protocol: str) -> Lines:
    """Remove an optional ALG statistics command echo and closing prompt."""
    return Lines(
        output,
        "show platform hardware qfp active feature "
        rf"alg statistics {protocol}(?: clear)?",
    )


def group(row: str, fields: str) -> dict[str, int]:
    """Read a comma-separated group with or without colons before the counts."""
    values: dict[str, int] = {}
    seen: set[str] = set()
    for item in fields.split(","):
        match = re.fullmatch(
            rf"([A-Za-z]+(?: [A-Za-z]+)*):?\s+({NUMBER})", item.strip()
        )
        if not match or match[1] in seen:
            raise ValueError(f"Invalid or repeated ALG counter: {row}")
        seen.add(match[1])
        if match[2].isdecimal():
            values[match[1]] = int(match[2])
    return values


def memory(lines: Lines) -> dict[str, dict[str, int]]:
    """Read one row per memory resource."""
    resources: dict[str, dict[str, int]] = {}
    while row := lines.take(r"(.+?)\s+-\s+(.+)"):
        add(resources, row[1], group(row[0], row[2]), row[0])
    if not resources:
        raise ValueError(f"Missing memory counters: {lines.next_line}")
    return resources
