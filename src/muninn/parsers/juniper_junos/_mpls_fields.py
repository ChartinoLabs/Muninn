"""Line and field handling for Junos MPLS and related protocol output."""

import re
from functools import cache
from typing import get_type_hints

from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    insert as insert,
    interface_name,
    lines_for,
)


def junos_lines(output: str, command: str) -> list[str]:
    """Read unindented rows with a case-insensitive command echo."""
    return [line.strip() for line in lines_for(output, rf"(?i:{command})")]


@cache
def _field_types(schema: type) -> dict[str, object]:
    return get_type_hints(schema)


def store_fields(entry: dict[str, object], match: re.Match[str], schema: type) -> None:
    """Convert named groups according to their section, retaining text identifiers."""
    types = _field_types(schema)
    for field, raw in match.groupdict().items():
        if not populated(raw):
            continue
        kind = types[field]
        value: object = raw
        try:
            if field == "interface":
                value = interface_name(raw)
            elif kind is float:
                value = float(raw)
            elif kind is int or (kind == (int | str) and raw.isdecimal()):
                value = int(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid {field}: {match[0]}") from exc
        insert(entry, field, value, match[0])


def read_fields(
    entry: dict[str, object],
    line: str,
    patterns: tuple[re.Pattern[str], ...],
    schema: type,
) -> None:
    """Read a complete detail line or identify the unrecognized row."""
    for pattern in patterns:
        if match := pattern.fullmatch(line):
            store_fields(entry, match, schema)
            return
    raise ValueError(f"Unexpected detail line: {line}")
