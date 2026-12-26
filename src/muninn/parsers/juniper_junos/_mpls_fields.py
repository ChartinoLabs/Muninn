"""Line and field handling for Junos MPLS and related protocol output."""

import re
from functools import cache
from typing import TypeVar, get_type_hints

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
_TERMINAL = r"[^\s#>]*[>#]"
_PROMPT = re.compile(r"\{(?:master|primary)(?::\S+)?\}")


def junos_lines(output: str, command: str) -> list[str]:
    """Remove blank lines, surrounding role prompts, and an optional command echo."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if lines and _PROMPT.fullmatch(lines[0]):
        lines.pop(0)
    if lines and re.fullmatch(_TERMINAL, lines[0]):
        lines.pop(0)
    if lines and re.fullmatch(
        rf"(?:{_TERMINAL}\s*)?{command}", lines[0], re.IGNORECASE
    ):
        lines.pop(0)
    if lines and re.fullmatch(_TERMINAL, lines[-1]):
        lines.pop()
    if lines and _PROMPT.fullmatch(lines[-1]):
        lines.pop()
    return lines


def insert(entries: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Keep each printed identifier unique within its parent."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {line}")
    entries[key] = value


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
                value = canonical_interface_name(raw, os=OS.JUNIPER_JUNOS)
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
