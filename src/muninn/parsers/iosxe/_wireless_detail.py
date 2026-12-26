"""Labeled settings in wireless policy, radio, and client detail reports."""

import re
from collections.abc import Callable
from typing import TypeAlias

from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._security import Lines

Field: TypeAlias = str | tuple[str, Callable[[str], object]]


def present(value: str) -> bool:
    """Exclude unconfigured names and other unavailable values."""
    return not is_unset(value) and value.casefold() not in {
        "not applicable",
        "not configured",
    }


def quantity(unit: str) -> Callable[[str], int | None]:
    """Read a signed quantity in its printed unit."""

    def convert(value: str) -> int | None:
        if not present(value.removesuffix(unit).strip()):
            return None
        match = re.fullmatch(rf"(-?\d+)\s+{re.escape(unit)}", value)
        if not match:
            raise ValueError(value)
        return int(match[1])

    return convert


def number_or_text(value: str) -> int | str:
    """Retain named VLANs and textual timer states."""
    return int(value) if value.isdecimal() else value


def split_list(value: str) -> list[str]:
    """Separate the comma-delimited entries of a single field."""
    items = [item.strip() for item in value.split(",")]
    if not all(items):
        raise ValueError(value)
    return items


def read_setting(
    line: str, labels: dict[str, Field], values: dict, seen: set[str]
) -> None:
    """Validate a labeled setting, including a repeated label with no value."""
    label, sep, raw = line.partition(":")
    spec = labels.get(label.strip())
    if not sep or spec is None:
        raise ValueError(f"Unexpected wireless setting: {line}")
    key, convert = (spec, str) if isinstance(spec, str) else spec
    if key in seen:
        raise ValueError(f"Repeated wireless setting: {line}")
    seen.add(key)
    value = raw.strip()
    if present(value):
        try:
            converted = convert(value)
            if converted is not None:
                values[key] = converted
        except ValueError as exc:
            raise ValueError(f"Invalid wireless setting: {line}") from exc


def settings(lines: Lines, labels: dict[str, Field]) -> dict:
    """Read a contiguous set of known fields up to the next section."""
    values: dict = {}
    seen: set[str] = set()
    while lines.next_line and lines.next_line.partition(":")[0].strip() in labels:
        read_setting(lines.rows.popleft(), labels, values, seen)
    return values
