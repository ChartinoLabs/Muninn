"""Shared IOS-XE AppQoE and proxy report formats."""

import re
from collections.abc import Iterable
from typing import Annotated, get_type_hints

from muninn.schema import SchemaDoc

from ._fields import counter_value, is_placeholder
from ._security import PLACEHOLDER, Lines

PERCENT = rf"(?:(\d+)%|{PLACEHOLDER}%?)"

ServiceGroup = Annotated[str, SchemaDoc("Service group number.")]
NodeGroup = Annotated[str, SchemaDoc("Service node group name.")]
NodeAddress = Annotated[str, SchemaDoc("Service node IP address.")]
Optimizer = Annotated[str, SchemaDoc("Application optimizer name.")]


def banner(output: str, command: str, title: str) -> Lines:
    """Read the report title between two separator lines."""
    lines = Lines(output, command)
    lines.expect("=+")
    lines.expect(re.escape(title))
    lines.expect("=+")
    return lines


def field_name(label: str) -> str:
    """Keep direction and thresholds when converting labels to snake case."""
    label = (
        label.replace("->", " to ").replace("<", " below ").replace("w/o", "without")
    )
    return re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")


def counters(rows: Iterable[str], schema: type, *, prefix: str = "") -> dict[str, int]:
    """Read known integer fields, including labels with embedded colons."""
    fields = get_type_hints(schema)
    seen: set[str] = set()
    result: dict[str, int] = {}
    for line in rows:
        label, sep, value = line.removeprefix(prefix).rpartition(":")
        key = field_name(label)
        if not sep or fields.get(key) is not int or key in seen:
            raise ValueError(f"Unexpected or duplicate counter: {line}")
        seen.add(key)
        if (count := counter_value(value.strip(), line)) is not None:
            result[key] = count
    if not seen:
        raise ValueError("Missing counters")
    return result


def flag(value: str, row: str) -> bool:
    """Interpret explicit yes/no and true/false flags."""
    if value.casefold() in {"y", "yes", "true"}:
        return True
    if value.casefold() in {"n", "no", "false"}:
        return False
    raise ValueError(f"Invalid flag: {row}")


def _measurement(key: str, value: str, unit: str, row: str) -> tuple[str, str]:
    """Keep the printed unit on a DRE quantity without converting it."""
    suffix = {"%": "percent", "seconds?": "seconds"}.get(unit, unit.lower())
    if is_placeholder(value) or (unit == "seconds?" and value.casefold() == "never"):
        return key + "_" + suffix, value
    match = re.fullmatch(rf"(.+?)\s*{unit}", value)
    if not match:
        raise ValueError(f"Unexpected unit: {row}")
    return key + "_" + suffix, match[1]


def properties(
    lines: Lines, schema: type, units: dict[str, str] | None = None
) -> dict[str, object]:
    """Consume the scalar fields of one section, stopping at its next heading."""
    types = get_type_hints(schema)
    result: dict[str, object] = {}
    seen: set[str] = set()
    while lines.rows:
        label, sep, value = lines.next_line.partition(":")
        key = field_name(label.replace("%", "percent"))
        if sep and units and key in units:
            key, value = _measurement(key, value.strip(), units[key], lines.next_line)
        kind = types.get(key)
        if not sep or kind not in {int, str, bool, int | str}:
            break
        row = lines.rows.popleft()
        if key in seen:
            raise ValueError(f"Duplicate property: {row}")
        seen.add(key)
        value = value.strip()
        if is_placeholder(value):
            continue
        if kind is bool:
            result[key] = flag(value, row)
        elif kind is int or (kind == int | str and value.casefold() != "never"):
            result[key] = counter_value(value, row)
        else:
            result[key] = value
    if not seen:
        raise ValueError(
            f"Expected properties, got: {lines.next_line or 'end of output'}"
        )
    return result
