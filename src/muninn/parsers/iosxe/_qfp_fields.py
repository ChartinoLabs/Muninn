"""Read the labeled scalar fields in IOS-XE QFP reports."""

import re
from collections.abc import Iterable
from typing import TypeVar, cast, get_type_hints

from muninn.parsers.iosxe._fields import counter_value, is_placeholder

_Section = TypeVar("_Section")
# Several fields can share a line. A value can itself contain colons (IPv6).
_PAIR = re.compile(r"([^:,]+?)\s*:\s*((?i:not set)\b|[^\s,]*)(?:\s*,\s*|\s+|$)")


def _key(label: str) -> str:
    return re.sub(r"[\s()]+", "_", label.lower()).strip("_")


def flag(value: str) -> bool | str:
    """Keep unrecognized states and convert explicit yes/no and true/false flags."""
    return {"yes": True, "no": False, "true": True, "false": False}.get(
        value.lower(), value
    )


def fields(rows: Iterable[str], schema: type[_Section]) -> _Section:
    """Read a block of label/value pairs, using the section's scalar field types."""
    kinds = get_type_hints(schema)
    result: dict[str, object] = {}
    seen: set[str] = set()
    for row in rows:
        pos = 0
        while match := _PAIR.match(row, pos):
            pos = match.end()
            key = _key(match[1])
            kind = kinds.get(key)
            if key in seen or kind not in (str, int, bool | str):
                raise ValueError(f"Invalid or duplicate QFP field: {row}")
            seen.add(key)
            value = match[2]
            if is_placeholder(value):
                continue
            # A blank value can be followed immediately by the next label.
            following = _PAIR.match(row, match.start(2))
            if following and _key(following[1]) in kinds:
                pos = match.start(2)
                continue
            if kind is int:
                result[key] = counter_value(value, row)
            else:
                result[key] = value if kind is str else flag(value)
        if pos != len(row):
            raise ValueError(f"Invalid QFP row: {row}")
    return cast(_Section, result)
