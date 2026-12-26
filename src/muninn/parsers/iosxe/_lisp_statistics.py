"""Read LISP counters printed singly or in slash-separated groups."""

import re
from collections.abc import Mapping
from typing import cast

from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._security import Lines

from ._fields import counter_value


def read_counters(
    lines: Lines,
    section: Mapping[str, object],
    labels: Mapping[str, str | tuple[str, ...]],
) -> None:
    """Map each label to the fields in CLI order, including adjacent colons."""
    target = cast(dict[str, object], section)
    seen: set[str] = set()
    while lines.rows:
        label, sep, _ = lines.next_line.partition(":")
        if not sep or label not in labels:
            break
        if label in seen:
            raise ValueError(f"Duplicate counter: {lines.next_line}")
        seen.add(label)
        names = labels[label]
        keys = (names,) if isinstance(names, str) else names
        pattern = "/".join([f"({NUMBER})"] * len(keys))
        row = lines.expect(r"[^:]+:\s*" + pattern)
        for key, value in zip(keys, row.groups(), strict=True):
            if value.isdecimal():
                target[key] = int(value)
    if not seen:
        raise ValueError(f"Missing LISP counters: {lines.next_line}")


def counts(line: str, cells: list[str] | str, *keys: str) -> dict[str, int]:
    """Read a group of decimal counters without shifting placeholder columns."""
    if isinstance(cells, str):
        # A slash in N/A belongs to the cell, even in a slash-separated pair.
        row = re.fullmatch("/".join([f"({NUMBER})"] * len(keys)), cells)
        if not row:
            raise ValueError(f"Invalid counters: {line}")
        cells = list(row.groups())
    if len(cells) != len(keys):
        raise ValueError(f"Invalid counters: {line}")
    return {
        key: value
        for key, cell in zip(keys, cells, strict=True)
        if (value := counter_value(cell, line)) is not None
    }
