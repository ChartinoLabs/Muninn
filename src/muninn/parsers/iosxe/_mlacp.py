"""Labeled configuration and state sections in multi-chassis LACP reports."""

from collections.abc import Callable

from ._fields import add
from ._lag import present

Fields = dict[str, tuple[str, Callable[[str], object]]]


def read_setting(line: str, labels: Fields, section: dict) -> None:
    """Read a labeled field within its local or peer section."""
    label, sep, value = line.partition(":")
    if not sep or label not in labels:
        raise ValueError(f"Invalid multi-chassis LACP field: {line}")
    key, convert = labels[label]
    value = value.strip()
    if not present(value):
        return
    try:
        parsed = convert(value)
    except ValueError as error:
        raise ValueError(f"Invalid multi-chassis LACP value: {line}") from error
    add(section, key, parsed, line)
