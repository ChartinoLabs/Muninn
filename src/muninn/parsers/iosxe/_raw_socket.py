"""Read the titled IOS-XE raw-socket TCP tables."""

import re
from bisect import bisect_right
from collections.abc import Iterator
from itertools import pairwise

from muninn.os import OS
from muninn.parsers.iosxe._fields import CELL, cli_lines, counter_value, is_placeholder
from muninn.patterns import INTERFACE_NAME
from muninn.utils import canonical_interface_name

_INTERFACE = re.compile(rf"{INTERFACE_NAME}|\d+/\d+/\d+")


def _logical_rows(lines: list[str]) -> Iterator[str]:
    """Join an indented continuation after a wrapped interface or VRF."""
    pending = ""
    for line in lines:
        indent = len(line) - len(line.lstrip())
        if pending and indent >= len("Interface") and len(pending.split()) in (1, 3):
            pending = pending.ljust(indent - 1) + " " + line.lstrip()
        else:
            if pending:
                yield pending
            pending = line
    yield pending


def _cells(line: str, columns: list[re.Match[str]]) -> list[str]:
    """Use the gaps between headings to locate omitted cells in sparse rows."""
    tokens = list(re.finditer(CELL, line))
    if len(tokens) < 3:
        raise ValueError(f"Incomplete TCP row: {line}")
    # A blank VRF leaves a wide gap even if the interface pushes the row right.
    if (
        columns[2][0] == "vrf_name"
        and len(tokens) == len(columns) - 1
        and tokens[2].start() - tokens[1].start()
        >= columns[3].start() - columns[1].start()
    ):
        values = [token[0] for token in tokens]
        values.insert(2, "")
        return values
    tty = columns[1].start()
    if (
        len(tokens) < len(columns)
        and tokens[0].end() > tty
        and tokens[0].end() <= columns[1].end()
        and line[tty : tokens[0].end()].isdecimal()
        and _INTERFACE.fullmatch(line[:tty].strip())
    ):
        # An interface can fill the first column right up to the TTY.
        line = line[:tty] + " " + line[tty:]
        tokens = list(re.finditer(CELL, line))
    if len(tokens) >= len(columns):
        return [token[0] for token in tokens]
    boundaries = [a.end() + b.start() for a, b in pairwise(columns)]
    values = [""] * len(columns)
    for token in tokens:
        index = bisect_right(boundaries, token.start() + token.end())
        if values[index]:
            raise ValueError(f"Misaligned TCP row: {line}")
        values[index] = token[0]
    return values


def rows(output: str, title: str, heading: str) -> Iterator[tuple[str, list[str]]]:
    """Locate blank VRF cells without shifting numeric VRF names into counters."""
    lines = cli_lines(output, aligned=True)
    if not lines or lines[0].strip("- ") != title:
        raise ValueError(f"Expected {title}: {lines[:1]}")
    if len(lines) < 2 or " ".join(lines[1].split()) != heading:
        raise ValueError(f"Expected {heading}: {lines[1:2]}")
    if len(lines) == 2:
        raise ValueError(f"No rows under {title}")

    columns = list(re.finditer(r"\S+", lines[1]))
    for line in _logical_rows(lines[2:]):
        values = [
            cell if cell.strip("-") and not is_placeholder(cell) else ""
            for cell in _cells(line, columns)
        ]
        if len(values) != len(columns) or not _INTERFACE.fullmatch(values[0]):
            raise ValueError(f"Invalid {title} row: {line}")
        values[0] = canonical_interface_name(values[0], os=OS.CISCO_IOSXE)
        yield line, values


def numbers(line: str, **cells: str) -> dict[str, int]:
    """Read reported numeric fields, retaining zero counts and port numbers."""
    return {
        name: value
        for name, cell in cells.items()
        if (value := counter_value(cell, line)) is not None
    }
