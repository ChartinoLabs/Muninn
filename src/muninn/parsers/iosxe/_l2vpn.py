"""Common IOS-XE L2VPN tables and identifiers."""

import re
from collections.abc import Iterator
from typing import Annotated, TypeVar

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME_RE
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

from ._mpls import MplsLines

VcId = Annotated[str, SchemaDoc("Virtual circuit ID.")]
Entry = TypeVar("Entry")


def interface(name: str) -> str:
    """Expand an IOS-XE interface name."""
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def insert(entries: dict[str, Entry], key: str, entry: Entry, row: str) -> None:
    """Reject a repeated identifier with its original row."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {row}")
    entries[key] = entry


def interface_row(lines: MplsLines, starts: list[int]) -> str:
    """Rejoin an interface that fills the first column and wraps."""
    line = lines.take(r".+")[0]
    if len(line) >= starts[1] - 1 and INTERFACE_NAME_RE.fullmatch(line):
        if not lines.raw.startswith(" "):
            raise ValueError(f"Missing continuation for {line}")
        rest = lines.take(r".+")[0]
        return line + " " + rest
    return line


def match_columns(
    pattern: re.Pattern[str], line: str, starts: list[int]
) -> re.Match[str]:
    """Use column boundaries for sparse rows, retaining shifted complete rows."""
    match = pattern.fullmatch(line)
    if not match and " " in line:
        fields = [
            line[start:end].strip() or "-"
            for start, end in zip(starts, [*starts[1:], len(line)], strict=True)
        ]
        match = pattern.fullmatch(" ".join(fields))
    if not match:
        raise ValueError(f"Invalid table row: {line}")
    return match


def table(output: str, header: str) -> Iterator[tuple[str, list[int]]]:
    """Read the data after a column heading and dashed rule."""
    rows = MplsLines(output)
    while rows.line and not rows.accept(header):
        rows.take(r".+")
    divider = rows.take(r"-+(?:\s+-+)+")
    starts = [m.start() for m in re.finditer("-+", divider[0])]
    while rows.line:
        yield interface_row(rows, starts), starts
