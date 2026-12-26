"""Read named columns from IOS-XE subscriber and tunnel reports."""

import re

from muninn.os import OS
from muninn.utils import canonical_interface_name

from ._cli import NUMBER
from ._fields import is_placeholder
from ._security import Lines, report_rows


class AlignedLines(Lines):
    """Match labels without padding and keep the original rows for sparse tables."""

    def __init__(self, output: str, command: str) -> None:
        self.rows = report_rows(output, command)

    @property
    def next_line(self) -> str:
        return super().next_line.strip()


def columns(
    row: re.Match[str],
    *,
    numbers: tuple[str, ...] = (),
    interfaces: tuple[str, ...] = (),
) -> dict[str, str | int]:
    """Omit missing cells and convert only the declared counters and interfaces."""
    entry: dict[str, str | int] = {}
    for key, value in row.groupdict().items():
        value = value.strip() if value else ""
        if is_placeholder(value):
            continue
        if key in numbers:
            if not value.isdecimal():
                raise ValueError(f"Invalid {key}: {row[0]}")
            entry[key] = int(value)
        elif key in interfaces:
            entry[key] = canonical_interface_name(value, os=OS.CISCO_IOSXE)
        else:
            entry[key] = value
    return entry


def totals(lines: Lines, heading: str) -> dict[str, str | int]:
    """Read tunnel and session totals independently of the number of rows."""
    row = lines.expect(
        heading + rf" Information Total tunnels\s+(?P<total_tunnels>{NUMBER})"
        rf"\s+sessions\s+(?P<total_sessions>{NUMBER})"
    )
    return columns(row, numbers=("total_tunnels", "total_sessions"))
