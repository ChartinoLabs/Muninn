"""Read CPM status tables and paired interface counter rows on IOS-XE."""

import re
from typing import TypedDict, cast

from muninn.os import OS
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import Lines, report_rows, table_fields
from muninn.patterns import INTERFACE_NAME
from muninn.utils import canonical_interface_name


class Status(TypedDict, total=False):
    """Reported CPM status."""

    status: str


def statuses(output: str, heading: str, command: str) -> dict[str, Status]:
    """Read the two columns of an IPC or resource status report."""
    rows = report_rows(output, rf"show platform software cpm switch \S+ b0 {command}")
    title = rows.popleft().strip()
    header = re.fullmatch(rf"{heading}\s+(Status)", title)
    divider = rows.popleft().strip() if rows else ""
    if not header or not re.fullmatch(r"=+\s+=+", divider):
        raise ValueError(f"Invalid CPM heading: {title} {divider}")
    column = header.start(1)
    entries: dict[str, Status] = {}
    while rows:
        line = rows.popleft().expandtabs()
        if len(line) >= column and rows and rows[0].startswith(" " * column):
            line = line.rstrip() + " " + rows.popleft().strip()
        # A blank status still leaves the padded name column. Reject stray
        # words before that boundary instead of treating them as a state.
        if len(line) < column or not re.fullmatch(r"\S+ *", line[:column]):
            raise ValueError(f"Invalid CPM status: {line}")
        name, _, status = line.partition(" ")
        if not status and len(name) > column:
            name, status = line[:column], line[column:]
        status = status.strip()
        entry = Status()
        if not is_placeholder(status):
            entry["status"] = status
        add(entries, name, entry, line)
    if not entries:
        raise ValueError(f"Missing {heading} status rows")
    return entries


class InterfaceCounters(TypedDict, total=False):
    """Packet and drop counts for an interface."""

    tx: int
    rx: int
    tx_drop: int
    rx_drop: int


def _counter_row(row: str, header: str) -> str:
    if not re.fullmatch(rf"\s*{NUMBER}(?:\s+{NUMBER}){{0,2}}\s*", row):
        return row
    return " ".join(cell or "-" for cell in table_fields(row, header))


COUNTER_ECHO = (
    r"show\s+platform\s+software\s+cpm\s+switch\s+\S+\s+"
    r"(?:b0|bp\s+active)\s+counters\s+"
)


def counter_lines(output: str, protocol: str) -> Lines:
    """Read the common counter heading for either processor selection."""
    rows = report_rows(output, COUNTER_ECHO + rf"interface\s+{protocol}")
    header = rows.popleft().rstrip()
    if not re.fullmatch(r"\s*TX\s+RX\s+TX-DROP\s+RX-DROP", header):
        raise ValueError(f"Invalid CPM counter header: {header}")
    # Preserve leading spaces until blank counters have been located.
    lines = Lines("\n".join(_counter_row(row, header) for row in rows))
    if not lines.rows:
        raise ValueError("Missing CPM interface counters")
    return lines


def interface(row: re.Match[str]) -> str:
    """Expand the interface name on a counter or timestamp heading."""
    return canonical_interface_name(row[1], os=OS.CISCO_IOSXE)


INDEXED_INTERFACE = rf"({INTERFACE_NAME}) \[(\d+)\]"


def counters(lines: Lines) -> InterfaceCounters:
    """Read all four counters in the row following an interface name."""
    keys = ("tx", "rx", "tx_drop", "rx_drop")
    row = lines.expect(r"\s+".join([rf"({NUMBER})"] * len(keys)))
    return cast(
        InterfaceCounters,
        {
            key: int(value)
            for key, value in zip(keys, row.groups(), strict=True)
            if not is_placeholder(value)
        },
    )
