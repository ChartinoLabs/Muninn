"""Read IOS-XE switching tables with wrapped interface names and blank cells."""

import re
from collections.abc import Iterator

from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME_RE,
    SEPARATOR_DASH_SPACE_RE,
)

from ._evpn import cells

PORT_ARGUMENT = rf"(?!.*\|){INTERFACE_ARGUMENT}"
# An interface type separated from its number must not be a command keyword.
SELECTED_PORT = (
    r"(?!(?:all|details?|summary|interfaces?|input|output|class|accounting|"
    r"capabilities|counters?|description|link|mtu|private-vlan|stats?|status|"
    rf"switchport|transceiver|trunk) ){PORT_ARGUMENT}"
)


def port_lines(lines: list[str], start: int, end: int) -> Iterator[str]:
    """Rejoin a wrapped port or restore the space after a full interface column."""
    pending = ""
    for line in lines:
        if pending:
            if line[:end].strip():
                yield pending
            else:
                line = (pending + " ").ljust(end) + line[end:]
            pending = ""
        name = line[start:end].strip()
        if INTERFACE_NAME_RE.fullmatch(name) and line[end : end + 1].isalpha():
            line = line[:end] + " " + line[end:]
        if INTERFACE_NAME_RE.fullmatch(line[start:].strip()):
            pending = line
        else:
            yield line
    if pending:
        yield pending


def port_rows(
    lines: list[str], labels: tuple[str, ...], pattern: re.Pattern[str]
) -> Iterator[re.Match[str]]:
    """Match complete rows directly and use the heading to locate missing values."""
    heading = r"\s+".join(
        "(" + r"\s+".join(map(re.escape, label.split())) + ")" for label in labels
    )
    if not lines or not (match := re.fullmatch(r"\s*" + heading, lines[0])):
        raise ValueError(f"Invalid table heading: {lines[:1]}")
    starts = [match.start(i + 1) for i in range(len(labels))]
    starts[0] = 0
    port = labels.index("Interface")
    rows = lines[1:]
    if rows and SEPARATOR_DASH_SPACE_RE.fullmatch(rows[0]):
        rows = rows[1:]
    for line in port_lines(rows, starts[port], starts[port + 1]):
        if len(line.split()) < 2:
            raise ValueError(f"Invalid table row: {line}")
        row = pattern.fullmatch(line.strip())
        end = starts[port + 1]
        if (
            not row
            and labels[port + 1] == "Grp"
            and line[end : end + 1].isdigit()
            and INTERFACE_NAME_RE.fullmatch(line[:end].strip())
        ):
            # The numeric GLBP group can abut an interface filling its column.
            line = line[:end] + " " + line[end:]
            row = pattern.fullmatch(line.strip())
        if not row:
            values = cells(line, starts)
            row = pattern.fullmatch(" ".join(value or "-" for value in values))
        if not row:
            raise ValueError(f"Invalid table row: {line}")
        yield row
