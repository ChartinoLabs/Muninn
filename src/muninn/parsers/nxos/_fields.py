"""Read labeled NX-OS fields and interface sections."""

import re
from collections.abc import Iterator

from muninn.os import OS
from muninn.parsers.nxos._cli import aligned_cells, insert, lines, placeholder
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.utils import canonical_interface_name


def interface_name(name: str, line: str) -> str:
    """Validate and expand a port identifier."""
    if not INTERFACE_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid interface in {line}")
    return canonical_interface_name(name, os=OS.CISCO_NXOS)


def interface_blocks(
    rows: Iterator[str], header: str
) -> Iterator[tuple[str, list[str]]]:
    """Group detail lines under their interface header."""
    name = ""
    block: list[str] = []
    for line in rows:
        if match := re.fullmatch(header, line):
            if name:
                yield name, block
            name = interface_name(match[1], line)
            block = []
        elif name:
            block.append(line)
        else:
            raise ValueError(f"Expected interface heading: {line}")
    if not name:
        raise ValueError("No interfaces found")
    yield name, block


def field_value(line: str, separator: str = ":") -> tuple[str, str]:
    """Split once, preserving timestamps and addresses in values."""
    label, sep, value = line.partition(separator)
    if not sep or not label.strip():
        raise ValueError(f"Invalid field: {line}")
    return label.strip(), value.strip()


def add_field(
    data: dict[str, object], schema: type, field: str, value: str, line: str
) -> None:
    """Check a scalar field against a section schema and read its printed type."""
    kind = schema.__annotations__.get(field)
    if kind not in (str, int, int | str):
        raise ValueError(f"Unexpected field: {line}")
    if placeholder(value):
        return
    if kind is int and not value.isdecimal():
        raise ValueError(f"Invalid number: {line}")
    if kind is not str and value.isdecimal():
        insert(data, field, int(value), line)
    else:
        insert(data, field, value, line)


def table_lines(
    output: str, echo: str, *, identifier: str = INTERFACE_NAME
) -> Iterator[str]:
    """Rejoin a wrapped first column while keeping the other columns aligned."""
    output = re.sub(
        rf"(?m)^[ \t]*({identifier})[ \t]*\r?\n([ \t]+)(?=\S)",
        lambda m: m[1].ljust(max(len(m[1]) + 1, len(m[2]))),
        output,
    )
    return lines(output, echo)


def table_cells(
    line: str, positions: tuple[int, ...], *, status_column: int | None = None
) -> list[str]:
    """Use heading offsets to locate missing cells in left-aligned rows."""
    if not positions:
        raise ValueError(f"Missing table header: {line}")
    pattern = r"not set(?=\s|$)|\S+"
    if status_column is not None:
        # MKA states can contain spaces. Keep a full-width state separate
        # from the next cell even when there is only one space between them.
        start, end = positions[status_column : status_column + 2]
        status = re.compile(r"\S+(?: \S+)*").match(line, start, end)
        if (
            status
            and " " in status[0]
            and (status.end() == len(line) or line[status.end()].isspace())
        ):
            pattern = re.escape(status[0]) + r"(?=\s|$)|" + pattern
        pattern = r"no (?:cipher|keychain)(?=\s|$)|" + pattern
    tokens = list(re.finditer(pattern, line, re.I))
    if len(tokens) == len(positions):
        return [m[0] for m in tokens]
    if len(tokens) < 2 or len(tokens) > len(positions):
        raise ValueError(f"Invalid table row: {line}")
    cells = [""] * len(positions)
    for token in tokens:
        index = min(
            range(len(positions)), key=lambda i: abs(positions[i] - token.start())
        )
        if cells[index]:
            raise ValueError(f"Misaligned columns: {line}")
        cells[index] = token[0]
    return cells


def counter_cells(line: str, positions: tuple[int, ...], skip: int) -> list[str]:
    """Keep right-aligned counters in place across gaps and placeholders."""
    # Preserve column offsets for the two-word placeholder.
    row = re.sub(r"(?i)(?<!\S)not set(?!\S)", "unknown", line)
    if len(row[skip:].split()) < len(positions) and len(row) < positions[0] - 2:
        raise ValueError(f"Invalid counter row: {line}")
    return aligned_cells(row, positions, right=True, skip=skip)
