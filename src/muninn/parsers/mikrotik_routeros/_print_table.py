"""RouterOS fixed-width print tables with sparse columns."""

import re
from collections import deque
from collections.abc import Iterator

from muninn.patterns import MAC_ADDRESS_COLON_RE

from ._print_rows import Row, lines


def _data_line(
    line: str, start: int, remaining: deque[str]
) -> tuple[str, dict[str, str]]:
    prefix = re.fullmatch(r"\s*\d+\s+([A-Z* ]*)", line[:start])
    if not prefix:
        raise ValueError(f"Invalid table row: {line}")
    values: dict[str, str] = {}
    if flags := prefix[1].replace(" ", ""):
        values["flags"] = flags
    if line[start:].startswith(";;;"):
        values["comment"] = line[start + 3 :].strip()
        body = remaining.popleft() if remaining else ""
        if not body or body[:start].strip():
            raise ValueError(f"Missing row after comment: {line}\n{body}")
        line = body
    return line, values


def continuation(rows: deque[str], line: str, end: int) -> str:
    """Read an aligned continuation after a name that filled its column."""
    if (
        len(line) >= end
        and not line[end - 1].isspace()
        and rows
        and not rows[0][:end].strip()
    ):
        return rows.popleft()
    return ""


def _cells(body: str, columns: list[tuple[str, int]], tail: str) -> dict[str, str]:
    if columns[1][0] == "mtu":
        start = columns[1][1]
        # Wider MTUs extend left of the heading. A full name can touch the
        # four-digit value, so only extend further for a separate number.
        match = re.search(r"(?<!\S)\d+ *$", (tail or body)[: columns[2][1]])
        if match and columns[0][1] < match.start() < start:
            columns = [columns[0], ("mtu", match.start()), *columns[2:]]
    values: dict[str, str] = {}
    for index, (key, start) in enumerate(columns):
        end = columns[index + 1][1] if index + 1 < len(columns) else None
        if key == "name" and tail:
            values[key] = body[start:].strip()
            body = tail
        else:
            values[key] = body[start:end].strip()
    if "mac-address" in values and not MAC_ADDRESS_COLON_RE.fullmatch(
        values["mac-address"]
    ):
        raise ValueError(f"Invalid Ethernet address: {body}")
    return values


def table_rows(output: str, *headings: str) -> Iterator[Row]:
    """Use heading offsets to distinguish blank fields from adjacent values."""
    remaining = deque(lines(output))
    header = remaining.popleft() if remaining else ""
    if header.startswith("Flags:"):
        header = remaining.popleft() if remaining else ""
    if " ".join(header.split()) not in headings:
        raise ValueError(f"Invalid table heading: {header}")
    columns = [(m[0].lower(), m.start()) for m in re.finditer(r"\S+", header)][1:]
    # The four-digit MTU is right-aligned under the three-letter heading.
    # Other columns start at their heading even when a name fills its width.
    if columns[1][0] == "mtu":
        columns[1] = ("mtu", columns[1][1] - 1)
    name = next(i for i, (key, _) in enumerate(columns) if key == "name")
    while remaining:
        line = remaining.popleft()
        body, values = _data_line(line, columns[0][1], remaining)
        tail = continuation(remaining, body, columns[name + 1][1])
        values.update(_cells(body, columns, tail))
        yield (
            "\n".join(filter(None, (line if line != body else "", body, tail))),
            values,
        )
