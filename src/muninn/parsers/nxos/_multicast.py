"""Common NX-OS multicast headings, identifiers, and optional values."""

import re
from collections.abc import Collection, Iterable, Iterator
from typing import TypeVar

from muninn.os import OS
from muninn.patterns import INTERFACE_NAME_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")

# A slash can be part of an absent value in a pair of counters.
COUNT = r"(?i:\d+|-{1,2}|n/a|none|unknown|not set)"
DECIMAL = rf"(?:\d+\.\d+|{COUNT})"


def interface(name: str) -> str:
    """Expand an NX-OS interface name."""
    return canonical_interface_name(name, os=OS.CISCO_NXOS)


def present(value: str | None) -> bool:
    """Keep meaningful timer values such as never, and omit empty columns."""
    return value is not None and value.casefold() not in {
        "",
        "-",
        "--",
        "n/a",
        "none",
        "none configured",
        "not set",
        "unknown",
        "xxx.xxx.xxx.xxx",
    }


def insert(entries: dict[str, _T], key: str, entry: _T, line: str) -> None:
    """Reject repeated identifiers instead of overwriting an earlier row."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {line}")
    entries[key] = entry


def lines(output: str) -> Iterator[str]:
    """Ignore only blank lines, a leading command echo and a final prompt."""
    rows = output.rstrip().splitlines()
    if rows and re.fullmatch(r"[\w.-]*[>#]", rows[-1].strip()):
        rows.pop()
    first = True
    for raw in rows:
        if not raw.strip():
            continue
        if first and re.fullmatch(r"[\w.-]*[>#]\s*show .+", raw.strip(), re.I):
            first = False
            continue
        first = False
        yield raw.rstrip()


def number(value: str, line: str) -> int:
    """Parse a reported counter and identify the row on invalid input."""
    if not value.isdecimal():
        raise ValueError(f"Invalid counter: {line}")
    return int(value)


def aligned(line: str, starts: tuple[int, ...], cell_pattern: str = r"\S+") -> str:
    """Restore blank cells in a short row using the printed column positions."""
    tokens = list(re.finditer(cell_pattern, line))
    if len(tokens) < 2 or len(tokens) >= len(starts):
        return line
    cells = [""] * len(starts)
    for token in tokens:
        index = min(range(len(starts)), key=lambda i: abs(starts[i] - token.start()))
        if abs(starts[index] - token.start()) > 3 or cells[index]:
            return line
        cells[index] = token[0]
    return " ".join(cell or "-" for cell in cells)


def table_rows(
    rows: list[str],
    columns: tuple[str, ...],
    subheading: str = "",
    cell_pattern: str = r"\S+",
) -> Iterator[str]:
    """Read a table with optional blank fields and wrapped interface names."""
    starts: tuple[int, ...] = ()
    pending = ""
    for line in rows:
        title = " ".join(line.split())
        if title == " ".join(columns):
            starts = tuple(line.index(name.split()[0]) for name in columns)
            continue
        if title == subheading:
            continue
        if not starts:
            raise ValueError(f"Expected column headings before: {line}")
        if pending:
            line = pending.ljust(starts[columns.index("Interface") + 1]) + " " + line
            pending = ""
        elif "Interface" in columns:
            index = columns.index("Interface")
            parts = line.split()
            if (
                index + 2 < len(columns)
                and len(parts) == index + 1
                and INTERFACE_NAME_RE.fullmatch(parts[-1])
            ):
                pending = line
                continue
            if len(parts) < len(columns):
                line = split_interface(line, starts[index], starts[index + 1])
        yield aligned(line, starts, cell_pattern)
    if pending:
        raise ValueError(f"Incomplete row: {pending}")


def split_interface(line: str, start: int, end: int) -> str:
    """Separate an interface filling its entire column from the next value."""
    if (
        len(line) > end
        and INTERFACE_NAME_RE.fullmatch(line[start:end])
        and not INTERFACE_NAME_RE.fullmatch(line[start:].split()[0])
    ):
        return line[:end] + " " + line[end:]
    return line


def blocks(
    rows: Iterable[str], heading: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Split at complete heading lines and reject data before the first heading."""
    header = None
    body: list[str] = []
    for raw in rows:
        if match := heading.fullmatch(raw.strip()):
            if header:
                yield header, body
            header, body = match, []
        elif header:
            body.append(raw)
        else:
            raise ValueError(f"Expected heading before: {raw}")
    if header:
        yield header, body


def vrf_blocks(output: str, title: str) -> Iterator[tuple[str, list[str]]]:
    """Read sections headed by a title and quoted VRF name."""
    heading = re.compile(rf'{title} for VRF "([^"]+)"')
    for header, body in blocks(lines(output), heading):
        yield header[1], [row.strip() for row in body]


def fields(
    entry: dict[str, object],
    line: str,
    patterns: Iterable[re.Pattern[str]],
    numbers: Collection[str] = (),
) -> bool:
    """Match one detail line, converting named counters to integers."""
    for pattern in patterns:
        if match := pattern.fullmatch(line):
            for name, value in match.groupdict().items():
                if present(value):
                    insert(
                        entry,
                        name,
                        number(value, line) if name in numbers else value,
                        line,
                    )
            return True
    return False
