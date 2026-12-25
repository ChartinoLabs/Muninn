"""Read the successive Port tables in NX-OS interface counter output."""

import re
from collections.abc import Iterator, Mapping

from muninn.parsers.nxos._cli import counts, lines, port_cells
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME


def counter_rows(
    output: str, headers: Mapping[str, tuple[str, ...]]
) -> Iterator[tuple[str, dict[str, int]]]:
    """Associate each counter with its column, even across partial tables."""
    columns: tuple[str, ...] = ()
    positions: tuple[int, ...] = ()
    seen: set[tuple[str, tuple[str, ...]]] = set()
    echo = rf"show interface(?: {INTERFACE_ARGUMENT})? counters(?: errors)?"
    # Long subinterface names can occupy their own line above the counters.
    output = re.sub(
        rf"(?m)^({INTERFACE_NAME})[ \t]*\r?\n([ \t]+)(?=[\d-])",
        lambda m: m[1].ljust(max(len(m[1]) + 1, len(m[2]))),
        output,
    )
    for line in lines(output, echo):
        port, *cells = line.split()
        if port == "Port":
            positions = tuple(m.end() for m in re.finditer(r"\S+", line))[1:]
            columns = headers.get(" ".join(cells), ())
            if not columns:
                raise ValueError(f"Unknown counter columns in {line}")
            continue
        if not columns:
            raise ValueError(f"Invalid port counter row: {line}")
        name, cells = port_cells(line, positions, right=True)
        if (name, columns) in seen:
            raise ValueError(f"Duplicate port counters in {line}")
        seen.add((name, columns))
        yield name, counts(columns, cells, line)
    if not seen:
        raise ValueError("No port counters found")
