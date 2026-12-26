"""IOS-XR FIA diagnostic tables grouped by node and local port."""

from collections.abc import Iterator
from typing import Annotated

from muninn.schema import SchemaDoc

from ._cli_lines import Lines, check_new, placeholder
from ._system_tables import integers

FiaPort = Annotated[str, SchemaDoc("Local FIA port number.")]


def nodes(lines: Lines) -> Iterator[str]:
    """Let the caller consume one table after each node ID."""
    seen: set[str] = set()
    while lines.line:
        node = lines.require(r"Node ID:\s+(\S+)")
        if node[1] in seen:
            raise ValueError(f"Duplicate {node[0]}")
        seen.add(node[1])
        yield node[1]
    if not seen:
        raise ValueError("Missing FIA node ID")


def port_rows(
    lines: Lines, header: str, columns: tuple[str, ...]
) -> dict[str, dict[str, object]]:
    """Validate the pipe positions and retain blank cells in place."""
    heading = lines.require(".+")[0]
    if "".join(heading.split()) != header:
        raise ValueError(heading)
    lines.require(r"[-|]+")
    ports: dict[str, dict[str, object]] = {}
    while lines.line and not lines.line.startswith("Node ID:"):
        row = lines.require(".+")[0]
        cells = [s.strip() for s in row.split("|")]
        if header.endswith("|") and cells[-1] == "":
            cells.pop()
        if len(cells) != len(columns) + 1 or not cells[0].isdecimal():
            raise ValueError(row)
        port = cells[0]
        check_new(ports, port, row)
        values = dict(zip(columns, cells[1:], strict=True))
        priority = values.pop("priority", "")
        entry: dict[str, object] = {}
        if priority and not placeholder(priority):
            entry["priority"] = priority
        entry.update(integers(row, **values))
        if not entry:
            raise ValueError(row)
        ports[port] = entry
    if not ports:
        raise ValueError(f"No rows under {heading}")
    return ports
