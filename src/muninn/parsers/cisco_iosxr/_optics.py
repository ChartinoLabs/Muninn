"""Shared IOS-XR optics port headings, application tables, and alarm counters."""

import re
from collections.abc import Callable, Iterator, Mapping
from typing import Annotated

from muninn.os import OS
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

from ._cli_lines import Lines, check_new, placeholder, without_prompt

ApplicationId = Annotated[str, SchemaDoc("Application ID.")]
LaneNumber = Annotated[str, SchemaDoc("Optical lane number.")]
AlarmName = Annotated[str, SchemaDoc("Alarm name.")]


def parse_ports(
    output: str,
    parse: Callable[[list[str]], Mapping[str, object]],
) -> dict[str, object]:
    """Group wildcard blocks by port, preserving single-port diagnostics."""
    output = re.sub(
        r"^\s*(?:\S*#\s*)?sh (?=controllers optics )", "show ", output, count=1
    )
    lines = Lines(without_prompt(output))
    ports: dict[str, Mapping[str, object]] = {}
    while lines.line:
        heading = lines.take(r"Port:\s*(Optics\d+(?:/\d+)+)")
        rows: list[str] = []
        while lines.line and not lines.line.startswith("Port:"):
            row = lines.require(".+")[0]
            if not SEPARATOR_DASH_RE.fullmatch(row):
                rows.append(row)
        if not rows:
            raise ValueError(f"Invalid optics block: {lines.line or heading}")
        if not heading and (lines.line or "controllers optics *" in output):
            raise ValueError(f"Missing optics port before: {rows[0]}")
        if not heading:
            return dict(parse(rows))
        port = canonical_interface_name(heading[1], os=OS.CISCO_IOSXR)
        check_new(ports, port, heading[0])
        ports[port] = parse(rows)
    if not ports:
        raise ValueError("No optics data")
    return {"ports": ports}


def applications(
    rows: list[str], header: str, subheader: str
) -> Iterator[tuple[str, list[str], str]]:
    """Validate both header lines and preserve spaces within pipe-delimited cells."""
    for index, expected in enumerate((header, subheader)):
        if index >= len(rows) or "".join(rows[index].split()) != expected:
            raise ValueError(f"Invalid application header: {rows[index : index + 1]}")
    if len(rows) == 2:
        raise ValueError("Missing application rows")
    seen: set[str] = set()
    for row in rows[2:]:
        cells = [cell.strip() for cell in row.split("|")]
        if len(cells) != header.count("|") + 1 or cells[-1] or not cells[0].isdigit():
            raise ValueError(f"Invalid application: {row}")
        if cells[0] in seen:
            raise ValueError(f"Duplicate application: {row}")
        seen.add(cells[0])
        yield cells[0], cells[1:-1], row


def alarm_counts(line: str, counts: dict[str, int]) -> None:
    """Read all name/count pairs, rejecting partial rows."""
    for pair in re.split(r"\s+(?=[\w-]+\s*=)", line):
        match = re.fullmatch(r"([\w-]+)\s*=\s*(\S+)", pair)
        if not match or not (match[2].isdigit() or placeholder(match[2])):
            raise ValueError(f"Invalid alarm statistics: {line}")
        check_new(counts, match[1], line)
        if not placeholder(match[2]):
            counts[match[1]] = int(match[2])


def aligned_cells(line: str, header: str) -> list[str]:
    """Use the centers of the headings to locate values in a sparse numeric row."""
    tokens = line.split()
    if len(tokens) == len(header.split()):
        return tokens
    centers = [(m.start() + m.end()) / 2 for m in re.finditer(r"\S+", header)]
    cells = [""] * len(centers)
    for match in re.finditer(r"\S+", line):
        middle = (match.start() + match.end()) / 2
        index = min(range(len(centers)), key=lambda i: abs(centers[i] - middle))
        if cells[index]:
            raise ValueError(f"Invalid columns: {line}")
        cells[index] = match[0]
    return cells
