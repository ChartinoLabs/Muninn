"""Read ordered fields in SD-WAN CLI records."""

import re
from bisect import bisect_right
from collections import deque
from typing import Annotated, TypeVar

from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.schema import SchemaDoc, SourceAddress

DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
Protocol = Annotated[str, SchemaDoc("Tunnel protocol.")]
SourcePort = Annotated[str, SchemaDoc("Tunnel source port.")]
DestinationPort = Annotated[str, SchemaDoc("Tunnel destination port.")]
SlaIndex = Annotated[str, SchemaDoc("SLA class index.")]
TlocAddress = Annotated[str, SchemaDoc("TLOC address.")]
Color = Annotated[str, SchemaDoc("TLOC transport color.")]
_T = TypeVar("_T")
PLACEHOLDERS = {"-", "--", "n/a", "none", "not set", "unknown"}

_CELL = re.compile(r"(?i:not set)(?=\s|$)|\S+(?:(?<=,)\s+\S+)*")
_PROGRESS = "Generating output, this might take time, please wait ..."


def read_rows(output: str, command: str = "", *, indent: bool = False) -> deque[str]:
    """Return the printed rows without blank lines or the leading progress message."""
    strip = str.rstrip if indent else str.strip
    rows = deque(strip(line) for line in output.splitlines() if line.strip())
    if (
        command
        and rows
        and re.fullmatch(
            rf"(?:\S*[#>]\s*)?show {command}", rows[0].strip(), re.IGNORECASE
        )
    ):
        rows.popleft()
    if rows and rows[0] == _PROGRESS:
        rows.popleft()
    if command and rows and re.fullmatch(r"[\w.-]*[#>]", rows[-1].strip()):
        rows.pop()
    return rows


def read_heading(rows: deque[str], *lines: str) -> str:
    """Consume a multi-line heading and its separator, allowing column padding."""
    heading = ""
    for line in lines:
        heading = read_row(rows, r"\s+".join(map(re.escape, line.split())))[0]
    read_row(rows, "-{3,}")
    if not rows:
        raise ValueError(f"No rows after {lines[-1]}")
    return heading


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Keep repeated identifiers from silently replacing a record."""
    if key in entries:
        raise ValueError(f"Duplicate SD-WAN entry for {key}: {row}")
    entries[key] = value


def read_columns(
    line: str, values: list[str], formats: dict[str, str]
) -> dict[str, object]:
    """Read a fixed sequence of whitespace-separated table columns."""
    try:
        return {
            key.replace("-", "_"): _convert(kind, token)
            for (key, kind), token in zip(formats.items(), values, strict=True)
            if token.lower() not in PLACEHOLDERS
        }
    except ValueError as exc:
        raise ValueError(f"Invalid SD-WAN row: {line}") from exc


def read_cells(
    row: re.Match[str], heading: str, formats: dict[str, str], group: str = "cells"
) -> dict[str, object]:
    """Read the remaining columns after a row's identifiers.

    Complete rows can overflow the printed widths. For short rows, locate
    the blank cells by the column starts in the last heading line.
    """
    line = row[0]
    tokens = list(_CELL.finditer(line, *row.span(group)))
    values = [token[0] for token in tokens]
    if len(values) < len(formats):
        starts = [m.end() for m in re.finditer(r"\s{2,}| (?=SYSTEM IP)", heading)]
        if len(starts) < len(formats):
            raise ValueError(f"Misaligned SD-WAN row: {line}")
        starts = starts[-len(formats) :]
        values = ["-"] * len(formats)
        previous = -1
        for token in tokens:
            index = bisect_right(starts, token.start()) - 1
            if index <= previous:
                raise ValueError(f"Misaligned SD-WAN row: {line}")
            values[index] = token[0]
            previous = index
    return read_columns(line, values, formats)


def read_row(rows: deque[str], pattern: str) -> re.Match[str]:
    """Consume a complete row and identify unexpected or truncated records."""
    line = rows.popleft() if rows else "<end of output>"
    if match := re.fullmatch(pattern, line):
        return match
    msg = f"Expected {pattern}, got SD-WAN row: {line}"
    raise ValueError(msg)


def read_field(rows: deque[str], label: str, pattern: str = r"\S+") -> str:
    """Read a labelled value with its printed format."""
    return read_row(rows, rf"{label}\s+({pattern})")[1]


def read_number(rows: deque[str], label: str) -> int:
    """Read an unsigned decimal field."""
    return int(read_field(rows, label, r"\d+"))


def read_properties(
    rows: deque[str], formats: dict[str, str], *, colon: bool = False
) -> dict[str, object]:
    """Consume known labels up to the next section, retaining wrapped lists."""
    fields: dict[str, object] = {}
    seen: set[str] = set()
    while rows:
        label = rows[0].split(maxsplit=1)[0]
        if label not in formats:
            break
        line = rows.popleft()
        if label in seen:
            msg = f"Duplicate SD-WAN property: {line}"
            raise ValueError(msg)
        seen.add(label)
        value = line[len(label) :].strip()
        if colon:
            value = value.removeprefix(":").strip()
        if value.lower() in PLACEHOLDERS:
            continue
        kind = formats[label]
        if kind in {"csv", "indices", "groups"}:
            value = _join_list(rows, value)
        try:
            fields[label.replace("-", "_")] = _convert(kind, value)
        except ValueError as exc:
            msg = f"Invalid SD-WAN property: {line}"
            raise ValueError(msg) from exc
    return fields


def _join_list(rows: deque[str], value: str) -> str:
    while rows and (
        value.endswith(",") or (value.startswith("[") and "]" not in value)
    ):
        value += " " + rows.popleft()
    return value


def _convert(kind: str, value: str) -> object:
    if kind == "boolean" and value.lower() in {"true", "false", "yes", "no"}:
        return value.lower() in {"true", "yes"}
    if kind == "token" and re.fullmatch(r"\S+", value):
        return value
    if kind == "ip" and IPV4_ADDRESS_RE.fullmatch(value):
        return value
    if kind in {"protocol", "number_or_text"} and value:
        return int(value) if value.isdecimal() else value
    if kind == "text" and value:
        return value
    if kind == "number" and value.isdecimal():
        return int(value)
    if kind == "decimal" and re.fullmatch(r"\d+(?:\.\d+)?", value):
        return float(value)
    return _convert_list(kind, value)


def _convert_list(kind: str, value: str) -> list[int] | list[str]:
    if kind == "groups" and re.fullmatch(r"\[\s*\d+(?:[\s,]+\d+)*\s*\]", value):
        return [int(group) for group in re.findall(r"\d+", value)]
    if kind in {"csv", "indices"}:
        parts = [part.strip() for part in value.split(",")]
        if not all(parts):
            raise ValueError("Empty list item")
        return [int(part) for part in parts] if kind == "indices" else parts
    raise ValueError("Invalid property format")


def read_connections(
    rows: deque[str], heading: str, formats: dict[str, str]
) -> dict[
    SourceAddress,
    dict[
        DestinationAddress, dict[SourcePort, dict[DestinationPort, dict[str, object]]]
    ],
]:
    """Group IPsec rows by both endpoint addresses and ports."""
    connections: dict[str, dict[str, dict[str, dict[str, dict[str, object]]]]] = {}
    while rows:
        row = read_row(
            rows,
            rf"({IPV4_ADDRESS})\s+(\d+)\s+({IPV4_ADDRESS})\s+(\d+)\s+(?P<cells>.+)",
        )
        src, sport, dst, dport, _ = row.groups()
        ports = connections.setdefault(src, {}).setdefault(dst, {})
        entry = read_cells(row, heading, formats)
        insert(ports.setdefault(sport, {}), dport, entry, row[0])
    return connections
