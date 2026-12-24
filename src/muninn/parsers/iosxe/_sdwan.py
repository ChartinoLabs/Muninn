"""Read ordered fields in SD-WAN CLI records."""

import re
from collections import deque

from muninn.patterns import IPV4_ADDRESS_RE

_PROGRESS = "Generating output, this might take time, please wait ..."


def read_rows(output: str) -> deque[str]:
    """Return the printed rows without blank lines or the leading progress message."""
    rows = deque(line.strip() for line in output.splitlines() if line.strip())
    if rows and rows[0] == _PROGRESS:
        rows.popleft()
    return rows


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


def read_properties(rows: deque[str], formats: dict[str, str]) -> dict[str, object]:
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
        if value.lower() in {"-", "--", "n/a", "none", "not set", "unknown"}:
            continue
        kind = formats[label]
        if kind in {"csv", "indices", "groups"}:
            value = _join_list(rows, value)
        try:
            fields[label.replace("-", "_")] = _convert(kind, value)
        except ValueError as exc:
            msg = f"Invalid SD-WAN property: {label} {value}"
            raise ValueError(msg) from exc
    return fields


def _join_list(rows: deque[str], value: str) -> str:
    while rows and (
        value.endswith(",") or (value.startswith("[") and "]" not in value)
    ):
        value += " " + rows.popleft()
    return value


def _convert(kind: str, value: str) -> object:
    if kind == "ip" and IPV4_ADDRESS_RE.fullmatch(value):
        return value
    if kind == "protocol" and value:
        return int(value) if value.isdecimal() else value
    if kind == "text" and value:
        return value
    if kind == "number" and value.isdecimal():
        return int(value)
    if kind == "decimal" and re.fullmatch(r"\d+(?:\.\d+)?", value):
        return float(value)
    if kind == "groups" and re.fullmatch(r"\[\s*\d+(?:[\s,]+\d+)*\s*\]", value):
        return [int(group) for group in re.findall(r"\d+", value)]
    if kind in {"csv", "indices"}:
        parts = [part.strip() for part in value.split(",")]
        if not all(parts):
            raise ValueError("Empty list item")
        return [int(part) for part in parts] if kind == "indices" else parts
    raise ValueError("Invalid property format")
