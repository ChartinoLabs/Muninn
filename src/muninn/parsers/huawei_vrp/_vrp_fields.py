"""Shared handling for VRP prompts, table rows and colon-separated fields."""

import re
from collections.abc import Iterable, Mapping
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import labeled_fields, populated, unwrap_names
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")


def lines(output: str, *, aligned: bool = False, wrap_ports: bool = False) -> list[str]:
    """Remove blank lines, table rules, prompts and a leading command echo."""
    result = []
    for raw in output.splitlines():
        line = raw.strip()
        if (
            not line
            or SEPARATOR_DASH_RE.fullmatch(line)
            or re.fullmatch(r"<[^<>]+>", line)
        ):
            continue
        if not result and re.fullmatch(
            r"(?:<[^<>]+>\s*)?(?:display\s+.+|dir|virtual-cable-test)", line, re.I
        ):
            continue
        result.append(raw.rstrip() if aligned or wrap_ports else line)
    if not result:
        raise ValueError("Missing VRP output")
    if wrap_ports:
        return _port_lines(result)
    return result


def _port_lines(rows: list[str]) -> list[str]:
    # Only join a port and its continuation. Standalone labels such as
    # "Partner:" can also be followed by an indented line.
    result: list[str] = []
    for row in rows:
        if (
            result
            and row[0].isspace()
            and re.fullmatch(rf"\d*{INTERFACE_NAME}", result[-1])
        ):
            result[-1] += " " + row.strip()
        else:
            result.append(row.strip())
    return result


def interface(name: str) -> str:
    """Use the long VRP name for abbreviated interfaces."""
    return canonical_interface_name(name, os=OS.HUAWEI_VRP)


def insert(entries: dict[str, _T], key: str, value: _T, line: str) -> None:
    """Reject repeated identifiers before inserting a row."""
    if key in entries:
        raise ValueError(f"Duplicate entry: {line}")
    entries[key] = value


def fields(
    rows: Iterable[str], labels: Mapping[str, str], *, numbers: tuple[str, ...] = ()
) -> dict[str, str | int]:
    """Map padded labels to field names and convert numeric fields."""
    trimmed = (re.sub(r"^([^:]+?)\s+:", r"\1:", row) for row in rows)
    values = labeled_fields(trimmed, labels.keys())
    result: dict[str, str | int] = {}
    for label, value in values.items():
        key = labels[label]
        if key in numbers and not value.isdecimal():
            raise ValueError(f"Invalid number in {label}: {value}")
        insert(
            result, key, int(value) if key in numbers else value, f"{label}: {value}"
        )
    return result


def blocks(
    rows: Iterable[str], header: re.Pattern[str]
) -> list[tuple[re.Match[str], list[str]]]:
    """Group data under each occurrence of a section heading."""
    groups: list[tuple[re.Match[str], list[str]]] = []
    for line in rows:
        if match := header.fullmatch(line):
            groups.append((match, []))
        elif groups:
            groups[-1][1].append(line)
        else:
            raise ValueError(f"Expected section header: {line}")
    return groups


def count(value: str, line: str) -> int | None:
    """Read a decimal count, allowing a placeholder in its place."""
    if not populated(value):
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid count: {line}")
    return int(value)


def columns(row: str, heading: str) -> list[str]:
    """Keep blank cells in a left-aligned VRP table."""
    starts = [m.start() for m in re.finditer(r"\S+", heading)]
    starts[0] = 0
    return [row[a:b].strip() for a, b in zip(starts, [*starts[1:], None], strict=True)]


def interface_rows(output: str, heading: str) -> tuple[str, list[str]]:
    """Skip the state legend before a VRP interface table."""
    rows = lines(output, aligned=True)
    for i, row in enumerate(rows):
        if " ".join(row.split()) == heading and i + 1 < len(rows):
            return row, unwrap_names(rows[i + 1 :])
        if not re.fullmatch(r"\S+: .+", row.strip()):
            raise ValueError(f"Expected {heading}: {row}")
    raise ValueError(f"Missing {heading} rows")


def port_name(value: str, line: str) -> str:
    """Validate the interface column, including numeric types such as 40GE."""
    if not re.fullmatch(rf"\d*{INTERFACE_NAME}", value):
        raise ValueError(f"Invalid interface: {line}")
    return interface(value)


def yes_no(value: str, line: str) -> bool:
    """Read an explicit VRP Yes/No field after excluding placeholders."""
    if value not in ("Yes", "No"):
        raise ValueError(f"Expected Yes or No: {line}")
    return value == "Yes"


def paired_fields(
    rows: Iterable[str], labels: Mapping[str, str], *, numbers: tuple[str, ...] = ()
) -> dict[str, str | int]:
    """Split side-by-side labels without splitting IPv6 addresses or times."""
    boundary = re.compile(
        r"\s+(?=(?:" + "|".join(map(re.escape, labels)) + r")\s*:)"
        r"|\s{2,}(?=[A-Za-z][\w -]*:\s)"
    )
    return fields(
        (item for row in rows for item in boundary.split(row)), labels, numbers=numbers
    )


def totals(line: str, names: tuple[str, ...]) -> dict[str, int]:
    """Read a row of named counts such as Total, Dynamic and Static."""
    pattern = r"\s+".join(rf"{name}\s*:\s*(\S+)" for name in names)
    match = re.fullmatch(pattern, line)
    if not match:
        raise ValueError(f"Invalid totals: {line}")
    return {
        name.lower(): number
        for name, value in zip(names, match.groups(), strict=True)
        if (number := count(value, line)) is not None
    }
