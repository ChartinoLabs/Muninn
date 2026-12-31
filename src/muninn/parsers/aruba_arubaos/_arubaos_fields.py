"""Read ArubaOS table headings, identifiers, and field values."""

import re
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import populated
from muninn.patterns import IPV4_ADDRESS_RE, SEPARATOR_DASH_RE, SEPARATOR_DASH_SPACE_RE
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")


def lines(output: str, *commands: str) -> list[str]:
    """Remove only boundary prompts, including the controller's node context."""
    rows = [line.rstrip() for line in output.splitlines() if line.strip()]
    prompt = r"(?:\([^)]+\)\s*(?:\*?\[[^]]+\]\s*)?|[^\s#>]*)[>#]"
    if rows and any(
        re.fullmatch(rf"{prompt}\s*{re.escape(command)}", rows[0].strip(), re.I)
        for command in commands
    ):
        rows.pop(0)
    if rows and re.fullmatch(prompt, rows[-1].strip()):
        rows.pop()
    return rows


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Keep each printed identifier unique within its section."""
    if not populated(key) or key in entries:
        raise ValueError(f"Missing or duplicate identifier: {row}")
    entries[key] = value


def interface(name: str) -> str:
    """Preserve the controller's native interface spelling."""
    return canonical_interface_name(name, os=OS.ARUBA_ARUBAOS)


def yes_no(value: str, row: str) -> bool:
    """Read a reported Yes/No field."""
    if value.lower() not in {"yes", "no"}:
        raise ValueError(f"Expected yes or no: {row}")
    return value.lower() == "yes"


def ipv4(value: str, row: str) -> bool:
    """Validate an optional address or netmask."""
    if not populated(value) or value.lower() == "unassigned":
        return False
    if not IPV4_ADDRESS_RE.fullmatch(value):
        raise ValueError(f"Invalid IPv4 address: {row}")
    return True


def table(rows: list[str], title: str) -> tuple[list[str], list[str]]:
    """Read a titled table with an underline and a rule below the column names."""
    if (
        len(rows) < 5
        or rows[0] != title
        or not SEPARATOR_DASH_RE.fullmatch(rows[1])
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(rows[3])
    ):
        raise ValueError(f"Expected {title} table: {rows[:4]}")
    return re.split(r"\s{2,}", rows[2].strip()), rows[4:]


def join_names(rows: list[str], name_index: int = 0) -> list[str]:
    """Join a row ending at the name column to its indented continuation."""
    joined: list[str] = []
    for row in rows:
        if (
            joined
            and row[0].isspace()
            and not joined[-1][0].isspace()
            and (row.lstrip().startswith("[") or len(row.split()) > 1)
            and len(re.split(r"\s{2,}", joined[-1])) == name_index + 1
        ):
            joined[-1] += "  " + row.lstrip()
        else:
            joined.append(row)
    return joined


def interface_rows(rows: list[str], header: str) -> list[str]:
    """Require the brief interface heading and preserve continuation indentation."""
    if len(rows) < 2 or " ".join(rows[0].split()) != header:
        raise ValueError(f"Expected {header}: {rows[:1]}")
    return join_names(rows[1:])


def components(value: str, count: int, row: str) -> list[str]:
    """Split a slash-delimited radio field without splitting the N/A sentinel."""
    pattern = "/".join([r"(N/A|[^/\s]+)"] * count)
    match = re.fullmatch(pattern, value, re.IGNORECASE)
    if not match:
        raise ValueError(f"Invalid radio parameters: {row}")
    return list(match.groups())


def measurement(value: str, unit: str, row: str) -> float:
    """Read a measurement in its printed unit."""
    match = re.fullmatch(r"(-?\d+(?:\.\d+)?)" + unit, value)
    if not match:
        raise ValueError(f"Invalid measurement: {row}")
    return float(match[1])
