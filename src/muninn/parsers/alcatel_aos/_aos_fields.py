"""Read OmniSwitch table headings, port paths, and comma-terminated details."""

import re
from collections.abc import Iterable
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import cli_lines, populated
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
PORT = r"\d+/\d+(?:/\d+)?"


def lines(output: str, command: str, *, aligned: bool = False) -> list[str]:
    """Remove terminal prompts, keeping indentation for fixed-width tables."""
    rows = cli_lines(output, command)
    # The OmniSwitch prompt may have a space between hostname and arrow.
    if rows and re.fullmatch(rf"\S+\s+->\s*{re.escape(command)}", rows[0].strip()):
        rows.pop(0)
    if rows and re.fullmatch(r"\S+\s+->", rows[-1].strip()):
        rows.pop()
    return rows if aligned else [row.strip() for row in rows]


def table(
    rows: list[str], *headings: str, allow_empty: bool = False
) -> tuple[str, list[int], list[str]]:
    """Identify the layout from all heading lines above the divider."""
    for index, row in enumerate(rows):
        if re.fullmatch(r"-+(?:\+-+)+", row.strip()):
            heading = " ".join(" ".join(rows[:index]).split())
            data = rows[index + 1 :]
            if heading not in headings or not (data or allow_empty):
                raise ValueError(f"Invalid or empty table: {rows[: index + 1]}")
            return heading, [i for i, char in enumerate(row) if char == "+"], data
    raise ValueError(f"Missing table divider: {rows}")


def columns(row: str, cuts: list[int], *, name: bool = False) -> list[str]:
    """Use the divider when a column is blank or the last cell is free text."""
    words = row.split(maxsplit=len(cuts) if name else -1)
    if not name and len(words) == len(cuts) + 1:
        return words
    parts = [row[a:b].strip() for a, b in zip([0, *cuts], [*cuts, None], strict=True)]
    fixed = parts[:-1] if name else parts
    if any(len(value.split()) > 1 for value in fixed) or any(
        row[i - 1 : i].strip() and row[i : i + 1].strip() for i in cuts
    ):
        # A long state can widen a column, moving later values to the right.
        if name and len(words) == len(parts):
            return words
        raise ValueError(f"Misaligned columns: {row}")
    if len(cuts) > 1 and len(row.rstrip()) <= cuts[-2]:
        raise ValueError(f"Incomplete row: {row}")
    return parts


def named_rows(rows: list[str], cuts: list[int]) -> list[str]:
    """Join continuations indented to the name column."""
    joined: list[str] = []
    for row in rows:
        if joined and not row[: cuts[-1]].strip():
            joined[-1] += " " + row.strip()
        else:
            joined.append(row)
    return joined


def blocks(
    rows: Iterable[str], pattern: re.Pattern[str]
) -> list[tuple[re.Match[str], list[str]]]:
    """Keep each section together with its heading."""
    groups: list[tuple[re.Match[str], list[str]]] = []
    for row in rows:
        if match := pattern.fullmatch(row.strip()):
            groups.append((match, []))
        elif groups:
            groups[-1][1].append(row)
        else:
            raise ValueError(f"Missing section heading: {row}")
    if not groups:
        raise ValueError("Missing sections")
    return groups


def port(name: str, row: str) -> str:
    """Check the slot/port or chassis/slot/port path."""
    if not re.fullmatch(PORT, name):
        raise ValueError(f"Invalid port: {row}")
    return canonical_interface_name(name, os=OS.ALCATEL_AOS)


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Require a unique printed identifier."""
    if key in entries:
        raise ValueError(f"Duplicate {key}: {row}")
    entries[key] = value


def reported(value: str) -> bool:
    """Omit empty fields and AOS placeholders."""
    value = value.strip()
    return populated(value) and value.lower() not in {
        "---",
        "na",
        "unk",
        "null",
        "(null)",
    }


def number(value: str, row: str) -> int:
    """Read a decimal counter, retaining the source row in errors."""
    if not value.isdecimal():
        raise ValueError(f"Invalid number: {row}")
    return int(value)


def cells(
    row: str, keys: tuple[str, ...], values: list[str], *, numbers: tuple[str, ...] = ()
) -> dict[str, str | int]:
    """Read a fixed sequence of columns with possible placeholders."""
    if len(values) != len(keys):
        raise ValueError(f"Invalid columns: {row}")
    return {
        key: number(value, row) if key in numbers else value
        for key, value in zip(keys, values, strict=True)
        if reported(value)
    }


def details(
    rows: Iterable[str],
    labels: dict[str, str],
    *,
    numbers: tuple[str, ...] = (),
    separator: str = ":",
    paired: bool = False,
) -> dict[str, str | int]:
    """Read labeled values without splitting embedded punctuation."""
    fields: dict[str, str | int] = {}
    seen: set[str] = set()
    for row in rows:
        cells = row.removesuffix(",").split(",", 1) if paired else [row]
        for cell in cells:
            label, delim, raw = cell.partition(separator)
            key = labels.get(label.strip())
            if not delim or not key or key in seen:
                raise ValueError(f"Unexpected or duplicate field: {row}")
            seen.add(key)
            value = raw.strip().removesuffix(",").strip()
            if reported(value):
                fields[key] = number(value, row) if key in numbers else value
    return fields


def mac_legend(rows: list[str]) -> tuple[dict[str, str], list[str]]:
    """Read the flag meanings specific to this MAC table."""
    flags: dict[str, str] = {}
    for row in rows:
        match = re.fullmatch(
            r"(?:Legend:\s+)?Mac Address:\s*([*&#])\s*=\s*(.+?),?", row.strip()
        )
        if not match:
            break
        insert(flags, match[1], match[2], row)
    if not flags:
        raise ValueError(f"Missing MAC legend: {rows[:1]}")
    return flags, rows[len(flags) :]


def flag_meaning(flags: dict[str, str], symbol: str, row: str) -> str:
    """Resolve a marker only when defined in this table's legend."""
    if symbol not in flags:
        raise ValueError(f"Invalid MAC flag: {row}")
    return flags[symbol]
