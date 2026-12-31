"""Read NetIron sections, table cells, and port lists."""

import re
from collections.abc import Iterable, Mapping
from typing import TypeVar

from muninn.os import OS
from muninn.parsers._fields import cli_lines, populated, unwrap_names
from muninn.utils import canonical_interface_name

_T = TypeVar("_T")
MISSING = r"(?i:--?|n/a|unknown|none|not set|\(not set\))"


def lines(
    output: str, command: str, *, wrapped: bool = False, aligned: bool = False
) -> list[str]:
    """Remove the matching command echo, terminal prompt, and padding."""
    first = output.lstrip().partition("\n")[0].strip()
    echo = re.fullmatch(rf"[^\s#>]*[>#]\s*({command})", first, re.I)
    rows = cli_lines(output, echo[1] if echo else command)
    if wrapped:
        rows = unwrap_names(rows)
    if not rows:
        raise ValueError("Missing command output")
    return rows if aligned else [row.strip() for row in rows]


def match(pattern: str, row: str) -> re.Match[str]:
    """Require a complete data row."""
    found = re.fullmatch(pattern, row)
    if not found:
        raise ValueError(f"Unexpected row: {row}")
    return found


def heading(rows: list[str], *labels: str) -> list[str]:
    """Require the given table headings and at least one data row."""
    for index, label in enumerate(labels):
        if index >= len(rows) or " ".join(rows[index].split()) != label:
            raise ValueError(f"Expected {label}: {rows[index : index + 1]}")
    if len(rows) == len(labels):
        raise ValueError(f"Missing data after {labels[-1]}")
    return rows[len(labels) :]


def blocks(rows: Iterable[str], pattern: str) -> list[tuple[re.Match[str], list[str]]]:
    """Split rows at section headings, retaining each heading's identifiers."""
    sections: list[tuple[re.Match[str], list[str]]] = []
    for row in rows:
        if found := re.fullmatch(pattern, row):
            sections.append((found, []))
        elif sections:
            sections[-1][1].append(row)
        else:
            raise ValueError(f"Missing heading before: {row}")
    if not sections:
        raise ValueError("Missing sections")
    return sections


def insert(entries: dict[str, _T], key: str, value: _T, row: str) -> None:
    """Reject duplicate or missing identifiers."""
    if not populated(key) or key in entries:
        raise ValueError(f"Invalid or duplicate {key}: {row}")
    entries[key] = value


def port(name: str) -> str:
    """Use NetIron spellings for local interfaces."""
    return canonical_interface_name(name, os=OS.BROCADE_NETIRON)


def ports(value: str, row: str) -> list[str]:
    """Keep ranges as printed, without enumerating unreported ports."""
    item = r"e \d+/\d+(?: to \d+/\d+)?"
    if not re.fullmatch(rf"{item}(?: {item})*", value):
        raise ValueError(f"Invalid port list: {row}")
    result = []
    for name in re.findall(item, value):
        start, sep, end = name.partition(" to ")
        result.append(port(start) + sep + end)
    return result


def columns(
    row: str, start: int, offsets: tuple[int, ...], *, multiword_last: bool = False
) -> list[str]:
    """Keep blank cells in an aligned tail, allowing the final column to be empty.

    Addresses in the captures vary in width, so offsets are relative to the
    preceding field. Compact rows have only whitespace delimiters.
    """
    text = row[start:]
    words = {m.start(): m[0] for m in re.finditer(r"\S+", text)}
    if len(text) <= offsets[-2] and len(words) < len(offsets) - 1:
        raise ValueError(f"Incomplete row: {row}")
    if len(words) < len(offsets) and words.keys() <= set(offsets):
        return [words.get(pos, "") for pos in offsets]
    values = text.split(maxsplit=len(offsets) - 1 if multiword_last else -1)
    if len(values) == len(offsets) - 1:
        values.append("")
    if len(values) != len(offsets):
        raise ValueError(f"Invalid columns: {row}")
    return values


def pair(value: str, row: str) -> tuple[str, str]:
    """Split paired columns such as distance/metric and full/total."""
    if not populated(value):
        return "", ""
    left, _, right = re.sub("n/a", "-", value, flags=re.I).partition("/")
    if not left or not right:
        raise ValueError(f"Invalid pair: {row}")
    return left, right


def flag(value: str, row: str, yes: str, no: str) -> bool:
    """Read a binary column with the specified pair of spellings."""
    if value.lower() not in (yes, no):
        raise ValueError(f"Invalid flag: {row}")
    return value.lower() == yes


def cells(
    row: str,
    names: tuple[str, ...],
    values: Iterable[str | None],
    *,
    numbers: tuple[str, ...] = (),
) -> dict[str, str | int]:
    """Read optional values and convert decimal counters."""
    result: dict[str, str | int] = {}
    for key, value in zip(names, values, strict=True):
        if populated(value):
            if key in numbers and not value.isdecimal():
                raise ValueError(f"Invalid {key}: {row}")
            result[key] = int(value) if key in numbers else value
    return result


def fields(
    rows: Iterable[str],
    patterns: Mapping[str, tuple[str, ...]],
    *,
    numbers: tuple[str, ...] = (),
) -> dict[str, str | int]:
    """Read optional labeled rows without accepting duplicates or unknown lines."""
    result: dict[str, str | int] = {}
    seen: set[str] = set()
    for row in rows:
        for pattern, keys in patterns.items():
            if found := re.fullmatch(pattern, row):
                if seen.intersection(keys):
                    raise ValueError(f"Duplicate field: {row}")
                seen.update(keys)
                result.update(cells(row, keys, found.groups(), numbers=numbers))
                break
        else:
            raise ValueError(f"Unexpected row: {row}")
    return result
