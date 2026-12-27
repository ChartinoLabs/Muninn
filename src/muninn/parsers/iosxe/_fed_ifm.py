"""Read IOS-XE FED interface manager rows and named fields."""

import re
from bisect import bisect_right
from collections.abc import Iterator
from functools import cache
from typing import Annotated, TypeVar, cast, get_type_hints

from muninn.os import OS
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import CELL, cli_lines, counter_value
from muninn.parsers.iosxe._qfp_fields import flag
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

IfId = Annotated[str, SchemaDoc("FED interface ID.")]
_Entry = TypeVar("_Entry")


def interface_name(name: str) -> str:
    """Expand the interface prefix while retaining the VLAN port suffix."""
    base, *suffix = re.split(r"(?<=\d)((?:Vlan|_V)\d+)$", name)
    return canonical_interface_name(base, os=OS.CISCO_IOSXE) + "".join(suffix)


def table(output: str, *headers: str) -> tuple[str, Iterator[tuple[str, list[str]]]]:
    """Check the table layout before reading data, including optional dividers."""
    rows = cli_lines(output, aligned=True)
    if rows and rows[0].strip() == "Mappings Table":
        rows.pop(0)
    if not rows or (header := " ".join(rows[0].split())) not in headers:
        raise ValueError(f"Unexpected FED header: {rows[:1]}")
    heading = rows.pop(0)
    if rows and SEPARATOR_DASH_RE.fullmatch(rows[0].strip()):
        rows.pop(0)
    if not rows:
        raise ValueError(f"Missing rows under {header}")
    return header, _cells(heading, rows)


def _sparse(line: str, columns: list[re.Match[str]]) -> list[str]:
    """Place short rows by column, allowing for right-aligned port summaries."""
    words = list(re.finditer(CELL, line))
    values = [""] * len(columns)
    right = columns[0][0] == "if_id"
    if right:
        # Some summaries have lost the header's initial indentation.
        ends = [c.end() - columns[0].end() for c in columns]
        positions = [
            bisect_right(ends, w.end() - words[0].end() + 2) - 1 for w in words
        ]
        if columns[1][0] == "if_name" and words[1].start() - words[0].end() < ends[1]:
            positions[1] = 1
    else:
        starts = [c.start() - columns[0].start() for c in columns]
        # A full interface column pushes the rest of the row to the right.
        offset = max(0, words[0].end() + 1 - starts[1])
        if columns[0][0] == "Interface" and words[1][0].startswith("0x"):
            offset = words[1].start() - starts[1]
        positions = [0] + [
            bisect_right(starts, w.start() - offset + 1) - 1 for w in words[1:]
        ]
    for position, word in zip(positions, words, strict=True):
        if position < 0 or values[position]:
            raise ValueError(f"Misaligned FED row: {line}")
        values[position] = word[0]
    return values


def _joined(rows: list[str], columns: list[re.Match[str]]) -> Iterator[str]:
    """A full name can touch the hexadecimal IF_ID or push it to a new line."""
    names = [c[0] for c in columns]
    if "Interface" in names:
        index = names.index("Interface")
        width = columns[index + 1].start() - columns[index].start()
    elif "if_name" in names:
        index = names.index("if_name")
        width = columns[index].end() - columns[index - 1].end()
    else:
        yield from rows
        return
    lines = iter(enumerate(rows))
    for i, raw in lines:
        line = re.sub(r"(?<=\d)(?=0x[\da-fA-F]+\b)", " ", raw.strip())
        words = line.split()
        if (
            i + 1 < len(rows)
            and len(words) == index + 1
            and len(words[-1]) >= width - 1
        ):
            rest = rows[i + 1].strip()
            if (
                names[index] == "if_name"
                and rows[i + 1][0].isspace()
                and len(rest.split()) == 1
            ) or rest.startswith("0x"):
                line += " " + rest
                next(lines)
        yield line


def _cells(heading: str, rows: list[str]) -> Iterator[tuple[str, list[str]]]:
    columns = list(
        re.finditer(r"(?:First|Last) Serdes|vtp pruned|Translated vlan-id|\S+", heading)
    )
    for raw in _joined(rows, columns):
        line = raw.strip()
        values = re.findall(CELL, line)
        if (
            (len(values) < 2 and len(columns) > 2)
            or len(values) > len(columns)
            or is_unset(values[0])
        ):
            raise ValueError(f"Invalid FED row: {line}")
        if len(values) < len(columns):
            values = _sparse(line, columns)
        yield line, values


@cache
def _kinds(schema: type) -> dict[str, type]:
    return get_type_hints(schema)


def scalar(schema: type, key: str, value: str, line: str) -> str | int | None:
    """Validate the field against its section and convert reported scalars."""
    kind = _kinds(schema).get(key)
    if kind not in (str, int, bool | str, int | str):
        raise ValueError(f"Unknown FED field: {line}")
    if is_unset(value):
        return None
    if key == "if_id" and not re.fullmatch(r"(?:0x[\da-fA-F]+|\d+)", value):
        raise ValueError(f"Invalid interface ID: {line}")
    if kind is int:
        return counter_value(value, line)
    if kind == int | str and value.isdecimal():
        return int(value)
    if kind == bool | str:
        return {"Y": True, "N": False}.get(value, flag(value))
    if key in {"interface", "if_name", "interface_name"}:
        return interface_name(value)
    return value


def entry(schema: type[_Entry], keys: str, values: list[str], line: str) -> _Entry:
    """Read the non-key columns of one FED table row."""
    fields = {}
    for key, value in zip(keys.split(), values, strict=True):
        if (parsed := scalar(schema, key, value, line)) is not None:
            fields[key] = parsed
    return cast(_Entry, fields)
