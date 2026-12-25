"""Shared table handling for IOS-XE switching reports."""

import re
from collections.abc import Iterator
from typing import TypedDict

from muninn.os import OS
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.patterns import INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.utils import canonical_interface_name


def data_lines(output: str, *, aligned: bool = False) -> list[str]:
    """Remove CLI framing only at the edges, preserving table indentation."""
    rows = [line.rstrip() for line in output.splitlines() if line.strip()]
    if rows and re.fullmatch(r"[\w.-]+[>#]", rows[-1].strip()):
        rows.pop()
    while rows and re.match(r"(?:[\w.-]+[>#]\s*)?show\s+", rows[0].strip(), re.I):
        rows.pop(0)
    return rows if aligned else [line.strip() for line in rows]


def vlan_lines(output: str) -> list[str]:
    """Rejoin VLAN ranges that wrap after a comma."""
    return data_lines(re.sub(r"(?<=\d),[ \t]*\r?\n[ \t]+(?=\d)", ",", output))


def columns(line: str, starts: tuple[int, ...]) -> list[str]:
    """Read sparse columns by position, allowing a long value to push later ones."""
    fields = [""] * len(starts)
    shift = 0
    index = 0
    for token in re.finditer(r"\S+", line):
        while index + 1 < len(starts) and token.start() >= starts[index + 1] + shift:
            index += 1
        if fields[index]:
            raise ValueError(f"Invalid table row: {line}")
        fields[index] = token[0]
        if index + 1 < len(starts):
            shift = max(shift, token.end() + 1 - starts[index + 1])
    return fields


def table_rows(
    output: str, headings: tuple[str, ...], pattern: re.Pattern[str]
) -> Iterator[re.Match[str]]:
    """Match each data row after the table heading, ignoring column dividers."""
    started = False
    lines = data_lines(output, aligned=True)
    for i, raw in enumerate(lines):
        line = raw.strip()
        if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        if " ".join(line.split()) in headings:
            started = True
            continue
        if not started:
            raise ValueError(f"Expected table heading: {line}")
        if (
            INTERFACE_NAME_RE.fullmatch(line)
            and i + 1 < len(lines)
            and lines[i + 1].startswith(" " * 10)
        ):
            following = lines[i + 1]
            values = following.lstrip()
            indent = len(following) - len(values)
            lines[i + 1] = (line + " ").ljust(indent) + values
            continue
        match = pattern.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid table row: {line}")
        yield match


def interface_key(match: re.Match[str], interfaces: dict) -> str:
    """Expand a port name and reject a repeated row for that port."""
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    if name in interfaces:
        raise ValueError(f"Duplicate interface: {match[0]}")
    return name


def reported(value: str) -> bool:
    """Distinguish a reported setting from an empty switching table cell."""
    return not is_placeholder(value) and value.casefold() not in {"unknown", "not set"}


class BpduCounts(TypedDict, total=False):
    """BPDU or MRecord counters reported for a spanning-tree port."""

    sent: int
    received: int


def detail_fields(
    line: str, text: dict[str, str] | None = None, /, **numbers: str
) -> dict:
    """Omit missing spanning-tree values without discarding sibling fields."""
    fields: dict = {
        key: value for key, value in (text or {}).items() if reported(value)
    }
    for key, value in numbers.items():
        if reported(value):
            if not value.isdecimal():
                raise ValueError(f"Invalid spanning-tree value: {line}")
            fields[key] = int(value)
    return fields
